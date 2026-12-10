import http from 'node:http';
import { createRemoteJWKSet, customFetch, jwtVerify } from 'jose';

const CHAT = '/v1/chat/completions';
const MAX_BYTES = 64 * 1024;
const MAX_IN_FLIGHT = 8;
const roles = new Set(['system', 'user', 'assistant']);

class Rejected extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
  }
}

function loopback(value, name) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be a plain HTTP URL on 127.0.0.1`);
  }
  if (url.protocol !== 'http:' || url.hostname !== '127.0.0.1' || url.username ||
      url.password || url.search || url.hash) {
    throw new Error(`${name} must be a plain HTTP URL on 127.0.0.1`);
  }
  return url;
}

function required(value, name) {
  if (typeof value !== 'string' || value.length === 0 || /[\s\u0000-\u001f]/u.test(value)) {
    throw new Error(`${name} must be set and contain no spaces or control characters`);
  }
  return value;
}

async function boundedBody(chunks, status, code) {
  let total = 0;
  const parts = [];
  for await (const chunk of chunks) {
    total += chunk.byteLength;
    if (total > MAX_BYTES) throw new Rejected(status, code);
    parts.push(Buffer.from(chunk));
  }
  return Buffer.concat(parts);
}

async function json(response) {
  if (response.status !== 200 || !isJson(response.headers.get('content-type'))) {
    await response.body?.cancel();
    throw new Error('Remote HTTP response rejected');
  }
  const bytes = await boundedBody(response.body, 502, 'upstream_unavailable');
  return JSON.parse(bytes.toString('utf8'));
}

function isJson(value) {
  return typeof value === 'string' && value.split(';', 1)[0].trim().toLowerCase() === 'application/json';
}

function hasFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function validateChat(body, model) {
  if (!hasFields(body, ['model', 'messages']) || body.model !== model ||
      !Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 64 ||
      !body.messages.every(message => hasFields(message, ['role', 'content']) &&
        roles.has(message.role) && typeof message.content === 'string')) {
    throw new Rejected(400, 'invalid_chat_request');
  }
  return { model, messages: body.messages };
}

function send(res, status, body, extraHeaders = {}) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...extraHeaders });
  res.end(JSON.stringify(body));
}

async function createGateway(config) {
  const issuer = required(config.issuer, 'OW_LLM_ISSUER');
  const audience = required(config.audience, 'OW_LLM_AUDIENCE');
  const client = required(config.client, 'OW_LLM_CLIENT_ID');
  const model = required(config.model, 'OW_LLM_MODEL');
  const issuerUrl = loopback(issuer, 'OW_LLM_ISSUER');
  if (issuer !== issuerUrl.href || issuer.endsWith('/')) {
    throw new Error('OW_LLM_ISSUER must be a canonical issuer URL without a trailing slash');
  }
  if (audience === client) throw new Error('OW_LLM_AUDIENCE must differ from OW_LLM_CLIENT_ID');
  const upstream = loopback(config.upstream, 'OW_LLM_UPSTREAM');
  if (upstream.pathname !== CHAT) throw new Error(`OW_LLM_UPSTREAM must use ${CHAT}`);

  let metadata;
  try {
    metadata = await json(await fetch(`${issuer}/.well-known/openid-configuration`, {
      redirect: 'error', signal: AbortSignal.timeout(3000),
    }));
  } catch {
    throw new Error('OIDC discovery failed');
  }
  if (metadata?.issuer !== issuer) throw new Error('Unexpected discovery issuer');
  const jwks = loopback(metadata.jwks_uri, 'OIDC jwks_uri');
  if (jwks.origin !== issuerUrl.origin || !jwks.pathname.startsWith(`${issuerUrl.pathname}/`)) {
    throw new Error('Unexpected discovery JWKS endpoint');
  }
  const keySet = createRemoteJWKSet(jwks, {
    timeoutDuration: 3000,
    [customFetch]: (url, options) => fetch(url, { ...options, redirect: 'error' }),
  });

  async function authorize(req) {
    const headers = req.headersDistinct.authorization ?? [];
    const token = headers.length === 1 && /^Bearer ([A-Za-z0-9._-]{1,8192})$/i.exec(headers[0]);
    if (!token) throw new Rejected(401, 'unauthorized');
    try {
      const { payload } = await jwtVerify(token[1], keySet, {
        issuer, audience, algorithms: ['RS256'], requiredClaims: ['exp', 'iat', 'sub', 'azp', 'typ'],
      });
      if (payload.typ !== 'Bearer' || payload.azp !== client ||
          typeof payload.sub !== 'string' || !payload.sub || !Number.isInteger(payload.iat) ||
          payload.iat > Math.floor(Date.now() / 1000)) {
        throw new Error('Unexpected access token claims');
      }
    } catch {
      throw new Rejected(401, 'unauthorized');
    }
  }

  async function chat(req, res) {
    if (req.url !== CHAT) throw new Rejected(404, 'not_found');
    if (req.method !== 'POST') throw new Rejected(405, 'method_not_allowed');
    await authorize(req);
    if (!isJson(req.headers['content-type']) || req.headers['content-encoding']) {
      throw new Rejected(415, 'content_type_required');
    }
    if (Number(req.headers['content-length']) > MAX_BYTES) throw new Rejected(413, 'request_too_large');
    const bytes = await boundedBody(req.iterator({ destroyOnReturn: false }), 413, 'request_too_large');
    let body;
    try {
      body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch {
      throw new Rejected(400, 'invalid_json');
    }

    const request = validateChat(body, model);
    try {
      const response = await fetch(upstream, {
        method: 'POST',
        body: JSON.stringify(request),
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
      send(res, 200, await json(response));
    } catch {
      throw new Rejected(502, 'upstream_unavailable');
    }
  }

  let pending = 0;
  const server = http.createServer({ headersTimeout: 5000, requestTimeout: 8000, connectionsCheckingInterval: 1000 },
    async (req, res) => {
      if (pending >= MAX_IN_FLIGHT) {
        send(res, 503, { error: 'busy' }, { connection: 'close' });
        return;
      }
      pending += 1;
      try {
        await chat(req, res);
      } catch (error) {
        const status = error instanceof Rejected ? error.status : 500;
        const code = error instanceof Rejected ? error.message : 'internal_error';
        const headers = { connection: 'close' };
        if (status === 401) headers['www-authenticate'] = 'Bearer';
        if (status === 405) headers.allow = 'POST';
        if (!res.destroyed) send(res, status, { error: code }, headers);
      } finally {
        pending -= 1;
      }
    });
  server.maxConnections = 32;
  return server;
}

const env = process.env;
const port = Number(env.OW_LLM_PORT ?? 8686);
if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid OW_LLM_PORT');
const server = await createGateway({
  issuer: env.OW_LLM_ISSUER, audience: env.OW_LLM_AUDIENCE, client: env.OW_LLM_CLIENT_ID,
  upstream: env.OW_LLM_UPSTREAM, model: env.OW_LLM_MODEL,
});
server.listen(port, '127.0.0.1', () => console.log(`Listening on 127.0.0.1:${server.address().port}`));
