import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const KEYCLOAK_IMAGE = 'quay.io/keycloak/keycloak@sha256:3617b09bb4b7510a8d8d9b9fc5707399e2d70688dbcc2f8fb013a144829be1b9';
const REALM = 'ow-pilot';
const AUDIENCE = 'ow-model';
const CLIENT = 'ow-fixture';
const OTHER_CLIENT = 'ow-unapproved';
const NO_AUDIENCE_CLIENT = 'ow-no-audience';
const ACCOUNT = 'operator';
const PASSWORD = 'isolated-local-login';
const CHAT = '/v1/chat/completions';
const MODEL = 'fixture-model';
const BODY = { model: MODEL, messages: [{ role: 'user', content: 'fixture request' }] };

test('invalid operator URLs never appear in startup errors', () => {
  const marker = 'fixture-sensitive-config-value';
  const outcome = spawnSync(process.execPath, [fileURLToPath(new URL('./gateway.mjs', import.meta.url))], {
    encoding: 'utf8', timeout: 5000,
    env: { ...process.env, OW_LLM_ISSUER: marker, OW_LLM_AUDIENCE: AUDIENCE,
      OW_LLM_CLIENT_ID: CLIENT, OW_LLM_MODEL: MODEL, OW_LLM_UPSTREAM: 'http://127.0.0.1:8081' + CHAT },
  });
  assert.equal(outcome.status, 1);
  assert.match(outcome.stderr, /OW_LLM_ISSUER must be a plain HTTP URL/);
  assert.equal((outcome.stdout + outcome.stderr).includes(marker), false);
});

function docker(...args) {
  return execFileSync('docker', args, { encoding: 'utf8', timeout: 50000 }).trim();
}

async function start(server, test) {
  test.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return `http://127.0.0.1:${server.address().port}`;
}

function client(id, redirect, includeAudience) {
  const protocolMappers = includeAudience ? [{
    name: 'model-audience', protocol: 'openid-connect', protocolMapper: 'oidc-audience-mapper',
    config: { 'included.custom.audience': AUDIENCE, 'access.token.claim': 'true', 'id.token.claim': 'false' },
  }] : [];
  return {
    clientId: id, enabled: true, protocol: 'openid-connect', publicClient: true,
    standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
    redirectUris: [redirect], attributes: { 'pkce.code.challenge.method': 'S256' }, protocolMappers,
  };
}

async function provider(test, redirect) {
  const work = await mkdtemp(path.join(tmpdir(), 'ow-oidc-'));
  let container;
  test.after(async () => {
    try {
      if (container) docker('rm', '-f', container);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  });
  const imports = path.join(work, 'import');
  await mkdir(imports, { mode: 0o755 });
  await writeFile(path.join(imports, 'realm.json'), JSON.stringify({
    realm: REALM,
    enabled: true,
    sslRequired: 'none',
    registrationAllowed: false,
    clients: [
      client(CLIENT, redirect, true), client(OTHER_CLIENT, redirect, true),
      client(NO_AUDIENCE_CLIENT, redirect, false),
    ],
    users: [{
      username: ACCOUNT, enabled: true, emailVerified: true, email: 'operator@example.test',
      firstName: 'Fixture', lastName: 'Operator',
      credentials: [{ type: 'password', value: PASSWORD, temporary: false }],
    }],
  }));
  container = docker('create', '--pull', 'never', '--memory', '768m', '--cpus', '2',
    '--publish', '127.0.0.1::8080', KEYCLOAK_IMAGE, 'start-dev', '--import-realm');
  docker('cp', `${work}/.`, `${container}:/opt/keycloak/data/`);
  docker('start', container);
  const port = /^127\.0\.0\.1:(\d+)$/.exec(docker('port', container, '8080/tcp'));
  assert.ok(port, 'IdP must publish a loopback port');
  const issuer = `http://127.0.0.1:${port[1]}/realms/${REALM}`;
  for (let attempt = 0; attempt < 120; attempt += 1) {
    try {
      const response = await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(1000) });
      if (response.ok) return await response.json();
    } catch (error) {
      if (!(error instanceof TypeError || error.name === 'TimeoutError')) throw error;
    }
    await delay(500);
  }
  throw new Error('test Keycloak did not become ready');
}

function cookies(response) {
  return response.headers.getSetCookie().map(value => value.split(';', 1)[0]).join('; ');
}

async function signIn(metadata, redirect, clientId, existingSession) {
  const state = randomBytes(24).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const authorize = new URL(metadata.authorization_endpoint);
  authorize.search = new URLSearchParams({
    client_id: clientId, redirect_uri: redirect, response_type: 'code', scope: 'openid', state,
    code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
  });
  let result = await fetch(authorize, {
    redirect: 'manual', headers: existingSession ? { cookie: existingSession } : {},
  });
  if (!existingSession) {
    assert.equal(result.status, 200);
    const loginCookies = cookies(result);
    const html = await result.text();
    const action = /<form\b[^>]*\bid="kc-form-login"[^>]*\baction="([^"]+)"/.exec(html)?.[1];
    assert.ok(action, 'Keycloak should render its regular login form');
    const login = new URL(action.replaceAll('&amp;', '&'));
    assert.equal(login.origin, authorize.origin);
    result = await fetch(login, {
      method: 'POST', redirect: 'manual', headers: { cookie: loginCookies },
      body: new URLSearchParams({ username: ACCOUNT, password: PASSWORD, credentialId: '' }),
    });
  }
  assert.equal(result.status, 302);
  const callback = new URL(result.headers.get('location'));
  assert.equal(callback.origin + callback.pathname, redirect);
  assert.equal(callback.searchParams.get('state'), state);
  const code = callback.searchParams.get('code');
  assert.ok(code, 'Keycloak should issue an authorization code');
  const exchanged = await fetch(metadata.token_endpoint, {
    method: 'POST', redirect: 'error',
    body: new URLSearchParams({
      grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirect,
      code, code_verifier: verifier,
    }),
  });
  assert.equal(exchanged.status, 200);
  const tokens = await exchanged.json();
  assert.ok(tokens.access_token && tokens.id_token);
  const session = cookies(result) || existingSession;
  assert.ok(session);
  return { access: tokens.access_token, id: tokens.id_token, session };
}

async function launchGateway(test, issuer, upstream) {
  const started = spawn(process.execPath, [fileURLToPath(new URL('./gateway.mjs', import.meta.url))], {
    env: { OW_LLM_PORT: '0', OW_LLM_ISSUER: issuer, OW_LLM_AUDIENCE: AUDIENCE,
      OW_LLM_CLIENT_ID: CLIENT, OW_LLM_UPSTREAM: upstream + CHAT, OW_LLM_MODEL: MODEL },
    stdio: ['ignore', 'pipe', 'inherit'],
  });
  const closed = once(started, 'close');
  test.after(async () => {
    started.kill();
    await closed;
  });
  const lines = createInterface({ input: started.stdout });
  try {
    const [line] = await Promise.race([
      once(lines, 'line', { signal: AbortSignal.timeout(7000) }),
      closed.then(() => { throw new Error('gateway exited before listening'); }),
    ]);
    const address = /^Listening on (127\.0\.0\.1:[1-9][0-9]{0,4})$/.exec(line)?.[1];
    assert.ok(address, 'gateway must bind to loopback');
    return 'http://' + address;
  } finally {
    lines.close();
  }
}

test('loopback gateway with a real OIDC authorization code and PKCE', { timeout: 110000 }, async test => {
  const upstreamRequests = [];
  let mode = 'ok';
  const upstream = await start(http.createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    upstreamRequests.push({ method: req.method, url: req.url, headers: req.headers,
      body: JSON.parse(Buffer.concat(chunks).toString('utf8')) });
    if (mode === 'redirect') {
      res.writeHead(307, { location: '/elsewhere', 'content-type': 'text/plain' }).end('redirect');
    } else {
      res.writeHead(200, {
        'content-type': 'application/json', 'set-cookie': 'upstream-fixture=ignored',
        'x-fixture-header': 'excluded',
      }).end(JSON.stringify({ choices: [{ message: { role: 'assistant', content: 'fixture result' } }] }));
    }
  }), test);

  const redirect = upstream + '/callback';
  const metadata = await provider(test, redirect);
  const gateway = await launchGateway(test, metadata.issuer, upstream);
  const request = (token, { route = CHAT, body = BODY, headers = {} } = {}) => fetch(gateway + route, {
    method: 'POST', redirect: 'manual',
    headers: { 'content-type': 'application/json', ...headers, ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body),
  });

  assert.equal((await request()).status, 401);
  assert.equal((await request('invalid.token.value')).status, 401);
  assert.equal((await request(undefined, { headers: { 'x-forwarded-user': ACCOUNT } })).status, 401);
  const login = await signIn(metadata, redirect, CLIENT);
  const session = await signIn(metadata, redirect, CLIENT, login.session);
  assert.equal((await request(session.id)).status, 401);
  assert.equal((await request((await signIn(metadata, redirect, OTHER_CLIENT, login.session)).access)).status, 401);
  assert.equal((await request((await signIn(metadata, redirect, NO_AUDIENCE_CLIENT, login.session)).access)).status, 401);
  assert.equal(upstreamRequests.length, 0);

  const response = await request(session.access, { headers: {
    cookie: session.session, 'x-auth-request-user': ACCOUNT, 'x-forwarded-user': ACCOUNT,
    'x-api-key': 'demo-upstream-key', 'x-destination': upstream + '/elsewhere',
  } });
  assert.equal(response.status, 200);
  assert.equal((await response.json()).choices[0].message.content, 'fixture result');
  assert.equal(response.headers.get('set-cookie'), null);
  assert.equal(response.headers.get('x-fixture-header'), null);
  assert.equal(upstreamRequests.length, 1);
  const accepted = upstreamRequests[0];
  assert.equal(accepted.method, 'POST');
  assert.equal(accepted.url, CHAT);
  assert.deepEqual(accepted.body, BODY);
  for (const header of ['authorization', 'cookie', 'x-auth-request-user', 'x-forwarded-user', 'x-api-key', 'x-destination']) {
    assert.equal(accepted.headers[header], undefined, header);
  }
  assert.equal(JSON.stringify(accepted).includes(session.access), false);

  assert.equal((await request(session.access, { route: '/elsewhere' })).status, 404);
  assert.equal((await request(session.access, { route: CHAT + '?model=other' })).status, 404);
  assert.equal((await request(session.access, { body: { ...BODY, model: 'other' } })).status, 400);
  assert.equal((await request(session.access, { body: { ...BODY, url: upstream + '/elsewhere' } })).status, 400);
  assert.equal((await request(session.access, { body: { ...BODY, stream: true } })).status, 400);
  assert.equal((await request(session.access, { headers: { 'content-type': 'text/plain' } })).status, 415);
  assert.equal((await request(session.access, {
    body: { model: MODEL, messages: [{ role: 'user', content: 'x'.repeat(65536) }] },
  })).status, 413);
  assert.equal(upstreamRequests.length, 1);

  mode = 'redirect';
  assert.equal((await request(session.access)).status, 502);
  assert.equal(upstreamRequests.length, 2);
  assert.ok(upstreamRequests.every(request => request.url === CHAT));
});
