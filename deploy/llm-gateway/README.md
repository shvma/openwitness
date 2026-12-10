# Local OIDC gateway for one LLM endpoint

This OpenWitness integration profile checks a signed OIDC access token before sending a chat request to one locally configured model. Keycloak runs the authorization code flow with PKCE. The gateway uses `jose` for signature and claim verification against the configured issuer's discovered JWKS. [Keycloak OIDC guide](https://www.keycloak.org/securing-apps/oidc-layers) · [jose](https://github.com/panva/jose)

## Run the integration test

Requires Node.js 22+ and Docker on Linux or macOS. The test uses public package and image downloads for setup. It makes no calls to a hosted model, external IdP or external MCP gateway.

```sh
cd deploy/llm-gateway
npm ci --ignore-scripts
docker pull quay.io/keycloak/keycloak@sha256:3617b09bb4b7510a8d8d9b9fc5707399e2d70688dbcc2f8fb013a144829be1b9
npm test
```

The test launches a disposable Keycloak realm and a synthetic model on loopback. It signs in through Keycloak's login form, exchanges the authorization code with the PKCE verifier, and calls the running gateway with the resulting access token. It also reuses the active Keycloak browser session to authorize without entering credentials again. It checks denial of missing and invalid credentials, the ID token and access tokens for the wrong client or audience. It verifies the upstream route and body, the absence of identity headers and credentials at the upstream, and rejection of redirects. The test removes its own container and temporary files.

## Start the profile with a loopback IdP and model

Configure a public Keycloak client for Authorization Code with PKCE S256 and an exact redirect URI. Add an audience mapper for the gateway audience on **access tokens**. Use distinct values for that audience and the OAuth client ID. The gateway expects a JWT signed with RS256, the configured issuer, audience and authorized party, and standard subject and time claims. It also checks Keycloak's bearer token claim.

```sh
export OW_LLM_ISSUER=http://127.0.0.1:8080/realms/example
export OW_LLM_AUDIENCE=example-model-gateway
export OW_LLM_CLIENT_ID=example-client
export OW_LLM_MODEL=local-model
export OW_LLM_UPSTREAM=http://127.0.0.1:8081/v1/chat/completions
npm start
```

Send `POST http://127.0.0.1:8686/v1/chat/completions` with `Authorization: Bearer <access-token>` and JSON containing `model` and `messages`. Each message has a role of `system`, `user` or `assistant` and string content. The port is configurable with `OW_LLM_PORT`. The client obtains its own token from the IdP.

The gateway accepts one path and model, enforces request and response size limits, and sends a new HTTP request with only the validated body and JSON headers. It does not forward the caller's access token, cookies, identity headers or provider API keys. The profile uses plain HTTP on loopback and trusts the local host, IdP and upstream. It covers non-streaming requests on one host. It does not add LLM data filtering, token revocation checks, usage quotas, hosted provider adapters or evidence collection. OpenWitness MCP admission, attestations and SIEM remain separate integration points.
