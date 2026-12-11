// spec §2: the identity provider's sign-in.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { before, describe, test } from "node:test";
import { config } from "../lib/config.mjs";
import { signIn } from "../lib/driver.mjs";
import { get, post, query, resolve } from "../lib/http.mjs";
import { decodeJwt, randomId, verifyJwt } from "../lib/jwt.mjs";
import { assertDocumented, assertShape } from "../lib/spec.mjs";

let discovery;
let keySet;

before(async () => {
  const response = await get(`${config.identityProviderIssuer}/.well-known/openid-configuration`);
  assert.equal(response.status, 200);
  discovery = JSON.parse(response.body);
  keySet = JSON.parse((await get(discovery.jwks_uri)).body);
});

const challenge = (verifier) => createHash("sha256").update(verifier).digest("base64url");

function authorizeUrl(verifier, overrides = {}) {
  const params = {
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: "openid email",
    state: "state-1",
    nonce: "nonce-1",
    code_challenge: challenge(verifier),
    code_challenge_method: "S256",
    ...overrides,
  };
  return `${discovery.authorization_endpoint}?${new URLSearchParams(params)}`;
}

// Signs a member in through the provider's page; returns the authorization code
async function code(verifier, member = { sub: "member-1", email: "jan@example.org" }) {
  const url = authorizeUrl(verifier);
  const page = await get(url);
  assert.equal(page.status, 200);

  const signedIn = await signIn(url, page, member);
  assert.ok([302, 303].includes(signedIn.status), `sign-in answered ${signedIn.status}`);
  const location = resolve(signedIn.location, url);
  assert.ok(location.startsWith(`${config.redirectUri}?`), `redirected to ${location}`);

  const { code, state } = query(location);
  assert.equal(state, "state-1");
  return code;
}

function tokenRequest(code, verifier, { secret = config.clientSecret, headers, redirectUri = config.redirectUri } = {}) {
  const form = { grant_type: "authorization_code", code, redirect_uri: redirectUri, code_verifier: verifier };
  if (!headers) Object.assign(form, { client_id: config.clientId, client_secret: secret });
  return post(discovery.token_endpoint, form, { headers });
}

describe("spec §2.1 discovery", () => {
  test("has the fields the specification needs", () => {
    assertShape("openid-configuration.schema.json", discovery);
    assert.equal(discovery.issuer, config.identityProviderIssuer);
  });

  test("publishes its signing keys at jwks_uri", () => {
    assertShape("jwks.schema.json", keySet);
  });
});

describe("spec §2.1, §2.2 sign-in", () => {
  test("gives Next an ID token with the member's sub and a verified email", async () => {
    const verifier = randomId() + randomId();
    const response = await tokenRequest(await code(verifier), verifier);
    assertDocumented("identity-provider", "POST", "/token", response.status);
    assert.equal(response.status, 200);

    const tokens = JSON.parse(response.body);
    assertShape("token-response.schema.json", tokens);
    assert.ok(verifyJwt(tokens.id_token, keySet), "the ID token's signature doesn't verify with jwks_uri");

    const { header, claims } = decodeJwt(tokens.id_token);
    assert.ok(discovery.id_token_signing_alg_values_supported.includes(header.alg));
    assertShape("id-token.schema.json", claims);
    assert.equal(claims.iss, discovery.issuer);
    assert.ok([claims.aud].flat().includes(config.clientId));
    assert.equal(claims.sub, "member-1");
    assert.equal(claims.email, "jan@example.org");
    assert.equal(claims.email_verified, true);
    assert.equal(claims.nonce, "nonce-1");
    assert.ok(claims.exp > Date.now() / 1000);
  });

  test("accepts the client's credentials in a Basic header (client_secret_basic)", async () => {
    const verifier = randomId() + randomId();
    const basic = Buffer.from(`${config.clientId}:${config.clientSecret}`).toString("base64");
    const response = await tokenRequest(await code(verifier), verifier, { headers: { authorization: `Basic ${basic}` } });
    assert.equal(response.status, 200);
  });

  test("refuses a wrong PKCE verifier", async () => {
    const verifier = randomId() + randomId();
    const response = await tokenRequest(await code(verifier), "wrong-verifier-" + randomId());
    assert.equal(response.status, 400);
    assertDocumented("identity-provider", "POST", "/token", response.status);
  });

  test("refuses a wrong client secret, and a malformed Basic header, with 401", async () => {
    const verifier = randomId() + randomId();
    assert.equal((await tokenRequest(await code(verifier), verifier, { secret: "wrong" })).status, 401);
    const malformed = await tokenRequest("x", verifier, { headers: { authorization: "Basic not*base64" } });
    assert.equal(malformed.status, 401);
  });

  test("lets a code work once", async () => {
    const verifier = randomId() + randomId();
    const once = await code(verifier);
    assert.equal((await tokenRequest(once, verifier)).status, 200);
    assert.equal((await tokenRequest(once, verifier)).status, 400);
  });

  test("refuses a code for another redirect URI", async () => {
    const verifier = randomId() + randomId();
    const response = await tokenRequest(await code(verifier), verifier, { redirectUri: `${config.redirectUri}/other` });
    assert.equal(response.status, 400);
  });

  test("never redirects to an unregistered redirect URI or client", async () => {
    for (const overrides of [{ redirect_uri: "https://evil.example/callback" }, { client_id: "someone-else" }]) {
      const response = await get(authorizeUrl("verifier", overrides));
      assert.equal(response.status, 400);
      assert.equal(response.location, null);
    }
  });

  test("refuses an authorization request without PKCE", async () => {
    const response = await get(authorizeUrl("verifier", { code_challenge_method: "plain" }));
    assert.equal(response.status, 400);
    assert.equal(response.location, null);
  });
});
