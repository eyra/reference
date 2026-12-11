// spec §3 and §4: the survey host's launch and result, against a fake Next.
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { config } from "../lib/config.mjs";
import { answer, SCREENOUT_REASON } from "../lib/driver.mjs";
import { eventually, get, query, resolve } from "../lib/http.mjs";
import { b64, decodeJwt, generateKey, signJwt, verifyJwt } from "../lib/jwt.mjs";
import { LAUNCH_TYP, next, RESULT_TYP } from "../lib/next.mjs";
import { assertDocumented, assertShape } from "../lib/spec.mjs";

let hostKeys;

before(async () => {
  await next.start();
  const response = await get(config.surveyKeySetUrl);
  assert.equal(response.status, 200);
  hostKeys = JSON.parse(response.body);
});

after(() => next.stop());

const launch = async (token) => {
  const response = await get(`${config.launchUrl}?${new URLSearchParams({ launch_token: token })}`);
  assertDocumented("survey-host", "GET", "/launch", response.status);
  return response;
};

// A launch the host accepts and opens: the questionnaire's URL and the launching browser's cookie
async function open(claims = next.launchClaims()) {
  const response = await launch(next.launchToken(claims));
  assert.ok([302, 303, 307].includes(response.status), `launch answered ${response.status}: ${response.body}`);
  const url = resolve(response.location, config.launchUrl);
  const cookie = response.cookies.map(({ name, value }) => `${name}=${value}`).join("; ");
  return { response, url, cookie, claims };
}

// A refused launch: the host's own error page, never a redirect (spec §3.3)
async function assertRefused(token) {
  const response = await launch(token);
  assert.ok(response.status >= 400 && response.status < 500, `launch answered ${response.status}`);
  assert.equal(response.location, null);
}

// The result token in a return to Next, checked by spec §4.1 and §4.3
function returnedResult(location, claims) {
  const url = resolve(location, config.launchUrl);
  assert.ok(url.startsWith(`${claims.return_url}${claims.return_url.includes("?") ? "&" : "?"}`), `returned to ${url}`);
  return assertResult(query(url).result, claims);
}

function assertResult(token, launchClaims) {
  const { header, claims } = decodeJwt(token);
  assertShape("jwt-header.schema.json", header);
  assert.equal(header.typ, RESULT_TYP);
  assert.ok(verifyJwt(token, hostKeys), "the result's signature doesn't verify with the host's key set");
  assertShape("result-token.schema.json", claims);
  assert.equal(claims.iss, config.surveyIssuer);
  assert.equal(claims.aud, next.issuer);
  assert.equal(claims.sub, launchClaims.sub);
  assert.equal(claims.questionnaire_id, launchClaims.questionnaire_id);
  assert.equal(claims.launch, launchClaims.jti);
  assert.ok(claims.exp > Date.now() / 1000 && claims.exp - claims.iat <= 5 * 60);
  return claims;
}

// The webhook posts for a launch, once `count` arrived
async function webhooks(launchId, count = 1) {
  assert.ok(await eventually(() => next.webhooksFor(launchId).length >= count), `no webhook for ${launchId}`);
  return next.webhooksFor(launchId);
}

describe("spec §1.5 the host's result keys", () => {
  test("are a key set of public keys", () => assertShape("jwks.schema.json", hostKeys));
});

describe("spec §3.3 a launch", () => {
  test("without a token is refused", async () => {
    const response = await get(config.launchUrl);
    assert.ok(response.status >= 400 && response.status < 500);
    assert.equal(response.location, null);
  });

  test("with a valid ES256 or RS256 token opens the questionnaire without the token in the URL", async () => {
    for (const alg of ["ES256", "RS256"]) {
      const response = await launch(next.launchToken(next.launchClaims(), { alg }));
      assert.ok([302, 303, 307].includes(response.status), `${alg}: launch answered ${response.status}`);
      assert.ok(!response.location.includes("launch_token"));
    }
  });

  test("serves the questionnaire with Referrer-Policy: no-referrer", async () => {
    const { url, cookie } = await open();
    const page = await get(url, { cookie });
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("referrer-policy"), "no-referrer");
  });

  test("with a token used before is refused", async () => {
    const token = next.launchToken();
    assert.ok([302, 303, 307].includes((await launch(token)).status));
    await assertRefused(token);
  });

  test("for another audience or from another issuer is refused", async () => {
    await assertRefused(next.launchToken(next.launchClaims({ aud: "https://other.example" })));
    await assertRefused(next.launchToken(next.launchClaims({ iss: "https://other.example" })));
  });

  test("with an expired token is refused, after at most 30 seconds of clock skew", async () => {
    const now = Math.floor(Date.now() / 1000);
    assert.ok([302, 303, 307].includes((await launch(next.launchToken(next.launchClaims({ exp: now - 20 })))).status));
    await assertRefused(next.launchToken(next.launchClaims({ exp: now - 40 })));
  });

  test("with another token type, no algorithm or a shared-secret algorithm is refused", async () => {
    await assertRefused(next.launchToken(next.launchClaims(), { header: { typ: "JWT" } }));

    const [, claims, signature] = next.launchToken().split(".");
    for (const alg of ["none", "HS256"]) {
      const header = b64(JSON.stringify({ alg, kid: next.keys.ES256.kid, typ: LAUNCH_TYP }));
      await assertRefused([header, claims, signature].join("."));
    }
  });

  test("with a signature that doesn't match is refused", async () => {
    const [header, , signature] = next.launchToken().split(".");
    const other = b64(JSON.stringify(next.launchClaims({ sub: "someone-else" })));
    await assertRefused([header, other, signature].join("."));
  });

  test("never takes a key from the token's header", async () => {
    const attacker = generateKey("ES256");
    const claims = next.launchClaims();
    await assertRefused(signJwt(attacker, claims, { typ: LAUNCH_TYP, jwk: attacker.publicJwk }));
    await assertRefused(
      signJwt(attacker, next.launchClaims(), { typ: LAUNCH_TYP, jku: `${config.surveyUrl}/attacker.json` }),
    );
  });

  test("with an unknown key fetches Next's key set again at most once a minute", async () => {
    await open();
    const before = next.keySetFetches;
    const unknown = generateKey("ES256");
    for (let i = 0; i < 3; i++) {
      await assertRefused(signJwt(unknown, next.launchClaims(), { typ: LAUNCH_TYP }));
    }
    assert.ok(next.keySetFetches - before <= 1, `fetched Next's key set ${next.keySetFetches - before} times`);
  });

  test("of ten at once all go through, fetching Next's key set at most once", async () => {
    const before = next.keySetFetches;
    const responses = await Promise.all(Array.from({ length: 10 }, () => launch(next.launchToken())));
    assert.deepEqual(
      responses.map((response) => response.status).filter((status) => ![302, 303, 307].includes(status)),
      [],
    );
    assert.ok(next.keySetFetches - before <= 1);
  });
});

describe("spec §3.3 the questionnaire after a launch", () => {
  test("can't be seen or answered without the launching browser's cookie", async () => {
    const { url, cookie } = await open();
    assert.ok((await get(url)).status >= 400);
    assert.ok((await answer(url, "", "completed")).status >= 400);
    assert.ok((await answer(url, "questionnaire_session=someone-elses", "completed")).status >= 400);
    assert.equal((await get(url, { cookie })).status, 200);
  });

  test("binds the questionnaire with an HttpOnly, SameSite cookie", async () => {
    const { response } = await open();
    assert.ok(response.cookies.length > 0, "no cookie");
    for (const { attributes } of response.cookies) {
      assert.equal(attributes.httponly, true);
      assert.ok(["lax", "strict"].includes(String(attributes.samesite).toLowerCase()));
    }
  });
});

describe("spec §4 results", () => {
  for (const [status, reason] of [
    ["completed", undefined],
    ["incomplete", undefined],
    ["unavailable", SCREENOUT_REASON],
  ]) {
    test(`${status}: by return and by webhook, each with its own token`, async () => {
      const { url, cookie, claims } = await open();
      const answered = await answer(url, cookie, status);
      assert.ok([302, 303].includes(answered.status), `answer gave ${answered.status}`);

      const returned = returnedResult(answered.location, claims);
      assert.equal(returned.status, status);
      assert.equal(returned.reason, reason);

      const [posted] = await webhooks(claims.jti);
      assert.equal(posted.contentType, "application/jwt");
      const webhook = assertResult(posted.token, claims);
      assert.equal(webhook.status, status);
      assert.equal(webhook.reason, reason);
      assert.notEqual(webhook.jti, returned.jti);
    });
  }

  test("a questionnaire session ends with its result", async () => {
    const { url, cookie } = await open();
    await answer(url, cookie, "completed");
    assert.ok((await get(url, { cookie })).status >= 400);
  });

  test("keeps the query return_url already has", async () => {
    const claims = next.launchClaims({ return_url: `${next.issuer}/alliance/return?task=7` });
    const { url, cookie } = await open(claims);
    const answered = await answer(url, cookie, "completed");
    const returned = resolve(answered.location, url);
    assert.equal(new URL(returned).searchParams.get("task"), "7");
    returnedResult(answered.location, claims);
  });
});

describe("spec §3.4 the host decides", () => {
  test("a closed questionnaire returns unavailable at once, by return and webhook", async () => {
    const claims = next.launchClaims({ questionnaire_id: config.closedQuestionnaire });
    const response = await launch(next.launchToken(claims));
    const returned = returnedResult(response.location, claims);
    assert.equal(returned.status, "unavailable");

    const [posted] = await webhooks(claims.jti);
    assert.equal(assertResult(posted.token, claims).status, "unavailable");
  });

  test("a questionnaire the member already finished here returns completed at once", async () => {
    const first = await open();
    await answer(first.url, first.cookie, "completed");

    const claims = next.launchClaims({ sub: first.claims.sub, questionnaire_id: first.claims.questionnaire_id });
    const again = await launch(next.launchToken(claims));
    assert.equal(returnedResult(again.location, claims).status, "completed");
  });
});

describe("spec §4.4 the webhook", () => {
  test("retries with a new token for every attempt until Next answers 204, then stops", async () => {
    const claims = next.launchClaims({ questionnaire_id: config.closedQuestionnaire });
    next.answerWebhooks(claims.jti, [500, 500]);
    await launch(next.launchToken(claims));

    const posts = await webhooks(claims.jti, 3);
    await new Promise((resolve) => setTimeout(resolve, 3000));
    assert.equal(next.webhooksFor(claims.jti).length, 3, "kept posting after a 204");
    assert.deepEqual(posts.map((post) => post.answered), [500, 500, 204]);
    assert.equal(new Set(posts.map((post) => post.claims.jti)).size, 3);
    for (const post of posts) assertResult(post.token, claims);
  });
});
