// Next's side, as far as a backend sees it: Next's issuer with its key set (spec §1.5), its
// launch tokens (spec §3.2) and its result webhook (spec §4.4). One per test run, at
// NEXT_URL; the backend under test is configured with this issuer.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { decodeJwt, generateKey, keyFromPrivateJwk, randomId, signJwt } from "./jwt.mjs";
import { config } from "./config.mjs";

// Next's keys stay the same from run to run: a backend that is still running from an earlier
// run keeps Next's key set for up to 5 minutes and refetches it for an unknown kid only once
// a minute (spec §1.5), so new keys on every run would fail a quick rerun.
const keysFile = new URL("../.next-keys.json", import.meta.url);

function loadKeys() {
  if (existsSync(keysFile)) {
    const saved = JSON.parse(readFileSync(keysFile, "utf8"));
    return Object.fromEntries(saved.map(({ alg, privateJwk }) => [alg, keyFromPrivateJwk(alg, privateJwk)]));
  }
  const keys = { ES256: generateKey("ES256"), RS256: generateKey("RS256") };
  writeFileSync(keysFile, JSON.stringify(Object.values(keys).map(({ alg, privateJwk }) => ({ alg, privateJwk }))));
  return keys;
}

export const LAUNCH_TYP = "questionnaire-launch+jwt";
export const RESULT_TYP = "questionnaire-result+jwt";

class FakeNext {
  issuer = config.nextUrl;
  keys = loadKeys();
  keySetFetches = 0;
  keySetDown = false;
  /** Every webhook post: { contentType, token, header, claims, answered }. */
  webhooks = [];
  // The answer to a webhook post for a launch, by launch ID; 204 for any other
  #webhookAnswers = new Map();

  keySet() {
    return { keys: Object.values(this.keys).map((key) => key.publicJwk) };
  }

  /** Answers the webhook posts for `launchId` with these statuses in turn, then 204. */
  answerWebhooks(launchId, statuses) {
    this.#webhookAnswers.set(launchId, [...statuses]);
  }

  /** Launch claims for the backend under test, with `overrides`. */
  launchClaims(overrides = {}) {
    const now = Math.floor(Date.now() / 1000);
    return {
      iss: this.issuer,
      aud: config.surveyAudience,
      sub: `member-${randomId().slice(0, 8)}`,
      questionnaire_id: "q1",
      return_url: `${this.issuer}/alliance/return`,
      jti: randomId(),
      iat: now,
      exp: now + 60,
      ...overrides,
    };
  }

  /** A launch token for `claims`, signed with Next's ES256 key unless `alg` says RS256. */
  launchToken(claims = this.launchClaims(), { alg = "ES256", header = {} } = {}) {
    return signJwt(this.keys[alg], claims, { typ: LAUNCH_TYP, ...header });
  }

  /** Webhook posts for one launch. */
  webhooksFor(launchId) {
    return this.webhooks.filter((post) => post.claims?.launch === launchId);
  }

  #handle(request, response) {
    const path = new URL(request.url, this.issuer).pathname;

    if (request.method === "GET" && path === "/.well-known/jwks.json") {
      this.keySetFetches += 1;
      if (this.keySetDown) return response.writeHead(500).end();
      return response.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(this.keySet()));
    }

    if (request.method === "POST" && path === "/api/alliance/results") {
      let body = "";
      request.on("data", (chunk) => (body += chunk));
      request.on("end", () => {
        let decoded = {};
        try {
          decoded = decodeJwt(body);
        } catch {}
        const answers = this.#webhookAnswers.get(decoded.claims?.launch) ?? [];
        const answered = answers.length > 0 ? answers.shift() : 204;
        this.webhooks.push({ contentType: request.headers["content-type"], token: body, ...decoded, answered });
        response.writeHead(answered).end();
      });
      return;
    }

    response.writeHead(404).end();
  }

  start() {
    this.server = createServer((request, response) => this.#handle(request, response));
    const { port, hostname } = new URL(this.issuer);
    return new Promise((resolve) => this.server.listen(Number(port), hostname, resolve));
  }

  stop() {
    return new Promise((resolve) => this.server.close(resolve));
  }
}

export const next = new FakeNext();
