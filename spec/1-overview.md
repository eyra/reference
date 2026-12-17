# 1. Overview

## 1.1 Roles

Outside parties bring participants and questionnaires to Next assignments, on the web and in the Next mobile app. This specification has two roles:

- an **identity provider** signs its members in to Next (§2), with OpenID Connect. Its `sub` is the member's identifier everywhere in this specification;
- a **survey host** runs the questionnaire software a member fills in: it takes a launch from Next (§3) and returns a result (§4).

A survey host is always also the identity provider of the members it serves: it recognises them by the `sub` of its own sign-in, which only it knows. Centerdata is both, with the LISS panel and its survey software Quest. Survey tools that have no members of their own, such as Qualtrics, are outside this specification: Next links them with a plain, unsigned questionnaire link, without the guarantees below.

How a partner implements its side (which systems, which internal APIs) is its own business. Next only sees the interfaces in this specification, and never calls a partner's own APIs.

| § | Interface | Direction |
|---|-----------|-----------|
| 2 | Sign-in | Next → identity provider |
| 3 | Questionnaire launch | Next → survey host |
| 4 | Questionnaire result | survey host → Next |

All of it is plain HTTPS, OpenID Connect and signed JSON Web Tokens (JWT, [RFC 7519](https://datatracker.ietf.org/doc/html/rfc7519)).

## 1.2 Terms

- **Member** — a person the identity provider signs in.
- **Member ID** — the `sub` of the identity provider's sign-in for a member: stable, never reassigned, opaque to Next.
- **Questionnaire ID** — the survey host's identifier for one of its questionnaires, opaque to Next.
- **Questionnaire task** — a task in a Next assignment that sends the participant to a questionnaire at a survey host.
- **Next's issuer** — Next's base URL for one Next environment, for example `https://next.eyra.co`. It is `iss` in Next's tokens and `aud` in a result.
- **Launch** — one start of a questionnaire task: one launch token, with its own `jti`.

## 1.3 Setup

**Once per identity provider**, Eyra registers it in Next with its name and its OpenID Connect issuer, and the provider registers Next as a client: one client registration per Next environment, with that environment's redirect URI (§2.1).

**Once per survey host**, Eyra registers the host in Next with:

- its name;
- its **audience** — the value Next puts in `aud` of a launch token, chosen by the host (for example its base URL);
- its **launch URL** — where Next sends a participant with a launch token, one for all its questionnaires;
- its **result keys** — the public keys that verify its results: either the URL of a key set the host publishes (§1.5), or, for a host that can't publish one, the public keys themselves as JWKs. Next follows at most 3 redirects from that URL, each over https to the same host as the registered URL (host names compared in any letter case). A redirect that breaks these rules, such as one to another host (`www.`, a CDN), isn't followed, so the set can't be fetched and, once the set Next fetched last is older than 15 minutes (§1.5), the host's results are refused: register the URL the set is finally served from. Result keys change only through this registration, by Eyra: a key that arrives by mail or any other channel is never accepted without it;
- its **issuer** — the value the host puts in `iss` of a result.

Next keeps audiences and issuers unique across survey hosts, so a token names exactly one host.

The survey host gets from Eyra, for each Next environment it serves:

- Next's **issuer**;
- Next's key set, at `<issuer>/.well-known/jwks.json`;
- Next's **result webhook URL** (§4.4); today that is `<issuer>/api/alliance/results`.

A host that serves more than one Next environment (for example test and production) keeps each environment's issuer, key set and webhook apart: it accepts a launch only from an issuer it was configured with, and sends the result to that same environment.

**Per questionnaire task**, Next's operator fills in the questionnaire ID. The launch URL comes only from the host's registration, so a launch never goes anywhere but the registered launch URL.

## 1.4 Signed tokens

Every token in this specification is a JWS in compact serialisation, signed with an asymmetric key:

- `alg` is `ES256` (P-256) or `RS256` (RSA, at least 2048 bits). Never `none`, never a shared-secret algorithm (`HS256` and the like), whatever a token says.
- `kid` names the key in the signer's key set.
- `typ` says what the token is: `questionnaire-launch+jwt` (§3.2) or `questionnaire-result+jwt` (§4.1). The sign-in's ID token follows OpenID Connect instead (§2.2).
- A verifier ignores any `jku`, `x5u`, `jwk` or `x5c` header: it takes keys only from the key set it was configured with.

These are the rules of [RFC 8725](https://datatracker.ietf.org/doc/html/rfc8725), the JWT best current practices; a maintained JWT library configured with an allowed-algorithm list does most of them. For example, in PHP: `firebase/php-jwt`, as in the reference survey host. The header's shape is [`schemas/jwt-header.schema.json`](schemas/jwt-header.schema.json).

All times are in seconds since the Unix epoch. A verifier allows at most **30 seconds of clock skew** on `exp`.

## 1.5 Key sets

Both sides publish their public keys as a [JWK Set](https://datatracker.ietf.org/doc/html/rfc7517) at `/.well-known/jwks.json` under their issuer: Next for its launch tokens, the survey host for its results (unless it hands its keys to Eyra, §1.3), and the identity provider at its discovery document's `jwks_uri`. Each key has a `kid`; `use`, when present, is `sig`, and `alg`, when present, is `ES256` or `RS256`. The shape is [`schemas/jwks.schema.json`](schemas/jwks.schema.json).

A verifier caches a key set it fetched, by these rules, which hold in both directions:

1. It uses a cached set for at most **5 minutes**, then fetches it again.
2. A `kid` it doesn't know makes it fetch the set again, but **at most once a minute** per key set, so tokens with made-up key IDs can't make it hammer the publisher. Concurrent verifications that need a fetch share one.
3. When a fetch fails, it keeps using the set it fetched last, but for at most **15 minutes** after that fetch: a key the publisher removed stops being accepted within 15 minutes, also while the publisher can't be reached.
4. It fetches the set only from the URL it was configured with, never from a URL built from a token's `iss` or headers. The one exception is Next fetching a host's result keys, which also follows the redirects of §1.3.

Keys are rotated by publishing the new key next to the old one, signing with the new one, and removing the old one once no token signed with it can still be valid.

## 1.6 Transport

Every URL in this specification is HTTPS. How a page that shows a token's contents is served is in §3.3.

## 1.7 What each role implements

An identity provider:

1. An OpenID Connect provider whose `sub` is the member ID (§2).

A survey host:

1. Everything an identity provider implements: its own sign-in, whose `sub` is what Next sends back in the launch token.
2. A launch URL that verifies Next's launch token and opens the questionnaire (§3).
3. A redirect back to `return_url` with a result token signed with its private key, and the matching public keys: a published key set, or keys given to Eyra (§4.1, §4.3).
4. Recommended: the result webhook (§4.4).
