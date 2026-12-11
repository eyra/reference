# Specification: identity providers and survey hosts for Next

**Status:** Draft, for review with partners, starting with Centerdata (LISS panel and Quest)
**Owner:** Eyra
**Decision:** ADR 0004 in Next (`eyra/mono`, `core/docs/architecture/mobile/decisions/0004-integrate-panels-and-survey-hosts-through-one-contract.md`)

This is the canonical specification of what an outside party implements to bring its members and questionnaires to Next: an **identity provider** that signs members in to Next, and a **survey host** that runs the questionnaires they fill in. Every partner implements the same specification; nothing in it is specific to one partner. Next's own design (how it stores members, imports them, schedules tasks) is in Next's repository, not here.

## Sections

The section numbers are stable: code, tests and other documents cite them as "spec §3.3". A section that is dropped keeps its number, marked as withdrawn; a new one gets the next free number.

| § | File | What it covers | Who implements it |
|---|------|----------------|-------------------|
| 1 | [Overview](1-overview.md) | Roles, terms, what is registered in Next, the JWT rules every token follows | everyone |
| 2 | [Sign-in](2-sign-in.md) | OpenID Connect sign-in whose `sub` is the member ID | identity provider |
| 3 | [Questionnaire launch](3-launch.md) | Next's launch token and what the survey host checks | survey host |
| 4 | [Questionnaire result](4-result.md) | The host's result token, statuses, return and webhook | survey host |
| 5 | [Later extensions](5-extensions.md) | Not part of this version | — |

A survey host is always also the identity provider of the members it serves (§1.1), so a survey host implements §2, §3 and §4.

## Machine-readable parts

Prose is where the intent and the rules are. The shapes are also in JSON, so the conformance tests check against the same definitions and the two can't drift:

| File | Shape |
|------|-------|
| [`schemas/jwt-header.schema.json`](schemas/jwt-header.schema.json) | The header of a launch or result token (§1.4) |
| [`schemas/launch-token.schema.json`](schemas/launch-token.schema.json) | The claims of Next's launch token (§3.2) |
| [`schemas/result-token.schema.json`](schemas/result-token.schema.json) | The claims of a result token, by return or webhook (§4.1) |
| [`schemas/id-token.schema.json`](schemas/id-token.schema.json) | The claims of the sign-in's ID token (§2.2) |
| [`schemas/jwks.schema.json`](schemas/jwks.schema.json) | A published key set (§1.5) |
| [`schemas/openid-configuration.schema.json`](schemas/openid-configuration.schema.json) | The sign-in's discovery document (§2.1) |
| [`schemas/token-response.schema.json`](schemas/token-response.schema.json) | The sign-in's token endpoint response (§2.1) |
| [`openapi/identity-provider.json`](openapi/identity-provider.json) | The identity provider's HTTP endpoints |
| [`openapi/survey-host.json`](openapi/survey-host.json) | The survey host's HTTP endpoints |
| [`openapi/next.json`](openapi/next.json) | Next's endpoints a survey host uses |

When prose and JSON disagree, the prose is right and the JSON is a bug.

## Conformance

[`../conformance/`](../conformance/) holds the conformance tests: black-box HTTP tests of every rule in this specification that can be observed from outside. They run in CI against every reference implementation in this repository, and a partner can run them against its own.

## Changing the specification

A change lands here first, with its conformance tests, in one pull request; Next follows. Changes to the specification are Eyra's to version.

## Where it came from

This specification started as the external part of Next's "Integration contract for panels and survey hosts" (December 2026, in `eyra/mono` at `core/docs/architecture/panels/contract.md`). Sections 2 to 4 keep that contract's interface numbers; its §1, enrollment by CSV, stays in Next's documentation, with Next's own design: how Next stores members and their email addresses, imports them, and applies results.

What this specification says that the contract left open, made explicit when it moved:

- §1.3: a host may serve several Next environments, and keeps them apart.
- §1.4: RSA keys of at least 2048 bits ([RFC 7518 §3.3](https://datatracker.ietf.org/doc/html/rfc7518#section-3.3)).
- §1.5: the key-set caching rules hold in both directions; concurrent verifications share one fetch; keys rotate by publishing the new key first.
- §2.1, §2.2: the OpenID Connect details: client authentication, single-use codes, errors, the token response, `nonce`, and ID tokens signed `RS256` with a `kid` (as advised to Centerdata in August 2026).
- §3.3: used launch IDs are kept also across restarts.
- §4.3: the result is added to any query `return_url` already has.
- §4.4: the webhook's URL, and that retries stop at the first `204`.
