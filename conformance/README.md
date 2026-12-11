# Conformance tests

Black-box HTTP tests of the [specification](../spec/README.md), like the OpenID Foundation's conformance suite for OpenID Connect: they talk to an identity provider and a survey host only through the HTTP of the specification, playing Next's side with a fake Next. Every test names the spec section it checks, and the shapes of tokens, key sets and responses are checked against the specification's JSON Schemas and OpenAPI documents in [`../spec/`](../spec/), so prose, schema and tests can't drift.

CI runs them against every backend in [`../backends/`](../backends/), on every pull request.

| File | Spec |
|---|---|
| [`tests/identity-provider.test.mjs`](tests/identity-provider.test.mjs) | §2 Sign-in |
| [`tests/survey-host.test.mjs`](tests/survey-host.test.mjs) | §1.5 key sets, §3 Launch, §4 Result |

## Running them

Node 22 or later.

```sh
cd conformance && npm ci && cd ..
conformance/run.sh php            # against backends/php, started and stopped for you
```

Against any other identity provider and survey host, start it configured as below and run:

```sh
cd conformance
IDENTITY_PROVIDER_ISSUER=https://idp.example \
SURVEY_HOST_URL=https://host.example \
  npm test
```

| Variable | Default | |
|---|---|---|
| `IDENTITY_PROVIDER_ISSUER` | — | The identity provider's issuer; discovery is under it. |
| `SURVEY_HOST_URL` | — | The survey host's base URL. |
| `SURVEY_HOST_LAUNCH_URL` | `<SURVEY_HOST_URL>/launch` | Its launch URL. |
| `SURVEY_HOST_AUDIENCE`, `SURVEY_HOST_ISSUER` | `<SURVEY_HOST_URL>` | Its audience and issuer. |
| `SURVEY_HOST_JWKS_URL` | `<SURVEY_HOST_URL>/.well-known/jwks.json` | Its result keys. |
| `NEXT_URL` | `http://127.0.0.1:4900` | Where the fake Next listens: its issuer. |
| `CLIENT_ID`, `CLIENT_SECRET` | `next`, `conformance-secret` | Next's client at the identity provider. |
| `CLOSED_QUESTIONNAIRE` | `closed` | A questionnaire ID the survey host treats as closed. |

The backend under test is configured with the fake Next as its only Next: issuer `NEXT_URL`, client `CLIENT_ID` with `CLIENT_SECRET` and redirect URI `<NEXT_URL>/auth/callback`, result webhook `<NEXT_URL>/api/alliance/results`. The fake Next keeps its keys in `.next-keys.json`, so a backend that is still running from an earlier run keeps working.

## The driver

The specification doesn't say what a sign-in page or a questionnaire looks like. The tests that have to sign in or answer a questionnaire do it through [`lib/driver.mjs`](lib/driver.mjs), which knows the pages of this repository's backends. To test your own, give it a driver with the same functions for your pages.

## What they don't test

- How long Next's key set is used (spec §1.5: 5 minutes, then at most 15 while fetching fails): that needs a clock the tests can move, which a black-box test of a running server doesn't have. The tests do check that an unknown `kid` refetches at most once a minute and that concurrent launches share one fetch.
- That used launch IDs survive a restart.
- Next's own side of the specification (§4.1's checks of a result, §4.5): those are Next's tests, in Next's repository.
