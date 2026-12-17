# Conformance tests

Black-box HTTP tests of the [specification](../spec/README.md), like the OpenID Foundation's conformance suite for OpenID Connect. They talk to an identity provider and a survey host only through the HTTP of the specification, and play Next's side with a fake Next. Every test names the spec section it checks. The shapes of tokens, key sets and responses are checked against the specification's JSON Schemas and OpenAPI documents in [`../spec/`](../spec/), so prose, schemas and tests can't drift.

CI runs them against every backend in [`../backends/`](../backends/) on every pull request.

| File | Spec |
|---|---|
| [`identity_provider_test.go`](identity_provider_test.go) | §2 Sign-in |
| [`survey_host_test.go`](survey_host_test.go) | §1.4, §1.5 tokens and key sets, §3 Launch, §4 Result |
| [`next_test.go`](next_test.go) | The fake Next: its key set, launch tokens and result webhook |
| [`driver_test.go`](driver_test.go) | The two steps on a backend's own pages, see below |

Written in Go with the standard library and one package, [`jsonschema`](https://github.com/santhosh-tekuri/jsonschema) for the JSON Schemas.

## Running them

Go 1.25 or later.

```sh
conformance/run.sh php            # against backends/php, started and stopped for you
```

Against any other identity provider and survey host, start it configured as below and run:

```sh
cd conformance
IDENTITY_PROVIDER_ISSUER=https://idp.example \
SURVEY_HOST_URL=https://host.example \
  go test -count=1 -v ./...
```

To hand them to someone without Go, build one binary: `go test -c -o conformance` (any `GOOS`/`GOARCH`), and run it with a copy of `spec/` in its working directory, or `SPEC_DIR` pointing at one. The binary drives the sign-in and questionnaire pages of this repository's backends (see [the driver](#the-driver)); for other pages, adapt the driver, which takes Go.

| Variable | Default | |
|---|---|---|
| `IDENTITY_PROVIDER_ISSUER` | — | The identity provider's issuer; discovery is under it. |
| `SURVEY_HOST_URL` | — | The survey host's base URL. |
| `SURVEY_HOST_LAUNCH_URL` | `<SURVEY_HOST_URL>/launch` | Its launch URL. |
| `SURVEY_HOST_AUDIENCE`, `SURVEY_HOST_ISSUER` | `<SURVEY_HOST_URL>` | Its audience and issuer. |
| `SURVEY_HOST_JWKS_URL` | `<SURVEY_HOST_URL>/.well-known/jwks.json` | Its result keys, as registered in Next. The tests follow redirects from it as Next does (spec §1.3). |
| `SURVEY_HOST_WEBHOOK` | `on` | `off` for a host without the (recommended) webhook of spec §4.4. |
| `WEBHOOK_RETRY_WAIT` | `10` | Seconds to wait for a webhook retry to arrive. |
| `NEXT_URL` | `http://127.0.0.1:4900` | The fake Next's issuer, as the backend reaches it. |
| `NEXT_LISTEN` | `NEXT_URL`'s host and port | Where the fake Next listens, when that differs: for a backend elsewhere, put an HTTPS tunnel at `NEXT_URL` in front of, say, `:4900`. |
| `CLIENT_ID`, `CLIENT_SECRET` | `next`, `conformance-secret` | Next's client at the identity provider. |
| `CLOSED_QUESTIONNAIRE` | `closed` | A questionnaire ID the survey host treats as closed. |
| `REFERENCE_BEHAVIOUR` | off | `on` also checks what this repository's backends do beyond the specification (tests named "reference: …"). `run.sh` turns it on. |
| `SPEC_DIR` | `spec` if there is one here, else `../spec` | The specification's folder. |

Configure the backend under test with the fake Next as its only Next: issuer `NEXT_URL`, client `CLIENT_ID` with `CLIENT_SECRET` and redirect URI `<NEXT_URL>/auth/callback`, and result webhook `<NEXT_URL>/api/alliance/results`. The fake Next keeps its keys in `.next-keys.json`, so a backend still running from an earlier run keeps working.

A run takes a little over a minute: the key-rotation test (spec §1.5) waits for a minute to pass since the host last fetched Next's key set, because a host may refetch it only once a minute.

## The driver

The specification doesn't say what a sign-in page or a questionnaire looks like. The tests that have to sign in or answer a questionnaire go through two functions in [`driver_test.go`](driver_test.go), which know the pages of this repository's backends: `driveSignIn` takes an authorization request to a redirect back to Next, and `driveAnswer` answers a questionnaire so that it ends in a given status. To test your own backend, change them for your pages.

## What they don't test

- How long Next's key set may be used (spec §1.5: 5 minutes, then at most 15 while fetching fails). That needs a clock the tests can move, and a black-box test of a running server doesn't have one.
- That used launch IDs survive a restart (spec §3.3).
- A host that serves several Next environments (spec §1.3), or one that gives its result keys to Eyra instead of publishing them (spec §1.3).
- How a host gets from its launch URL to its questionnaire: the tests expect one redirect.
- Next's own side of the specification: §4.1's checks of a result and §4.5. Those are Next's tests, in Next's repository.
