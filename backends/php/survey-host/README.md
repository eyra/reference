# Survey host (PHP)

A reference **survey host** for Next: it takes a launch from Next ([spec §3](../../../spec/3-launch.md)), shows a questionnaire, and returns a signed result by redirect and webhook ([spec §4](../../../spec/4-result.md)). If you are a survey company, this is the part that connects your questionnaire software to Next. A survey host is also the identity provider of its members ([spec §1.1](../../../spec/1-overview.md#11-roles)): the `sub` in a launch is the one your sign-in ([`../identity-provider/`](../identity-provider/README.md)) issued.

Tokens are signed and verified by a maintained library, [`firebase/php-jwt`](https://github.com/firebase/php-jwt), with an allowed-algorithm list (`ES256`, `RS256`). What the library doesn't decide (which key set to trust, how long to keep it, which claims must be there, and that a launch works once) is in `Launch.php`.

## What it does

| Spec | What this host does | File |
|---|---|---|
| §3.3 Checks, in order | 1. The header: `ES256` or `RS256`, `typ` `questionnaire-launch+jwt`, a `kid`; `jku`, `x5u`, `jwk` and `x5c` are ignored. 2. The signature, by php-jwt, against the key with that `kid` in Next's key set, fetched from the issuer this host was configured with; php-jwt refuses a header algorithm that isn't the key's, and RSA keys under 2048 bits. 3. `iss` and `aud`. 4. `exp`, by php-jwt, with 30 seconds of clock skew. 5. `jti` used once, remembered until `exp` plus the skew. A failed check shows an error page and **never redirects**. | `Launch.php` |
| §1.5 Next's key set | Kept for 5 minutes; fetched again for an unknown `kid` at most once a minute, by one request while others wait for it; a set fetched more than 15 minutes ago is used for nothing, also while fetching fails. | `Launch.php` |
| §3.3 After the checks | Takes the token out of the address bar by redirecting to its own URL, and serves the questionnaire with `Referrer-Policy: no-referrer`. That URL alone doesn't open the questionnaire: the launching browser gets a secret in an `HttpOnly`, `SameSite=Lax` cookie for that URL, and showing or answering without it is refused. | `SurveyHost.php` |
| §3.4 The host decides | A closed questionnaire goes straight back as `unavailable` (`reason` `closed`); one the member already finished here as `completed`. | `SurveyHost.php` |
| §4.1, §4.2 Result token | `iss`, `aud` (the launching Next's issuer), `sub`, `questionnaire_id`, `launch`, `status`, an optional `reason`, a new `jti`, 5 minutes to live, signed `RS256` by php-jwt with `kid` and `typ` `questionnaire-result+jwt`. Submit gives `completed`, Stop for now `incomplete`, Screen me out `unavailable` with `reason` `screenout`. | `Result.php` |
| §4.3 Return | Redirects to `return_url` with the result token as `result`, keeping any query `return_url` has. | `Result.php` |
| §4.4 Webhook | Posts a result token to Next's webhook (`Content-Type: application/jwt`) before the return. If Next doesn't answer `204`, the webhook worker retries with backoff (1 second, doubling up to an hour) for 24 hours, each time with a new token, and stops at the first `204`. | `Result.php`, `webhook-worker.php` |
| §1.5 Result keys | Publishes its public key at `/.well-known/jwks.json`. | `SurveyHost.php`, `../common/Keys.php` |

## Endpoints

Under `<PUBLIC_URL>/php/survey`, its audience and issuer:

| Method | Path | |
|---|---|---|
| `GET` | `/launch?launch_token=…` | The launch URL |
| `GET` | `/questionnaire/<id>` | The questionnaire, for the launching browser |
| `POST` | `/questionnaire/<id>` | An answer: `action` is `complete`, `stop` or `screenout` |
| `GET` | `/.well-known/jwks.json` | Its result keys |

## Registering in Next

Eyra registers the host in Next ([spec §1.3](../../../spec/1-overview.md#13-setup)) with:

| | |
|---|---|
| launch URL | `<PUBLIC_URL>/php/survey/launch` |
| audience | `<PUBLIC_URL>/php/survey` |
| issuer | `<PUBLIC_URL>/php/survey` |
| result keys | `<PUBLIC_URL>/php/survey/.well-known/jwks.json` |

The host needs each Next environment's issuer, in `NEXT_ENVIRONMENTS` (see [`../README.md`](../README.md)). Next's key set is at `<issuer>/.well-known/jwks.json` and its webhook at `<issuer>/api/alliance/results`, unless `webhook_url` says otherwise. A launch is accepted only from one of these issuers, and its result goes back to that same Next.

## What it leaves out

It is an example, not a product:

- Its questionnaire is two questions whose answers go nowhere, and every member may take every questionnaire that isn't closed (`CLOSED_QUESTIONNAIRES`).
- One RSA key per server, made on first use, and no key rotation.
- It keeps its state in one SQLite file. That is enough for one server; several servers need a shared database, so a launch ID used at one is refused at the others.
