# PHP backend

One PHP application with the two roles of the [specification](../../spec/README.md), kept apart in the code:

| Part | Path on the server | Code | README |
|---|---|---|---|
| Identity provider (spec §2) | `/php/idp` | [`identity-provider/`](identity-provider/) | [README](identity-provider/README.md) |
| Survey host (spec §3, §4) | `/php/survey` | [`survey-host/`](survey-host/) | [README](survey-host/README.md) |

They share only [`common/`](common/) (keys, HTTP, the store), [`config.php`](config.php) and the entry point [`public/index.php`](public/index.php), which sends each request to a part by its path. Each part has its own signing key.

PHP 8.4 or later, with the `openssl` and `pdo_sqlite` extensions that most PHP installations have. The cryptography is left to maintained libraries, installed with Composer at the versions in [`composer.lock`](composer.lock):

| Library | Used by | For |
|---|---|---|
| [`league/oauth2-server`](https://oauth2.thephpleague.com/) | identity provider | OAuth 2.0: the Authorization Code grant, PKCE, client authentication, codes |
| [`steverhoades/oauth2-openid-connect-server`](https://github.com/steverhoades/oauth2-openid-connect-server) | identity provider | OpenID Connect on top: the ID token |
| [`firebase/php-jwt`](https://github.com/firebase/php-jwt) | survey host | verifying launch tokens, with an allowed-algorithm list, and signing results |
| [`nyholm/psr7`](https://github.com/Nyholm/psr7), [`nyholm/psr7-server`](https://github.com/Nyholm/psr7-server) | identity provider | the PSR-7 requests and responses league/oauth2-server works with |

## Running it

```sh
(cd backends/php && composer install)
NEXT_ENVIRONMENTS='[{"issuer":"http://localhost:4000","client_id":"next","client_secret":"a-secret","redirect_uri":"http://localhost:4000/auth/centerdata/callback"}]' \
  backends/php/bin/serve
```

[`bin/serve`](bin/serve) starts PHP's built-in web server on `PORT` (default 8080) and the [webhook worker](survey-host/webhook-worker.php) that retries webhooks in the background. Open `http://localhost:8080/` for the URLs. The built-in server is enough for development and testing with fake data; behind another web server, send every request to `public/index.php` and run the worker next to it.

## Configuration

| Variable | Default | |
|---|---|---|
| `NEXT_ENVIRONMENTS` | `[]` | The Next environments served, as a JSON list. Each has Next's `issuer`; the client registration at the identity provider, `client_id`, `client_secret` and `redirect_uri`; and optionally the result webhook's `webhook_url`, by default `<issuer>/api/alliance/results`. |
| `PUBLIC_URL` | `http://localhost:8080` | This server's base URL as browsers and Next reach it. The identity provider's issuer is `<PUBLIC_URL>/php/idp`; the survey host's audience and issuer are `<PUBLIC_URL>/php/survey`. |
| `CLOSED_QUESTIONNAIRES` | `closed` | Comma-separated questionnaire IDs that are closed: a launch of one returns `unavailable` (spec §3.4). Any other ID is an open questionnaire. |
| `DATA_DIR` | `backends/php/data` | Where the SQLite file with keys, sessions, used launch IDs and webhook retries goes. |
| `PORT` | `8080` | For `bin/serve`. |

## Testing it

```sh
conformance/run.sh php
```

See [`../../conformance/README.md`](../../conformance/README.md).

## Deploying to Fly

For Next's dev and staging only, with fake data; never registered in production. The app is in [`../../fly.toml`](../../fly.toml), built from [`Dockerfile`](Dockerfile).

```sh
fly apps create eyra-reference --org eyra
fly volumes create reference_data --region fra --size 1 --app eyra-reference
fly secrets set --app eyra-reference NEXT_ENVIRONMENTS='[{"issuer":"https://<next-host>","client_id":"…","client_secret":"…","redirect_uri":"https://<next-host>/auth/centerdata/callback"}, …]'
# One machine: the store is one SQLite file on one volume, and the webhook worker runs beside it
fly deploy --ha=false
```

The app's `NEXT_ENVIRONMENTS` secret lists the Next environments it serves. Each of them needs, in Next:

1. **Its Centerdata sign-in pointed at this identity provider:** `CENTERDATA_SITE` = `<PUBLIC_URL>/php/idp`, with the client from `NEXT_ENVIRONMENTS` in `CENTERDATA_CLIENT_ID` and `CENTERDATA_CLIENT_SECRET`, and `centerdata_sign_in` added to `ENABLED_APP_FEATURES`, keeping the flags already there. This replaces that environment's Centerdata test sign-in (`messpanel.test.centerdata.nl`): Next has one Centerdata sign-in per environment.
2. **A `SIGNING_KEY`**, so that Next signs launches and publishes its key set: a base64-encoded PEM EC P-256 private key, for example `openssl ecparam -name prime256v1 -genkey -noout | base64`.
3. **The survey host registered as an Alliance** of an organisation, with `centerdata` as its identity provider, a name, and the values in [`survey-host/README.md`](survey-host/README.md#registering-in-next).
