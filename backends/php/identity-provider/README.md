# Identity provider (PHP)

A reference **identity provider** for Next: an OpenID Connect provider whose `sub` is the member ID, as [spec §2](../../../spec/2-sign-in.md) asks. If you are a survey company, this is your members' sign-in, the part of the specification that lets Next recognise your members; your survey host ([`../survey-host/`](../survey-host/README.md)) gets the same `sub` back in every launch.

It is built on two maintained libraries, so it does none of the OAuth or token cryptography itself:

- [`league/oauth2-server`](https://oauth2.thephpleague.com/): OAuth 2.0, with the Authorization Code grant, PKCE, client authentication, and encrypted single-use authorization codes;
- [`steverhoades/oauth2-openid-connect-server`](https://github.com/steverhoades/oauth2-openid-connect-server): the OpenID Connect layer on top, the ID token.

What a provider decides for itself is in this folder:

| File | |
|---|---|
| [`IdentityProvider.php`](IdentityProvider.php) | The endpoints: discovery, key set, sign-in page, and the calls into the authorization server |
| [`Repositories.php`](Repositories.php) | Where the library finds clients (one per Next environment), scopes and members, and keeps codes |
| [`Entities.php`](Entities.php) | The client, scope, code, token and member the library works with |
| [`IdTokenResponse.php`](IdTokenResponse.php) | The library's ID token with this provider's issuer and the request's `nonce` |

## What it does

| Spec | What this provider does | Where |
|---|---|---|
| §2.1 Discovery | Serves `/.well-known/openid-configuration` with its endpoints, `S256` PKCE, `client_secret_post` and `client_secret_basic`. | `IdentityProvider::configuration()` |
| §2.1 Authorization request | Accepts only a registered client with exactly its registered redirect URI (string match, no wildcards; also no other port on a loopback address, which the library would allow), a PKCE `S256` challenge and `scope` with `openid`. Those failures get an error page, **never a redirect**; the library sends other errors back to the registered redirect URI with `error`. Remembers the request, with its `state` and `nonce`, for 10 minutes. | `IdentityProvider::authorize()`, then the library |
| — Sign-in page | A test sign-in: the member types the `sub` and email to sign in with. Your real sign-in goes here; the specification doesn't say how members sign in, only what the ID token says. | `IdentityProvider::authorize()`, `signIn()` |
| §2.1 Redirect back | The library sends the member to the redirect URI with a single-use `code` (60 seconds) and the `state`. | `completeAuthorizationRequest()` (library) |
| §2.1 Token endpoint | The library authenticates Next with its client secret (`Basic` header or form; this provider compares it in constant time), takes the code so it works once, checks the redirect URI and the PKCE verifier, and returns the tokens. | `respondToAccessTokenRequest()` (library), `Clients`, `AuthCodes` |
| §2.2 ID token | `iss`, `aud` (Next's client ID), `sub`, `email`, `email_verified: true`, `nonce`, `iat`, `exp` (5 minutes), signed `RS256` with `kid` in the header. | `IdTokenResponse`, `Member` |
| §2.3 Member ID | Accepts only a `sub` of letters, digits, `.`, `_` and `-`. A real provider issues one stable `sub` per member and never reassigns it. | `IdentityProvider::signIn()` |
| §1.5 Key set | Publishes its public key, `kid` and all, at `/.well-known/jwks.json` (the discovery document's `jwks_uri`). | `IdentityProvider::handle()`, `../common/Keys.php` |

## Endpoints

Under `<PUBLIC_URL>/php/idp`, its issuer:

| Method | Path | |
|---|---|---|
| `GET` | `/.well-known/openid-configuration` | Discovery |
| `GET` | `/.well-known/jwks.json` | Its public key |
| `GET` | `/authorize` | Authorization request: the sign-in page |
| `POST` | `/authorize` | The sign-in form |
| `POST` | `/token` | Code for ID token |

## Registering Next as a client

One client per Next environment, in `NEXT_ENVIRONMENTS` (see [`../README.md`](../README.md)): `client_id`, `client_secret` and Next's `redirect_uri`, `<Next's issuer>/auth/<provider>/callback`. Eyra gives you the redirect URI and registers your issuer in Next ([spec §1.3](../../../spec/1-overview.md#13-setup)).

## What it leaves out

It is an example, not a product:

- No passwords: it believes any `sub` and email typed into it, and always says the email is verified. Yours signs members in for real, and says `email_verified: true` only for an address it verified.
- One RSA key per server, made on first use, and no key rotation. Give every key a `kid` from the first one on: rotating is then publishing one more key, not a change in your tokens.
- No refresh tokens, consent screen or userinfo endpoint: Next uses only the ID token (spec §2.3).
- league/oauth2-server doesn't carry the `nonce` from the authorization request to the token request; `AuthCodes` keeps it with the code, and `IdTokenResponse` puts it in the ID token.
