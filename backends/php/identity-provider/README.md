# Identity provider (PHP)

A reference **identity provider** for Next: an OpenID Connect provider whose `sub` is the member ID, as [spec §2](../../../spec/2-sign-in.md) asks. If you are a survey company, this is your members' sign-in, the part of the specification that lets Next recognise your members; your survey host ([`../survey-host/`](../survey-host/README.md)) gets the same `sub` back in every launch.

All of it is in [`IdentityProvider.php`](IdentityProvider.php). The JWT and key code it uses is in [`../common/`](../common/).

## What it does

| Spec | What this provider does | In `IdentityProvider.php` |
|---|---|---|
| §2.1 Discovery | Serves `/.well-known/openid-configuration` with its endpoints, `S256` PKCE, `client_secret_post` and `client_secret_basic`. | `configuration()` |
| §2.1 Authorization request | Accepts only a registered client with its registered redirect URI, `response_type=code`, `scope` with `openid` and a PKCE `S256` challenge. Anything else gets an error page, **never a redirect**. Remembers `state`, `nonce` and the challenge for 10 minutes. | `authorize()` |
| — Sign-in page | A test sign-in: the member types the `sub` and email to sign in with. Your real sign-in goes here; the specification doesn't say how members sign in, only what the ID token says. | `authorize()`, `signIn()` |
| §2.1 Redirect back | Sends the member to the client's redirect URI with a one-time `code` (60 seconds) and the `state`. | `signIn()` |
| §2.1 Token endpoint | Authenticates Next with its client secret (in a `Basic` header or in the form, compared in constant time; a malformed header gets 401), takes the code so it works once, checks the redirect URI and the PKCE verifier, and returns an ID token. | `token()`, `authenticateClient()` |
| §2.2 ID token | `iss`, `aud` (Next's client ID), `sub`, `email`, `email_verified: true`, `nonce`, `iat`, `exp` (5 minutes), signed `RS256`. | `idToken()` |
| §2.3 Member ID | Accepts only a `sub` of letters, digits, `.`, `_` and `-`. A real provider issues one stable `sub` per member and never reassigns it. | `signIn()` |
| §1.5 Key set | Publishes its public key at `/.well-known/jwks.json` (the discovery document's `jwks_uri`). | `handle()` |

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
- One RSA key per server, made on first use, and no key rotation.
- No refresh tokens, consent screen or userinfo endpoint: Next uses only the ID token (spec §2.3).
