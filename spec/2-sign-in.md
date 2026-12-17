# 2. Sign-in

Implemented by the **identity provider**. Next signs a member in through it; the `sub` it issues is the member ID everywhere in this specification, including in Next's launch tokens (§3.2).

## 2.1 Protocol

- [OpenID Connect](https://openid.net/specs/openid-connect-core-1_0.html), Authorization Code flow, with [PKCE](https://datatracker.ietf.org/doc/html/rfc7636) (`S256`).
- Discovery at `<issuer>/.well-known/openid-configuration` ([OpenID Connect Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)), with at least the fields of [`schemas/openid-configuration.schema.json`](schemas/openid-configuration.schema.json).
- One client registration per Next environment, with that environment's redirect URI. Next authenticates at the token endpoint with its client secret, by `client_secret_post` or `client_secret_basic`: the provider supports at least one and lists it in discovery's `token_endpoint_auth_methods_supported`.
- The provider never redirects to a redirect URI that isn't registered for the client, or for a client it doesn't know: it shows an error instead. Other errors in an authorization request go back to the registered redirect URI with `error` ([RFC 6749 §4.1.2.1](https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2.1)), or to an error page.
- An authorization code works once, for the redirect URI and PKCE challenge it was issued with.
- The token response has the shape of [`schemas/token-response.schema.json`](schemas/token-response.schema.json). Next uses only its ID token.
- The same flow serves web and the mobile app: Next runs it server-side.

The endpoints are in [`openapi/identity-provider.json`](openapi/identity-provider.json). A maintained OAuth 2.0 server with an OpenID Connect layer does all of this; for example, in PHP: `league/oauth2-server` with `steverhoades/oauth2-openid-connect-server`, as in the reference identity provider. Whatever you use, configure it so that redirect URIs match exactly, PKCE is required with `S256`, and ID tokens are signed `RS256` with a `kid`.

## 2.2 ID token

Signed `RS256`, with the `kid` of its key from the provider's `jwks_uri` in the header (Next's OpenID Connect client accepts `RS256` ID tokens), with the claims of [`schemas/id-token.schema.json`](schemas/id-token.schema.json):

| Claim | Value |
|---|---|
| `iss` | The provider's issuer, as in its discovery document. |
| `aud` | Next's client ID. |
| `sub` | The **member ID**: stable, never reassigned. |
| `email` | The member's email address. Several members may share one, such as a family. |
| `email_verified` | `true`. Next refuses a sign-in without a verified email. |
| `nonce` | The authorization request's `nonce`, when it had one. |
| `iat`, `exp` | Issued at and expiry. |

## 2.3 The member ID

- The `sub` contains only letters, digits, `.`, `_` and `-`, and the local part of the member's email, a `+` and the `sub` together are at most 64 characters (`jan` + `+` + `12345` for `jan@example.nl`), so Next can store the address as `<name>+<sub>@<domain>`. Next refuses a sign-in that breaks either rule.
- Next finds the member by `sub`, never by email, so a shared or changed email address doesn't change who they are.
- The provider's `sub` for a member is the one a survey host gets back in a launch token (§3.2).

Next uses only the ID token. It doesn't keep or use the provider's access token, so the provider's own APIs are never part of this specification.
