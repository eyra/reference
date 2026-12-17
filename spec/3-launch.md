# 3. Questionnaire launch

Implemented by the **survey host**: Next sends a signed-in participant to the host with a launch token. The launch is not a sign-in: the participant is already signed in to Next, and the host doesn't need a session of its own for them, as the launch token says who they are. A launch works however long ago the member signed in.

## 3.1 Flow

1. A signed-in participant taps **Start** on a questionnaire task.
2. Next creates a launch token (§3.2) and redirects the participant's browser (`GET`) to the host's launch URL with the token as the query parameter `launch_token`. Next only launches in a session that the survey host's own sign-in (§2) started.
3. The host verifies the token (§3.3), decides whether the participant may take the questionnaire (§3.4), and opens it, however it likes.
4. When the participant finishes or stops, the host sends them back to the token's `return_url` with a result (§4).

The launch URL is in [`openapi/survey-host.json`](openapi/survey-host.json).

## 3.2 Launch token

A JWT signed by Next (§1.4) with `typ` `questionnaire-launch+jwt`, with the claims of [`schemas/launch-token.schema.json`](schemas/launch-token.schema.json):

| Claim | Value |
|---|---|
| `iss` | Next's issuer. |
| `aud` | The survey host's audience. |
| `sub` | The member ID: the `sub` the host's own sign-in issued for this participant (§2.3). |
| `questionnaire_id` | The questionnaire ID from the task. |
| `return_url` | Where the host sends the participant back to (§4.3). |
| `jti` | A unique launch ID. The host echoes it in the result as `launch`. |
| `iat`, `exp` | Issued at, and expiry: `iat` + 60 seconds. |

## 3.3 What the survey host checks

In this order:

1. The header: `alg` is `ES256` or `RS256` — never `none` or an `HS*` algorithm, whatever the token says — and `typ` is `questionnaire-launch+jwt`. The host ignores any `jku`, `x5u`, `jwk` or `x5c` header (§1.4).
2. The signature, against the key in Next's key set with the header's `kid`, by the caching rules of §1.5. The host fetches the key set from Next's issuer as configured at the host (`<issuer>/.well-known/jwks.json`), never from a URL built from the token's own `iss`.
3. `iss` is Next's issuer and `aud` is the host's own audience.
4. `exp` has not passed (at most 30 seconds of clock skew).
5. `jti` has not been used before. The host keeps used IDs until `exp` plus the 30 seconds of clock skew, also across restarts.

If any check fails, the host shows its own error page and does **not** redirect: an unverified `return_url` can't be trusted.

Once the token checks out, the host removes it from the address bar, by redirecting to its own URL without `launch_token`, and serves the questionnaire with `Referrer-Policy: no-referrer`. The token is signed, not encrypted: it shows the `sub` and the questionnaire to anyone who later reads the URL.

## 3.4 The host decides

The host stays in control: at every launch it decides whether this participant may take this questionnaire.

- If the token is valid but the participant can't take the questionnaire (not selected, closed, quota full), the host sends them straight back to `return_url` with status `unavailable` (§4.2).
- If the participant already finished it at the host, outside Next, the status is `completed`.
