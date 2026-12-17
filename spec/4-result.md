# 4. Questionnaire result

Implemented by the **survey host**: it tells Next how a launch ended, with a signed result token, by redirect (§4.3) and recommended also by webhook (§4.4).

## 4.1 Result token

A JWT signed by the survey host with one of its result keys (§1.4, §1.5), with `typ` `questionnaire-result+jwt` and the claims of [`schemas/result-token.schema.json`](schemas/result-token.schema.json). Next doesn't accept shared-secret signatures (`HS256`): with those, Next would hold a key that can forge results.

| Claim | Value |
|---|---|
| `iss` | The host's issuer. |
| `aud` | Next's issuer: the `iss` of the launch token. |
| `sub` | As in the launch token. |
| `questionnaire_id` | As in the launch token. |
| `launch` | The launch token's `jti`. |
| `status` | `completed`, `incomplete` or `unavailable` (§4.2). |
| `reason` | Optional: the host's own code for the status, such as `screenout`, `quota_full`, `closed` or `not_selected`. |
| `jti` | A unique result ID. |
| `iat`, `exp` | Issued at, and expiry: `iat` + 5 minutes. The host signs a new token, with a new `jti`, for every delivery (§4.4). |

Next checks, in this order:

1. The header, by the rules of §1.4: `ES256` or `RS256`, `typ` `questionnaire-result+jwt`, no keys from the header.
2. The signature, against the result keys of the host whose issuer is `iss`, by the caching rules of §1.5. Results that arrive while Next has no usable key set are refused; the webhook's retries (§4.4) deliver them once the set can be fetched again.
3. `aud` is Next's issuer and `exp` has not passed (30 seconds of clock skew).
4. `launch` is a launch Next issued **to this host**, for this `sub` and this `questionnaire_id`. A result from another host for the same launch is refused.
5. A result Next already has for this `launch` and `status` is acknowledged as it is, without the next check.
6. `jti` has not been used before by this host (Next keeps used IDs until `exp` plus the 30 seconds of clock skew).

## 4.2 Status

The status says what Next does with the task, not why; the host's reason goes in `reason`.

| Status | Next | For example |
|---|---|---|
| `completed` | The task is done; rewards follow. | Finished — also when finished earlier at the host, outside Next. |
| `incomplete` | The task stays open; the participant can start again. | Stopped partway. |
| `unavailable` | The task ends without completion; the participant can't start again. | Not selected, questionnaire closed, screened out, quota full. |

Next stores and reports `reason` but never acts on it.

## 4.3 Return

The survey host redirects the participant to `return_url` with the result token as the query parameter `result`, added to any query `return_url` already has. Next records the result, then redirects to the assignment, so the token doesn't stay in the address bar.

## 4.4 Webhook

Recommended: the host also `POST`s a result token for every result to Next's result webhook URL (§1.3), with `Content-Type: application/jwt` and the token as the body. This records the result even when the participant never comes back (closed the app, lost the connection). The endpoint is in [`openapi/next.json`](openapi/next.json).

- Next answers `204` once the result is recorded, also for a result it already has.
- On any other answer or no answer, the host retries with backoff for at least 24 hours, signing a new result token for every attempt: a token's 5 minutes would run out long before the retries do. It stops at the first `204`.

The same result arriving twice (the same `launch` and `status`), by return and by webhook, is recorded once.

## 4.5 Several results for one task

A task can get several results: from the return and the webhook, from a participant who stops and starts again, or late, from a webhook retry. Next applies them by these rules, whatever order they arrive in:

- `completed` and `unavailable` are final. The first final result ends the task; no later result reopens or changes it.
- `incomplete` changes nothing once the task has a final result, and counts only for the task's newest launch.
- A host sends at most one final result per launch; it may send `incomplete` before it.
- A reward follows the task's first `completed`, once.
