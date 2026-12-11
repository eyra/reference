# 5. Later extensions

Not part of this version; added when a partner needs them.

## 5.1 Status query

A survey host may expose a status endpoint, so Next can catch up on a lost result: given a `sub` and a questionnaire ID, the latest status. Next would call it with client credentials issued by the host.

## 5.2 Launch by form `POST`

A per-host setting under which Next posts `launch_token` to the launch URL from an auto-submitting form instead of redirecting with it in the query string, keeping the token out of server logs, browser history and `Referer` headers. The token and the host's checks stay the same. Not in this version: the token is single-use and expires in 60 seconds, so a logged token can't be replayed, and the host removes it from the URL and sends no referrer (§3.3). `GET` is the simplest for a host to build.
