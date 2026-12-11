# Reference identity provider and survey host for Next

How an outside party brings its members and questionnaires to Next, as a specification, conformance tests and working reference backends. Centerdata is the first partner, as both an identity provider and a survey host; this repository is the reference for both roles. It lets Next's dev and staging environments run the whole path without a partner, and shows survey companies what to build.

| Folder | |
|---|---|
| [`spec/`](spec/README.md) | **The specification**: what an identity provider and a survey host do, in prose with stable section numbers ("spec §3.3"), with JSON Schemas and OpenAPI for the shapes. |
| [`conformance/`](conformance/README.md) | Conformance tests, in Go: black-box HTTP tests of the specification, run in CI against every backend here and runnable against a partner's own. |
| [`backends/php/`](backends/php/README.md) | A reference backend in plain PHP: an [identity provider](backends/php/identity-provider/README.md) at `/php/idp` and a [survey host](backends/php/survey-host/README.md) at `/php/survey`. |

## The rule

**A change to the specification lands in `spec/` first, with its conformance tests, in one pull request; Next follows.** The backends here pass the conformance tests on every pull request; Next's own tests check its side against the same specification.

## Hosting

One Fly app, [`fly.toml`](fly.toml), for Next's dev and staging only, with fake data. It is never registered in Next's production.

## Working here

Branches, pull requests into `master`, one independent review per pull request, CI green and a human approval before merging.
