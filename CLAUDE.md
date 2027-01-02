# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this repo does

`appkit`, the Python library behind the jay-withers apps on the shared
Container Apps environment: security headers (`headers`), liveness and
readiness (`health`), the home-screen install manifest (`manifest`), the
passcode gate (`passcode`), Google or Microsoft sign-in beside it
(`googlesignin` and `microsoftsignin`, over the private `_signin`), the
read-only MCP server and its bearer-token gate
(`mcp`), secret resolution (`keyvault` for Key Vault,
`secretmanager` for Google Secret Manager), the nightly R2
backup (`backup`) and the restore from it (`restore`), the selfcheck loop (`selfcheck`), errors and, if asked, page timings to Sentry (`sentry`, with the private `_timings`) and the browser-test helpers
the apps' `tests/e2e/` use (`testing`). README.md has the table and
how an app pins it. Built on template-repo-base, whose tooling notes follow.

## Rules

- Every app pins a release, so a change ships to all of them on their next
  bump. Keep behaviour compatible, or use `feat!:` and bump every app in one
  sweep.
- A fix gets a regression test here.
- Never log a secret's value. Import the Azure and Google Cloud SDKs,
  the Sentry SDK, boto3 and pyrage inside functions only, never at module level (an app's pure
  code and tests must not need them).
- appkit reads an app's settings through the protocols (`PasscodeSettings`,
  `MicrosoftSettings`, `BackupSettings`), and calls the app's `settings()` and
  `secret()` on every use rather than capturing them, so a test that clears the
  app's caches sees the change.
- The apps' tests replace `googlesignin.urlopen` and `AUTHORIZE_URL` (and the
  `microsoftsignin` pair), so those names stay in each module, not `_signin`.
- `make test` and `make typecheck` run with every extra. `test_testing.py`'s
  browser tests skip without Chromium; `make e2e` installs it first, and CI
  installs it through ci-python's `playwright: true`. CI's `test / Test`
  is ci-python (`mise.toml`'s Python, which must stay the apps' runtime
  image's; mypy, ruff, and 90% floors on total and diff coverage). It is a
  required check.

## Tools

`mise.toml` pins every tool the hooks and CI need (python, pre-commit,
shellcheck). Install them with `mise install` (`make install` does it, then
wires up the hooks). The shared workflows (v1.26.0+) install the same versions
in CI, so a new tool goes in `mise.toml`, never only on your machine. A machine
is set up once with jay-withers/toolchain. There is no dev container.

## Commands

`make` with no target prints the self-documenting help (the default goal).

```bash
make install           # mise tools, pre-commit hooks and the venv with every extra
make test              # pytest
make typecheck         # mypy over src/ and tests/
make lint              # run all pre-commit hooks against every file
```

## Commit messages

Commits must follow [Conventional Commits](https://www.conventionalcommits.org/) — enforced by commitlint at commit-msg time. Examples: `feat: add health check endpoint`, `fix: correct retry backoff`, `chore: bump dependency`.

## Pre-commit config

Hooks are in `.pre-commit-config.yaml` at the repo root, all pinned by commit
SHA with the tag as a frozen comment. They're intentionally language-agnostic:
`pre-commit/pre-commit-hooks` basics (large-file / case-conflict /
merge-conflict / symlink / YAML / EOF / whitespace / line-ending / shebang
checks, and `no-commit-to-branch` which blocks direct commits to `main`),
`gitleaks` (secret scanning), `actionlint` (GitHub Actions linting),
`shellcheck` (shell scripts), `hadolint` (Dockerfile linting, with the
binary pinned in `mise.toml` so linting needs no Docker daemon — only
activates on repos that actually have a Dockerfile), and `commitlint`
(Conventional Commits, at the `commit-msg` stage). When a repo derived from
this template gains a language, add its formatter/linter hooks here rather
than replacing these.

## CI

Workflows are prefixed `ci-` (pull-request checks) or `cd-` (post-merge delivery):

- **ci-lint** (`.github/workflows/ci-lint.yml`): runs all linters
  on PRs to `main` via the `pre-commit` job, which calls the reusable workflow
  `jay-withers/workflows/.github/workflows/pre-commit.yml` (pinned by
  commit SHA, with the tag as a comment) rather than inlining the steps. Because
  it's a reusable-workflow call, the status-check context it reports on a PR is
  `pre-commit / Pre-commit` (`<caller job id> / <reusable job name>`), not the
  bare `pre-commit` job id — see the `CHECKS` note under GitHub repo settings.
  The reusable workflow's `terraform` input defaults to `false` and is left
  unset here. It runs `pre-commit run --all-files` directly against whatever
  `.pre-commit-config.yaml` the calling repo has, after installing every
  tool in `mise.toml`, so hooks like `hadolint` need no changes on the
  workflow side.
- **cd-tag** (`.github/workflows/cd-tag.yml`): auto-creates a semver tag (and a
  matching GitHub release) on every merge to `main` from the Conventional
  Commits since the last release, via the shared
  `jay-withers/workflows/.github/workflows/release.yml` reusable
  workflow (default bump: patch).

## Renovate

`renovate.json` extends the shared preset
`github>jay-withers/renovate` (see that repo for the policy: batched
Monday schedule, automerge of non-major dev deps/pins/digests via
`platformAutomerge` — which needs repo-level auto-merge, see GitHub repo
settings below — dependency dashboard, semantic commits, and the
`pre-commit` manager that keeps frozen hook revisions in
`.pre-commit-config.yaml` up to date), plus a local `autoApprove: true` so
those low-risk updates can clear the branch-protection review requirement.
Docker/GitHub Actions/Terraform/npm groupings are included in the shared
preset and activate automatically if a derived repo adds those ecosystems.

## GitHub repo settings

Settings that can't be templated as files — repo-level auto-merge (required
for `renovate.json`'s `platformAutomerge`), delete-branch-on-merge, and a
branch-protection ruleset requiring status checks and approving reviews —
aren't bootstrapped by anything in this template. A repo just created from
this template gets GitHub's defaults until it's added to `var.repos` in
[jay-withers/github-repos](https://github.com/jay-withers/github-repos)'
`terraform/terraform.tfvars` and applied — that Terraform root module is now
the single source of truth for these settings across every jay-withers repo,
this template included.

## Decisions not to re-litigate

Changes considered and declined, one line each: what, why not, and what
would change the answer. Reviews read this first, so they don't propose
them again.

- No shared AI client: each app calls its own cloud's models, and those APIs
  differ, so there is nothing to share.
- `appkit.mcp` serves read-only tools only: it marks every tool read-only, so an
  app registers none that changes anything. An app that needs Claude to change
  things is a new design, not a flag here.
- `/mcp` is POST only, with no server stream and no subscriptions: an open one
  would stop a Cloud Run service scaling to zero.
- `appkit.googlesignin` and `appkit.microsoftsignin` use the standard library, not
  an OAuth package: each is one redirect and one POST, and every app would carry
  the dependency.
- `/mcp` has the SDK's DNS-rebinding protection off: it guards an
  unauthenticated server on localhost, every request here needs a token no
  browser holds, and a host list would have to track every app's domains.
- `appkit.sentry` uses none of the SDK's integrations and never calls
  `sentry_sdk.init`: they add request data, local variables and breadcrumbs, and a
  global client would send whatever another library captures.
- Page timings have a second Sentry client, so that an error never waits behind them or
  loses its place in a full queue, and a rate limit on one doesn't stop the other.
- `_timings` wraps library methods itself (`http.client`, `urllib3`, `httpx`): the SDK's
  own hooks record URLs and need `sentry_sdk.init`.
