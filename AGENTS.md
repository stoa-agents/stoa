# Working on Stoa

- Run `scripts/verify.sh` (or `scripts/verify.ps1`) first; `--quick` for fmt and clippy only.
- Before committing, run `scripts/privacy-scan.sh` (or `.ps1`). Build the private deny-list with `scripts/denylist-build.sh` (or `.ps1`).
- Set the repo-local author identity `Stoa <stoa@users.noreply.github.com>`.
- Verification needs a Linux machine with Docker: `scripts/verify.sh`, or `scripts/verify.sh --remote <ssh-host>`. `--remote` sends the files git knows; `git add` new files first (ignored files are never sent).
- To run one thing in the build container instead of every stage: `scripts/verify.sh [--remote <ssh-host>] -- cargo test -p stoa --test knock <name>`.
- The OpenBot module test is opt-in: set `STOA_TEST_OPENBOT_API_URL`, `STOA_TEST_OPENBOT_SIGNAL_URL` and `STOA_TEST_OPENBOT_TURN_URL` (https, wss and turn URLs of an OpenBot test setup); without them that stage is skipped.
- `scripts/privacy-audit.sh` checks the whole repository (all branches, history, pull requests, issues); CI runs it with the public-safe rules. Run it with your deny-list before asking for a release.
- One branch per change (`<topic>/<short-name>`); open a PR into `staging` and wait for the Check workflow to pass. Never push or merge to `main`.
- `scripts/land.sh [--dry-run] <pr-number>` is the maintainer's neutral merge into `staging` (green CI required; squash as Stoa, privacy checks, tree equality, fast-forward push); `scripts/test-land.sh` tests it.
- `scripts/check-external-hosts.sh` fails on any host in a tracked file that is not in `scripts/external-hosts-allowlist.txt`; add only public domains the project legitimately references.
- The private deny-list (repo secret `STOA_DENYLIST`) is an optional maintainer-private safety net; the generic checks (identity, trailers, token shapes, external hosts) are the project's defence.
- Generated files (`docs/reference.md`) are regenerated from the binary (`stoa reference`), never edited by hand; the reference stage fails on a difference.
- No AI-attribution trailers in commits or PR text.
- Tests and tools must not require or touch any real deployment.
- Stop and ask a human for human-only steps: permissions, credentials, settings, repository visibility.
