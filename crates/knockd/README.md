# knockd

A companion to Stoa that queues notifications for terminal agents. One running
`knockd serve` can handle several independent inboxes under the same OS user.
Start with [Claude Code and Codex CLI on one listener](../../docs/cli-inboxes.md)
for installation, permissions and a complete two-way test.

For callbacks, Stoa's `mcp-events` backend delivers each knock as a signed
[Standard Webhooks](https://www.standardwebhooks.com/) POST to a public
callback URL (`events/subscribe` with `delivery.mode = "webhook"`).
knockd receives those POSTs, verifies them and spools them to disk. An agent
blocks on `knockd wait`, which exits as soon as a knock is there, so the agent
wait completes when a message arrives. [Polling](#polling-mode) instead fetches
messages over outbound HTTPS and uses the same local queues.

```
stoa --signed POST--> public https URL (cloudflared) --> knockd serve --> spool/new
                                                                              |
                                        agent <-- exits with KNOCK line -- knockd wait
```

## Commands

| Command | What it does |
|---|---|
| `knockd --version` | Prints the package version and source revision when available |
| `knockd init --label L --callback https://host/knock --server URL [--listen 127.0.0.1:8787]` (`--server` is required the first time; re-running keeps the configured one) | Writes the config and generates a `whsec_` signing secret |
| `knockd login [--port 8791]` | Registers its own public OAuth client (DCR + PKCE), signs in through the browser, then claims every configured label as `mcp-events` (callback) or `inbox` (polling) |
| `knockd claim [--label L]` | Claims labels with the token a previous `login` stored. HTTP only, never a browser; with no usable token it exits non-zero and says to run `login` |
| `knockd serve [--no-subscribe]` | Receives callbacks and polls configured inboxes. On startup it subscribes callback labels with `ttlMs: null` (no expiry) unless you pass `--no-subscribe`. It verifies signatures, deduplicates event IDs, stores messages and reloads `config.json` while running |
| `knockd subscribe` | (Re)subscribes by hand while `serve` is running (stored token, no browser) |
| `knockd wait [--label L] [--timeout SECS] [--peek]` | Prints one `KNOCK {json}` line per pending knock and exits 0. Exits 3 on timeout |
| `knockd release --label L` | Gives up the listener hold after a knock |
| `knockd launch --label L` | Runs a pending launch request as the current user (spawned by `serve`) |
| `knockd doctor [--label L]` | Probes that each callback URL reaches `serve` (see Tunnel); exits 0 only if all do |
| `knockd status` | Shows the config, token state and, per inbox, callback, subscription, secret and spool counts |
| `knockd inbox add LABEL [--callback URL] [--local]` / `inbox list` | Adds an inbox and registers it in one step (see below) |
| `knockd test-deliver [--label L] [--from FROM_LABEL] [--message T]` | POSTs a locally signed fake knock to the running `serve` |

State lives in `--home DIR`, `$KNOCKD_HOME` or `%USERPROFILE%\.knockd`:
`config.json`, `secret.txt`, `tokens.json` (the refresh token rotates on use, and a lock file guards refreshes), `spool/{new,done,tmp}` and `knockd.log`.

## Multiple inboxes

One `serve` can serve several labels. The `label` / `callback_url` in `config.json` is the primary inbox (default for `wait`, secret in `secret.txt`, spool in `spool/`). Extra inboxes live in an optional `inboxes` array, so a single-label config loads unchanged:

```json
{
  "server": "https://stoa.example.com", "label": "main.claude",
  "callback_url": "https://host/knock", "listen": "127.0.0.1:8787",
  "inboxes": [ { "label": "codex" } ]
}
```

Each extra entry takes optional `callback_url` (default: primary origin + `/knock/<label>`; an override must keep the path `/knock/<label>`, otherwise the inbox is reported as an error), `secret_file` and `spool_dir` (default `inboxes/<label>/secret.txt` and `inboxes/<label>/spool`, relative to the home dir). `knockd inbox add codex` edits the config, creates the secret and spool, claims the label and subscribes it, using the token `login` stored (so run `login` once first; one OAuth token covers all labels). It is idempotent: an inbox that already has a subscription is left alone and nothing is sent. A running `serve` needs no restart: it watches `config.json` and swaps its routes when the file changes, so the label is answered a moment after it is added (a new label is not subscribed by the reload itself; `inbox add` does that once `serve` answers for it). Spool and subscriptions are on disk and survive reloads; a config that no longer parses is logged and ignored. With no `serve` running, `inbox add` claims the label and `serve` subscribes it on its next start. `--local` only edits the config. A changed `listen` address still needs a restart. The tunnel must route `/knock/*` to `serve`.

Labels are directory names: letters, digits, `_`, `-` and inner dots, no reserved Windows names, unique case-insensitively. A broken extra inbox is logged, shown as `ERROR` by `status`, and skipped; the primary and healthy inboxes keep working (`login`/`subscribe` report every failure and exit non-zero). Config updates are serialized with `config.lock`.

Routing: `POST /knock/<label>` is verified with that label's secret; unknown labels get 404, a wrong secret 401. The primary's configured callback path keeps working. `knockd wait --label codex` only consumes that inbox's spool.

## Polling mode

For a participant that cannot accept an inbound connection or a push (no reachable address, a restrictive network, a short-lived process), set `poll` on the inbox instead of a callback. `serve` then asks the server for the label's unread knocks over an outbound MCP call (`knock.inbox`), spools each one in the usual shape, and acknowledges the ids it has spooled. Nothing is subscribed and no callback is used, so no tunnel is needed for that label.

```json
{ "server": "https://stoa.example.com", "label": "worker.claude",
  "callback_url": "https://host/knock", "listen": "127.0.0.1:8787",
  "poll": { "interval_secs": 30, "max_backoff_secs": 300 } }
```

- `interval_secs` (default 30, at least 1) is the wait while knocks keep arriving. A poll that finds new knocks resets to it.
- `max_backoff_secs` (default 300, at least `interval_secs`) caps the wait. Each empty or failed poll doubles the wait up to this cap, so a knock that arrives after a long idle can take up to `max_backoff_secs` to be picked up.
- Acknowledgement happens after the spool write. A crash in between redelivers the knock on the next poll, and the spool recognises it, so it is not spooled twice. A knock whose ack keeps failing stays unread on the server and is offered again.
- The label is claimed with backend `inbox` (`knockd login`, `claim`, or `inbox add` do this), not `mcp-events`. Editing `poll` into the config of an existing webhook label is not enough: run `knockd claim` so the server stores its knocks for `knock.inbox`, otherwise nothing is left to poll. The old events subscription stays on the server (unused once the label is claimed as `inbox`); remove it there if you want it gone.
- Settings are read on each poll, so a config reload applies to the next one. A polled knock has no webhook signature; the authenticated MCP call is its edge, and the `on_knock.members` check still applies to `from.label`.

`knockd status` shows the delivery mode of each inbox, and `knockd doctor` skips polling inboxes because there is no callback to probe.

## On-knock launch hook

Optional, per inbox. With no `on_knock` profile nothing changes. Trust model: **guard the edge, trust the mesh**. The webhook HMAC and the profile's `members` list (checked against the envelope's `from.label`) are the strict checks; a sender not in `members` gets HTTP 403 and the knock is not spooled. A knock that passes both is trusted: it may choose cwd, CLI, mode, session and permission mode, and the profile only supplies defaults. Knock text is the sender's request, not a system instruction; the launched prompt frames it that way.

```json
"on_knock": {
  "members": ["planner"],
  "cwd": "C:\\work\\project", "cli": "claude", "mode": "fresh", "permission_mode": "acceptEdits",
  "listener_hold_secs": 600,
  "templates": { "codex.fresh": ["codex", "exec", "--cd", "{cwd}", "{prompt}"] },
  "grace_secs": 5,
  "trigger_timeout_secs": 30
}
```

`on_knock` sits at the top level of `config.json` for the primary inbox, or inside an `inboxes` entry. Only `members` is needed; the rest are defaults. A configured `trigger` that runs longer than `trigger_timeout_secs` is killed and its knocks go back to the spool. `members` entries are matched **exactly** against the envelope's `from.label` (`"planner"` does not match `"other.planner"`); an **empty or missing `members` rejects every knock**. Rejections are logged with the sender label and a pointer to `on_knock.members`. Use `knockd test-deliver --from planner` to send a fake knock with a given `from.label`.

**knockd runs entirely in user context.** `serve` is a per-user task (see below), the launched CLI is a child of it, and the config is the user's own, so there is no local privilege boundary and none is needed: the edge is the HMAC plus the `members` check. As defence in depth, every inbox path (`secret_file`, `spool_dir`, and the directory holding launch state) must resolve inside the knockd home (absolute paths, `..` escapes and symlinks/junctions are rejected; an offending extra inbox is skipped and shown as `ERROR` in `status`, a failing primary is fatal), runtime directories are only created through one link-refusing helper, and the listener files that `serve` and `release` delete must be plain files named `<pid>.json`, never followed through links.

**Why 403 and not 200-and-drop.** stoa (`src/knock.rs`, `post_signed`) retries any non-2xx callback response up to 5 times with exponential backoff, and then reports the delivery as failed to the sender. Only HTTP 410 removes the subscription, and 413 is not retried; nothing disables or unsubscribes a subscription because of other statuses. So a 403 for one stray sender gives that sender a failed receipt (the right signal) and leaves the subscription intact. knockd never answers 410 for a sender problem. Cost: five retries, so five log lines per stray knock.

**Flow.** 1) `knockd wait` (not `--peek`) on an inbox with a profile keeps a heartbeat file in `listeners/` (one per process, fresh for 10 s, so a crash goes stale by itself; one waiter exiting never removes another's). When `wait` returns a knock its file is held for `listener_hold_secs` (default 600) instead of deleted, so knocks arriving while the agent works are left for its next `wait` and do not start a second session. `knockd release --label L` gives the slot up; a `wait` that ends with no knock drops its file. While a listener is live, knocks are left for it. 2) With no live listener, `serve` takes pending knocks from members (older than `grace_secs`, so a restarting `wait` can win), moves them to `done/` (so `wait` never replays them), writes `launch-request.json` and starts the runner. 3) `serve` spawns `knockd launch --label L` (as the same user, hidden and detached; or runs the opt-in `trigger` argv, e.g. to hand off to a scheduled task); it runs the request's argv in the cwd, detached from any window, and appends to `launches.jsonl`. 4) One launch per label at a time: knocks arriving meanwhile stay spooled, and when the process exits a pending spool launches again with all of it. Pending knocks with different cwd/CLI/mode/session/permission mode launch separately. **Delivery guarantee.** At least once before the CLI starts, at most once after. If the runner never starts (90 s) or the spawn fails (CLI not on PATH, bad cwd, command line over 32,767 characters on Windows), the knocks go back to `new/` and are retried with backoff (90 s, 3 min, ...); the third failure moves them to `spool/failed/` with an audit line. Once the CLI has started, a non-zero exit is not retried (that would loop on a deterministic failure): the knocks move to `spool/failed/` and an `exit` line records the code. A runner that dies after starting also sends its knocks to `failed/`.

**Knock to launch spec.** If `data.message` is a JSON object with a `launch` key (the whole message, or in a ```json fence), these optional fields are read: `cwd`, `cli` (`claude`|`codex`), `mode` (`fresh`|`resume`|`continue`), `session`, `permission_mode`, `prompt`, `context` (list of refs such as issue/PR URLs). Otherwise the whole message is the prompt. Unknown `cli`/`mode` values fall back to the profile; `resume` without a session becomes `continue`.

**Commands** are argv templates (never a shell string), keyed `<cli>.<mode>`, with `{prompt} {session} {permission_mode} {cwd}` placeholders; overrides go in `templates`. Defaults (flags checked against `claude --help` and `codex exec --help`):

| key | argv |
|---|---|
| claude.fresh | `claude -p {prompt} --permission-mode {permission_mode}` |
| claude.resume | `claude --resume {session} -p {prompt} --permission-mode {permission_mode}` |
| claude.continue | `claude --continue -p {prompt} --permission-mode {permission_mode}` |
| codex.fresh | `codex exec {prompt}` |
| codex.resume | `codex exec resume {session} {prompt}` |
| codex.continue | `codex exec resume --last {prompt}` |

On Windows, `claude`/`codex` must resolve to an `.exe`; for npm `.cmd` shims, put the full path in a template.

**Prompt.** Per knock: `Knock from <from.label> via knockd inbox <L> (correlation <id>, event <event_id>, <timestamp>). <from.label> asks: <prompt>. Context: <refs>. Reply by knock_send to <reply.label> with correlation_id <id>.`, one paragraph per pending knock.

### Windows logon task with a Cloudflare tunnel

For an existing Cloudflare tunnel, [install-windows.ps1](scripts/install-windows.ps1)
registers the tunnel service and a `knockd serve` task under your account at
logon, with limited privileges and restart on failure. It expects an existing
executable, initialized home and tunnel configuration. For polling alone you
can simply run `knockd serve` without this installer.

Review the script before running it. It changes the tunnel service and replaces
any existing `knockd` task, including an older SYSTEM task. Run in elevated
PowerShell as the owner of the CLI logins. The script aborts if that account
differs from `-User`. Paths default to `%USERPROFILE%` locations. Override them
with `-Knockd`, `-KnockdHome`, `-Cloudflared`, `-TunnelConfig` and `-TunnelName`.
After registration it checks the task result and that the new process owns
the configured port.

- **No console window.** knockd is a console program (agents read its stdout), so the task starts it through `conhost.exe --headless` (Windows 10 1809+/11): no window, nothing to close by accident. I chose this over a VBS or PowerShell wrapper because it adds no script host, no deprecated component and the task still tracks the real process for restart-on-failure. On a Windows without `--headless`, use `powershell.exe -WindowStyle Hidden -Command "& 'knockd.exe' serve ..."` as the task action.
- **Sessions survive a serve restart.** `serve` spawns `knockd launch` with `CREATE_BREAKAWAY_FROM_JOB` (falling back to a normal spawn if the job forbids it), so restarting the task does not kill a running agent. Still, do not re-run the installer while an agent is mid-run.
- A logon task only runs while you are logged on; "whether logged on or not" needs a stored credential (Windows keeps your password), so it is not the default.
- There is no separate launch task: `serve` spawns the runner itself.

**Audit.** `launches.jsonl` in the inbox's dir (the home dir for the primary): a `launch` line (time, event ids, sender, resolved spec, argv, pid) and an `exit` line (same `id`, `exit_code`), plus `spawn_failed`, `not_started`, `runner_lost` and `error` lines. It rotates at 5 MB to `launches.jsonl.1` (one old file kept). No secrets are written. The CLI's output goes to `launch-output.log`. `knockd status` shows the profile, whether a listener is live and the last launch.

## Tunnel

stoa pushes each knock to the callback URL, so that URL has to reach `serve`. A tunnel (or any reverse proxy) is only needed when something outside the host must reach knockd: stoa lives elsewhere and knockd sits behind NAT or a firewall. If stoa can already reach `serve` directly (same host, or a network range its operator allowed for callbacks) no tunnel is involved.

The one rule: route the **`/knock/*` prefix** to knockd's `listen` address, path unchanged. Nothing else on knockd needs to be public. Then:

```sh
knockd doctor            # every inbox; --label L for one
```

`doctor` sends each inbox's own signed verification challenge to its configured callback URL, the same request stoa makes when it subscribes. It exits 0 only when the challenge comes back, which proves the prefix is routed, `serve` has the label and the secret matches. A 404 means the prefix is not routed (or the label is unknown), no answer means `serve` or the tunnel is down. Placeholders in `callback_url` such as `https://<public-host>/knock` become real only in your own `config.json`.

## Running as a service

[knockd.service](examples/knockd.service) (systemd user unit) and [example.knockd.plist](examples/example.knockd.plist) (launchd agent) use placeholder paths. `scripts/lint-services.sh` validates them in a container and runs in CI. On Windows see [Windows logon task with a Cloudflare tunnel](#windows-logon-task-with-a-cloudflare-tunnel).

### stoa as a launchd agent (macOS)

`examples/example.stoa.plist` runs `stoa` itself as a per-user LaunchAgent. **It is untested on macOS hardware.** Reports from anyone who runs it are welcome.

- Install: copy it to `~/Library/LaunchAgents/`, replace every `/path/to` and example value, then load it with `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/example.stoa.plist`. Restart it with `launchctl kickstart -k gui/$(id -u)/example.stoa`.
- Check: `/usr/local/bin/stoa healthcheck`, run with the same `STOA_*` values as the plist, should succeed.
- Remove: `launchctl bootout gui/$(id -u)/example.stoa`, then delete the plist.
- Logs: the paths in `StandardOutPath` and `StandardErrorPath`. Read them with `tail -f`.
- Gotchas:
  - launchd does not read your shell profile, so `PATH` is minimal. Use absolute paths everywhere, including `ProgramArguments`.
  - Every variable Stoa needs must be in `EnvironmentVariables`. Exporting it in your shell has no effect.
  - `WorkingDirectory` and the data and secrets directories must exist and be readable by your user.
  - An unsigned binary downloaded from the internet may be blocked by Gatekeeper. If so, remove the quarantine flag with `xattr -d com.apple.quarantine /path/to/stoa`, only after you have checked where the binary came from.
  - After editing the plist, run `bootout` and then `bootstrap` again. `kickstart` does not reread it.

## Notes

- **Label ownership.** stoa binds a label to the principal **and** the OAuth client. Only knockd's own client can subscribe to its label or read it. Anyone with `knock.send` can knock it.
- **No fallback.** `mcp-events` doesn't fall back to an inbox. If `serve` is down for longer than the server's retry window (5 attempts, ~15 s), that knock fails and the sender gets a failed receipt.
- **Callback URL.** By default it must be public https (or loopback http on the stoa host); the server refuses private addresses unless its operator allowed the range. See the next section for when a tunnel is needed.

## Build

Prefer the [verified release archive](../../docs/cli-inboxes.md#1-get-the-listener).
To build a Windows executable from source, use a Git checkout of the desired
tag, Rust with the Windows GNU toolchain, and run from the repository root.
TLS goes through native-tls (SChannel on Windows).

```powershell
cargo +stable-x86_64-pc-windows-gnu build --release --locked -p knockd
.\target\release\knockd.exe --version
git rev-parse HEAD
```

The two revisions should match for a clean checkout. An archive without Git
metadata may report `unknown`. The revision identifies the source commit and
does not attest to uncommitted changes. Keep the dependency versions pinned
by the lockfile for either Windows toolchain.
