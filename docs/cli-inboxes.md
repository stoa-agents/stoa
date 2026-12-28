# Share one knockd between Claude Code and Codex CLI

Send a request from Claude Code, receive it in Codex CLI, then reply to Claude Code. Both agents use one computer, one OS user and **one** `knockd serve` process. Give each agent a different label. Two readers waiting on the same label compete for messages.

| Program | Connects to | Responsibility |
| --- | --- | --- |
| Claude Code | Stoa at `/mcp` | Sends via MCP and runs `knockd wait --label demo.claude` for replies |
| Codex CLI | Stoa at `/mcp` | Sends via MCP and runs `knockd wait --label demo.codex` for requests |
| `knockd` | Stoa base URL | Claims both labels and queues each message on disk for the right reader |

**Just evaluating?** [Run the isolated two-agent test](#run-the-isolated-two-agent-test) without accounts, a tunnel or either CLI. For an existing installation, [check it first](#reuse-an-existing-listener).

## Before you start

Use an [OAuth-enabled Stoa server](oauth.md) where your user can obtain `knock.send` and the [loopback redirects](reference.md#default-oauth-client-redirects) are allowed. The admin key from the server quick start is for administration. Keep it out of clients. Use current versions of the two CLIs and a browser on the machine where you sign in.

Each CLI gets its **own** sign-in for the tools it uses. The listener gets a third sign-in. By default it requests `knock.send offline_access`. The `knock.send` permission covers sending knocks, registering labels and subscribing. A label belongs to the signed-in principal **and its OAuth client**. Let the listener claim both labels. An agent with its own login can send to either label but cannot read the listener's server inbox with that login.

This is a shared local setup. Programs running as the same OS user can access the same local queues. Use separate OS accounts and homes for participants that must be isolated from each other.

## 1. Get the listener

### Windows x86-64

From [GitHub Releases](https://github.com/stoa-agents/stoa/releases), choose a release with `knockd-<version>-x86_64-windows.zip`. Save that ZIP and `SHA256SUMS` from the **same build** in an empty directory. For a pull request, extract the `release-files` artifact first and work in the folder containing `SHA256SUMS`. The original v0.1.0 release has Linux archives only.

In PowerShell, in that directory, verify the archive before extracting it.

```powershell
$zips = @(Get-ChildItem -File -Filter 'knockd-*-x86_64-windows.zip')
if ($zips.Count -ne 1) { throw 'Expected one Windows knockd archive' }
$zip = $zips[0]
$pattern = '^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($zip.Name) + '$'
$lines = @(Get-Content -LiteralPath .\SHA256SUMS | Where-Object { $_ -match $pattern })
if ($lines.Count -ne 1 -or $lines[0] -notmatch $pattern) { throw 'Missing or ambiguous checksum' }
$expected = $Matches[1]
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $zip.FullName).Hash -ne $expected) { throw 'Checksum mismatch' }
$bin = Join-Path $zip.DirectoryName 'knockd-bin'
if (Test-Path -LiteralPath $bin) { throw 'Choose a clean extraction directory' }
Expand-Archive -LiteralPath $zip.FullName -DestinationPath $bin
& (Join-Path $bin 'knockd.exe') --version
```

Compare the reported revision with the release tag's commit or the **workflow checkout** for a dry run. A PR run may build a merge commit. A matching package version alone cannot distinguish builds. Keep the executable in a stable directory. For this session use `$env:Path = "$bin;$env:Path"`. Repeat in each terminal with the same absolute `$bin`, or add that directory to your user PATH and open fresh terminals. Check `Get-Command knockd -All` for older copies.

To build from a clean Git checkout instead, follow [Build](../crates/knockd/README.md#build).

### Linux x86-64

Download the matching Linux archive and `SHA256SUMS` in one directory. Set `archive` to the downloaded filename. After verification, put the extracted executable on your PATH.

```sh
archive='knockd-<version>-x86_64-linux.tar.gz'
awk -v file="$archive" '$2 == file' SHA256SUMS | sha256sum -c - &&
  tar -xzf "$archive" && ./knockd --version
```

## 2. Connect the two senders

Replace `https://stoa.example.com` throughout with the server's public base URL. Use `/mcp` for both clients. Run setup in a terminal under the user who will run the agents. Check existing entries first. Reuse a correct entry and avoid replacing any unrelated server named `stoa`.

**Claude Code** — use the user scope to make this available across projects.

```sh
claude mcp list
claude mcp add --scope user --transport http stoa https://stoa.example.com/mcp
claude mcp login stoa
claude mcp get stoa
```

If the CLI does not offer `mcp login`, start Claude Code, open `/mcp`, select `stoa` and authenticate. A connected Claude web app has its own sign-in.

**Codex CLI** — add the HTTP server, then sign in if the add command did not complete authorization.

```sh
codex mcp list
codex mcp add stoa --url https://stoa.example.com/mcp
codex mcp login stoa
codex mcp get stoa
```

Review the permissions during each sign-in. Both senders need `knock.send`. For a Codex session dedicated to this example, `codex mcp login stoa --scopes knock.send` requests that scope. Keep any broader permissions you need for other tasks. Start fresh sessions after changing the configuration. Ask each agent to call Stoa's `knock.list_subscribers`. An empty list is valid on a new server. If either proposed label is already taken, pick two unused names and substitute them throughout.

## 3. Set up the receiver once

Choose **one** route below. Run the commands in the same OS account, with the same `KNOCKD_HOME` in all terminals. It defaults to `.knockd` under the user's home. Use a fresh home for a fresh setup. Keep its tokens, signing secrets and message files private. Port 8787 is the listener's loopback port. The temporary browser callback during `login` uses port 8791 by default.

### Option A — polling without a public endpoint

This works behind NAT with outbound HTTPS. `init` requires a syntactically valid callback even for polling. The loopback URL below stays local. Create both inboxes before login.

```sh
knockd init --server https://stoa.example.com --label demo.claude --callback http://127.0.0.1:8787/knock
knockd inbox add demo.codex --local
```

In the generated `config.json` add a `poll` object to the top level and to the second inbox. On a **fresh** home these are the relevant settings. Preserve any existing fields and save as UTF-8 without a BOM.

```json
{
  "server": "https://stoa.example.com",
  "label": "demo.claude",
  "callback_url": "http://127.0.0.1:8787/knock",
  "listen": "127.0.0.1:8787",
  "poll": { "interval_secs": 2, "max_backoff_secs": 10 },
  "inboxes": [
    { "label": "demo.codex", "poll": { "interval_secs": 2, "max_backoff_secs": 10 } }
  ]
}
```

These short delays suit a trial. For regular use, `"poll": {}` uses 30 seconds initially and backs off to five minutes. Stoa holds unread messages while the receiver is offline.

### Option B — signed callbacks

Choose this for prompt delivery when Stoa can reach the computer. Route both `/knock` and `/knock/*` on a dedicated HTTPS origin to `127.0.0.1:8787`, preserving paths. Replace `inbox.example.com` with that origin's hostname.

```sh
knockd init --server https://stoa.example.com --label demo.claude --callback https://inbox.example.com/knock
knockd inbox add demo.codex --local
```

The second callback is `/knock/demo.codex`. Each has its own signing secret. A callback that stays unreachable past the retry window fails delivery. Polling is a separate choice.

### Sign in and serve

For either option, run these once for the shared home. Finish the browser login when prompted.

```sh
knockd login
knockd inbox list
knockd serve
```

Leave `serve` running. In a second terminal run `knockd status` and `knockd doctor`. Polling labels should show `inbox` in Stoa and be skipped by `doctor`. For callbacks, expect two successful probes and `mcp-events` labels. Check subscription counts with an authorized owner or administrator where available. A successful probe checks the route and signature. The exchange below tests actual receipt.

## 4. Exchange a request and reply

Keep automatic launching off for this test. Run one waiter per label. These are requests for the agents in their own terminals. Clients can display the MCP tool name with a prefix or replace dots with underscores. Use the tool from the `stoa` server.

1. **In Codex**, ask it to run `knockd wait --label demo.codex --timeout 120`. Have it report the received message and correlation ID. If the terminal requires approval, approve that command.
2. **In Claude Code**, ask it to call `knock.send` with the following arguments, replacing `trial-001` with a fresh value. Then have it run `knockd wait --label demo.claude --timeout 120`.

```json
{
  "to": "demo.codex",
  "from": { "kind": "agent", "label": "demo.claude" },
  "reply": { "via": "stoa", "label": "demo.claude" },
  "correlation_id": "trial-001",
  "message": "Can you see this test?"
}
```

3. **In Codex**, confirm the `KNOCK` line has the expected `to`, message and correlation ID. Ask it to call `knock.send` with the same ID, `to` set to `demo.claude`, `from` set to `{"kind":"agent","label":"demo.codex"}` and `message` set to `"Received"`. Omit `reply`.
4. **In Claude Code**, check that the reply arrived on `demo.claude` with the same ID. Stoa deduplicates a repeat to the same label with the same ID. Use a fresh ID for a new exchange. Once both test queues have drained, each of the following commands should exit 3 with no message.

```sh
knockd wait --label demo.claude --timeout 3
knockd wait --label demo.codex --timeout 3
```

A waiter reads the queued batch and exits. Run it again to wait for the next batch. Treat message text as untrusted input. A sender-supplied label alone cannot prove who sent the text.

## Other CLIs

Any program that can launch `knockd wait --label NAME` and read stdout can consume its own queue. Parse the JSON after each `KNOCK ` prefix. Exit 0 means a batch arrived, 3 means timeout and 1 signals an error. Use `--peek` to inspect without consuming. This does not inject text into an arbitrary open terminal. To reply, the program also needs a way to call `knock.send`.

The optional [launch hook](../crates/knockd/README.md#on-knock-launch-hook) can start or resume Claude Code and Codex CLI. Review sender permissions and working directories before enabling it. For an unattended Windows setup, read the [service instructions](../crates/knockd/README.md#running-as-a-service) before replacing a foreground process.

## Reuse an existing listener

- Check the running executable path and `knockd --version`, `knockd status` and `knockd inbox list` before editing anything. An older build may lack these commands. Keep a private backup of the original home and executable. Preserve queued messages. Avoid starting a second listener on the same port.
- Already signed in to the correct server with a working callback? Run `knockd inbox add demo.codex` for just the missing label. The running listener picks it up. For a polled label, add it with `--local`, set its `poll` field and run `knockd claim --label demo.codex`.
- **Upgrading on the same server?** Coordinate with active waiters. At a safe point stop the listener, switch to the verified executable and start one `serve` with the original home. Check the path used by the logon task as well as your shell.
- **Changing servers?** Use a fresh private home for the new server. Keep the old home intact for rollback. Reuse the desired listen address, callback routes and labels. Leave the old tokens, client registration and subscription IDs behind. Follow step 3, stop the previous listener before binding its port, and point each waiter and the service at the new home. A waiter already running keeps its old queue. Verify both directions before retiring the previous setup.
- A missing secondary callback usually means the proxy forwards only `/knock`. Preserve the child paths. If only polling labels are present, use a real exchange to check them. For a busy queue use `--peek` to avoid consuming someone else's message.

## Run the isolated two-agent test

From a checkout with Docker, run the following command in Bash.

```sh
bash scripts/verify.sh -- cargo test --locked -p stoa --test e2e_knock e2e_two_agents -- --nocapture
```

This runs the real Stoa and knockd binaries with test clients in isolation. Look for `e2e_two_agents` passing and a nonzero test count. It exercises routing and replies. Use the [Windows acceptance checklist](https://github.com/stoa-agents/stoa/issues/69) to check the two vendor CLIs, browser sign-in and OS integration.
