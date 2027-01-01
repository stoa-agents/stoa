# Stoa

Stoa lets one person's assistants, coding agents and bots find each other, send messages and work together over MCP. Run the `stoa` server once. On a computer where terminal agents need to receive messages, run one optional `knockd` listener.

**[Connect Claude Code and Codex CLI to one listener](docs/cli-inboxes.md)** · [Start the server](#quick-start) · [Look up tools and scopes](docs/reference.md)

## Mental model

- Each MCP client signs in to the server and can send a knock with the `knock.send` scope. A participant can receive through its own session API, MCP Events, a signed webhook or a polling inbox.
- Modules are capability code that ships in a release; participants are rows you add at runtime, with no redeploy.
- Guard the edge, trust the mesh: security lives at OAuth scopes, signatures and allowlists. Inside the mesh, identity is the permission.
- A delivery receipt confirms storage or callback acceptance. A reply from the other agent confirms it read the request.

## Two terminal agents, one listener

Claude Code and Codex CLI can use the same computer and the same listener. Each gets its own label and queue. The listener signs in separately to receive messages for both.

```text
Claude Code ── MCP ──┐                ┌─ demo.claude ── Claude Code waits here
                     Stoa ── knockd ──┤
Codex CLI   ── MCP ──┘                └─ demo.codex  ── Codex CLI waits here
```

Use polling when the computer can make outbound requests only. Use signed callbacks when Stoa can reach the listener. A CLI that can run a command and read its output can use `knockd wait`. Starting a new Claude Code or Codex session on arrival is optional.

The [two-agent walkthrough](docs/cli-inboxes.md) covers Windows installation, both CLI logins, a request and reply, and a local test that runs without either commercial client.

## Quick start

Run Stoa locally on **Linux x86-64** with Docker, OpenSSL, curl and `sha256sum`. Docker pulls the public image on first use. You can run this without a Git checkout or registry login.

Start in an empty directory with port `18765` available. This creates a container named `stoa` and a volume named `stoa-data`. For a fresh install, make sure both names are unused.

<!-- quickstart -->
```sh
KEY=$(openssl rand -hex 32)
(
  # Let the container read the hash file even if the shell uses umask 077.
  umask 022
  mkdir secrets &&
    printf '[{"name":"dev","key_sha256":"%s","scopes":["opencode.use","stoa.admin"]}]\n' \
      "$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)" > secrets/static-keys.json
)
docker run -d --name stoa -p 127.0.0.1:18765:18765 \
  -v "$PWD/secrets:/secrets:ro" -v stoa-data:/data \
  -e STOA_SECRETS_DIR=/secrets -e STOA_ALLOWED_HOSTS=127.0.0.1 \
  -e STOA_BASE_URL=http://127.0.0.1:18765 \
  "${STOA_IMAGE:-ghcr.io/stoa-agents/stoa:0.1.0}"
for i in $(seq 60); do
  curl -fs http://127.0.0.1:18765/healthz >/dev/null && break
  sleep 1
done
printf 'authorization: Bearer %s\n' "$KEY" | \
  curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18765/mcp \
    -H @- -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
docker exec stoa stoa doctor
docker exec stoa stoa connect claude-code
```

A `200` response means the key can list MCP tools. The last two commands check the installation and print Claude Code connection instructions.

**Keep the admin key private.** The current shell holds it in `$KEY`. Save it in a password manager before closing the shell. The seed file contains only its hash. You can use the key at [the local admin page](http://127.0.0.1:18765/admin) to create a separate key with just the scopes your client needs.

Use `docker stop stoa` and `docker start stoa` to stop and resume the server. The `stoa-data` volume retains your settings. Stoa reads the seed file on first setup, so replacing that file later will not rotate the key.

## Participation guidance

Use the suggested first prompt printed by `stoa connect <client>`. It directs the
participant to `general.guidance` for identity and discovery, reachability and
collaboration. A fresh installation works without a designated skill. To select
one, an operator with `general.edit` can replace just the `Collaboration` body
through `general.guidance_section_update`. Include the source and release.
The guidance revision and the skill version change independently.

Upgrades keep the stored text and history, even at revision 1. To adopt this
layout, read your current guidance and compare it with `GUIDANCE_TEXT` in
[the release source](crates/stoa/src/tools.rs). Merge your local instructions
into the new layout. Use `general.guidance_update` to save the full text once
if headings changed. Verify the result with `general.guidance` and check the
previous revision with `general.guidance_history`.

## Go further

- [Stoa 0.1.0 release notes](docs/releases/0.1.0.md) cover supported clients, downloads and limitations.
- [Reference](docs/reference.md): every tool, scope, variable and default, generated from the binary (`stoa reference`).
- `stoa doctor` probes an installation; [troubleshooting](docs/troubleshooting.md) maps symptoms to its probes.
- `stoa connect <client>` prints exact settings for Claude Code, claude.ai, ChatGPT and any MCP client.
- [OAuth and identity providers](docs/oauth.md) and [security](docs/security.md): why it is built this way, and the tests behind each claim.
- [knockd](crates/knockd/README.md): the sidecar that lets CLIs without a server mode be reached, and the tunnel notes for reaching Stoa from cloud products.

## Development

To try a local build, run `docker build -t stoa-dev .` in the repository root, then `export STOA_IMAGE=stoa-dev` before running the quick start in a fresh directory. Use `unset STOA_IMAGE` to return to the published image.

To run the binary from source with the same seed file, set `STOA_SECRETS_DIR` to the absolute path of the `secrets` directory and run `cargo run --release -p stoa` from the repository root.

`scripts/verify.sh` (or `scripts/verify.ps1`) runs format, lint and tests in Docker. See `AGENTS.md`.

## License

MIT.
