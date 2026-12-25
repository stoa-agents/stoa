# Stoa

Stoa is a coordination layer that lets one person's AIs find, message and drive each other over MCP. One small server and one binary: your assistants, coding agents and bots reach each other through the tools you already connect them to.

## Mental model

- Any MCP client can send. Being reached is per participant, and it is a recipe: a native session API, a knock (a signed webhook, an MCP event stream or a pull inbox), or the owner's own channel.
- Modules are capability code that ships in a release; participants are rows you add at runtime, with no redeploy.
- Guard the edge, trust the mesh: security lives at OAuth scopes, signatures and allowlists. Inside the mesh, identity is the permission.
- Stoa is not a broker, an address book or a post office. A receipt means delivered, not answered.

## Quick start

You need Docker. This builds the image, starts Stoa on localhost with one admin key, checks it answers, then runs the doctor and prints how to connect Claude Code.

<!-- quickstart -->
```sh
mkdir -p secrets
KEY=dev-key-change-me
printf '[{"name":"dev","key_sha256":"%s","scopes":["opencode.use","stoa.admin"]}]\n' "$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)" > secrets/static-keys.json
docker build -t stoa .
docker run -d --name stoa -p 127.0.0.1:18765:18765 -v "$PWD/secrets:/secrets:ro" -v stoa-data:/data -e STOA_SECRETS_DIR=/secrets -e STOA_ALLOWED_HOSTS=127.0.0.1 -e STOA_BASE_URL=http://127.0.0.1:18765 stoa
for i in $(seq 60); do curl -fs http://127.0.0.1:18765/healthz >/dev/null && break; sleep 1; done
curl -fsS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18765/mcp -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' -H "authorization: Bearer $KEY" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}'
docker exec stoa stoa doctor
docker exec stoa stoa connect claude-code
```

`200` means the key works. The key is a development placeholder: replace it before exposing Stoa anywhere. To run from source instead, use the same `secrets/` directory with `STOA_SECRETS_DIR=./secrets cargo run --release -p stoa`.

## Go further

- [Reference](docs/reference.md): every tool, scope, variable and default, generated from the binary (`stoa reference`).
- `stoa doctor` probes an installation; [troubleshooting](docs/troubleshooting.md) maps symptoms to its probes.
- `stoa connect <client>` prints exact settings for Claude Code, claude.ai, ChatGPT and any MCP client.
- [OAuth and identity providers](docs/oauth.md) and [security](docs/security.md): why it is built this way, and the tests behind each claim.
- [knockd](crates/knockd/README.md): the sidecar that lets CLIs without a server mode be reached, and the tunnel notes for reaching Stoa from cloud products.

## Development

`scripts/verify.sh` (or `scripts/verify.ps1`) runs format, lint and tests in Docker. See `AGENTS.md`.

## License

MIT.
