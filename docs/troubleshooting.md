# Troubleshooting

Run `stoa doctor` (add `--json` for machines). Each entry below is a symptom
and the probe that detects its cause; the probe's output says what to do. A
symptom `stoa doctor` cannot detect is not listed here.

- The server will not start and names a variable: `doctor:config`
- The server refuses to start naming a database schema version: `doctor:schema`
- Startup or requests fail with database errors: `doctor:database`
- claude.ai or ChatGPT cannot reach the server: `doctor:base_url`
- Every `/mcp` request is answered 403: `doctor:host_allowlist`
- A seed variable or seed file has no effect, or differs from what is stored: `doctor:seeds`
- Sign-in fails or redirects to a broken page: `doctor:issuer`
- A webhook subscriber on a private network is refused: `doctor:callback_ranges`
- A module's tools are missing from `tools/list`: `doctor:modules`
- Authorization fails with an unknown scope after editing `STOA_UPSTREAM_SCOPES`: `doctor:scopes`
- Nobody can open the admin UI or call `admin.*` tools: `doctor:admin_access`
- Clients are challenged but no way to sign in exists: `doctor:auth`
