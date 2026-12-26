# OAuth and identity providers

Stoa is an OAuth 2.1 resource server plus an authorization facade in front of
one upstream identity provider. Scopes, endpoints and variables are in the
generated [reference](reference.md); `stoa connect <client>` prints what a client
needs. This page is only the reasoning and the parts of the IdP setup the code
cannot describe.

## Why a facade

MCP clients need dynamic client registration and bring their own redirect
URIs. Authentik cannot do anonymous DCR or RFC 8707 resource audiences, and
its provider is best locked to a single callback. So Stoa serves the MCP-facing
OAuth endpoints (metadata, `/register`, `/authorize`, `/token`, `/revoke`) and
talks to the IdP with one dedicated public PKCE client whose only redirect URI
is `$STOA_BASE_URL/auth/callback`. Downstream access tokens are short-lived JWTs
issued by Stoa; the upstream token is never forwarded.

Registration is public by default: `token_endpoint_auth_method` `none`, with
PKCE as the proof. A client that can keep a secret registers with
`client_secret_post` or `client_secret_basic` and gets the secret once in the
registration response. Stoa keeps only its hash, and `/token` requires that
secret, through the method the client registered, for the authorization-code
and refresh grants, and `/revoke` requires it too. `/revoke` revokes only
refresh tokens issued to the calling client. Registration is rate-limited per
source address (an IPv6 source by its /64) and capped in total (see
`STOA_REGISTER_RATE_PER_HOUR` and `STOA_REGISTER_MAX_CLIENTS`). The cap counts
the dynamically registered clients; registered clients do not expire, so an
operator whose server answers `403 registration_closed` raises
`STOA_REGISTER_MAX_CLIENTS` and restarts. Behind a reverse proxy, set
`STOA_TRUSTED_PROXIES`, otherwise every registration comes from the proxy's
address and shares one limit.

## Authentik setup

- A dedicated application/provider (slug `stoa`): public client,
  authorization-code and refresh grants, PKCE, explicit consent.
- One strict redirect URI: `https://<your-host>/auth/callback`.
- An RSA signing key selected on the provider (otherwise the JWKS is empty).
- Do not enable DCR on it and do not share the provider with another app.
- Set `STOA_UPSTREAM_ISSUER` and `STOA_UPSTREAM_CLIENT_ID`.

### Scope mappings

Create one scope mapping per scope you want to grant, named after the scope,
whose expression emits a boolean claim from group membership, then bind the
application to the intended groups. The claim name is the scope with dots
replaced by underscores (`knock.send` becomes `knock_send`). Include `openid`
and `offline_access`.

When these claims are present they are authoritative; the scope string alone
never grants a scope. `approvals.answer` is mapped only for the owner's own
client or group, because it is the human-only scope. `general.edit` (the
house-rules edit scope) maps to `general_edit` the same way; map it only to the
participants the operator chooses to let edit shared guidance (it is off by
default; `stoa.admin` does not carry it). Add the scopes clients
should request to `STOA_UPSTREAM_SCOPES`: the default asks only for the
OpenCode scopes, because requesting a scope the IdP does not define can fail the
whole authorize request. Check a real token before go-live: issuer (trailing
slash), `aud`, `scope` and the claims.

## Local sign-in

`STOA_LOCAL_AUTH_ENABLED=true` serves the same OAuth flow with a local
username/password form instead of an IdP redirect (accounts in SQLite,
Argon2id). Put it behind a TLS proxy and list that proxy in
`STOA_TRUSTED_PROXIES`; HTTPS is required except for direct loopback use.

## Admin UI sign-in

The admin page signs in through this same authorization server, as the
built-in client `stoa-admin-ui`. The client id is fixed and never stored: it has
no secret, uses PKCE and redirects only to `$STOA_BASE_URL/admin/callback`, and
it gets no refresh token. The page's "Sign in" button runs the normal
authorization-code flow against `/authorize`, so the sign-in methods are the
ones the operator configured (local accounts, or the identity provider). The
callback exchanges the code at `/token` and starts the UI session; that token
is then discarded and is refused as a bearer at `/mcp`.

Only this client can be granted `stoa.admin` through OAuth, and only to an
identity that holds it already:

- a local account whose allowed scopes include `stoa.admin`;
- an upstream identity whose token carries the boolean `stoa_admin` claim, the
  scope mapping described above. A scope string that echoes `stoa.admin` is not
  enough.

A dynamically registered client that asks for `stoa.admin` gets
`access_denied`, whatever its redirect URI. Machine clients and static keys keep
their existing grants; the built-in client does not change them.

The sessions differ in how they are re-checked. A local account is read on every
admin request, so disabling it, its expiry, a password reset or losing
`stoa.admin` ends the session on the next request. An upstream identity is not
read again: its session lasts one hour, is held in memory, and is not ended by
revoking the person at the identity provider until that hour passes. Use a local
account for an admin who must lose access at once.

## Machine access

In order of preference: trusted-issuer JWTs (`STOA_TRUSTED_ISSUERS`),
provisioned machine clients (used with `client_credentials`), and static bearer
keys.

Static keys, machine clients and the allowed OAuth redirect patterns are
database state, managed at runtime with the `admin.*` tools (scope
`stoa.admin`) and effective on the next request, with no restart. A key or
secret is shown once at creation and only its SHA-256 is stored. Machine-client
access tokens already issued remain valid until they expire.

A key's or machine client's scopes can be changed after creation with
`admin.set_scopes`, or with the scope checkboxes on the admin UI registries
page. The list given is the full new list, so a scope left out is revoked. A
static key takes the change on its next request (`registry::admin_set_scopes_grants_and_revokes_for_a_static_key_on_the_next_request`).
A machine client's change applies to tokens issued after it, and an access token
already issued keeps its scopes until it expires
(`registry::admin_set_scopes_takes_effect_for_machine_clients_on_the_next_token`).
Local accounts are not changed by this tool: their allowed scopes are set by the
host-side CLI.

`static-keys.json`, `machine-clients.json` and `STOA_ALLOWED_CLIENT_REDIRECTS`
(or the built-in defaults) are seed inputs. They follow the seeding rule in
`docs/reference.md` (section Seeding): each seeds once per database, and after
that the database wins. An existing install keeps its stored redirect
allowlist, so a newly built-in callback is added with
`admin.add_redirect_pattern`.

To bootstrap the first admin, or to recover after losing every admin key, run
`stoa admin-key-add` on the host that owns `STOA_DATA_DIR`. It works directly on
the database, so a running server accepts the key on its next request. The key
is read from stdin only; Stoa never generates, prints or stores it in the clear.
After that, manage everything with the `admin.*` tools.
