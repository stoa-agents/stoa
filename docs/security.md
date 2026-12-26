# Security

## Trust model

Guard the edge, trust the mesh. Stoa's security lives at the boundary: OAuth
and scopes on `/mcp`, HMAC signatures on webhooks, allowlists for callbacks,
redirects and hosts, module activation, and host hygiene. Inside the mesh,
identity is the permission: there are no per-message gates, and a receipt means
delivered, not trusted or answered. Text that arrives from another participant
or a session is untrusted data, never an approval.

## Claims

Every claim names the test that enforces it, as `test:<target>::<name>`.
`<target>` is an integration test file in `crates/stoa/tests/` or `lib` for a
unit test in `crates/*/src/`. A claim with no existing test fails the docs
check (`cargo test -p stoa --test docs`).

- Credentials for upstream servers are files in the secrets directory,
  referenced by `credential_ref`; no registration tool accepts a password or key
  as an argument.
  `test:integration::upstream_credentials_are_referenced_by_name_not_passed_as_tool_arguments`
- Webhook signing secrets belong to one subscriber, are returned once at
  registration and never listed.
  `test:knock::webhook_secret_generated_per_subscriber_and_shown_once`
- Webhook signing secrets are never logged at any level.
  `test:knock::webhook_signing_secrets_are_never_logged`
- The optional hardening profile (`STOA_HARDENING_MASTER_KEY_FILE`, off by
  default) derives a webhook signing secret from a master key, the subscriber
  label and a version. The database keeps only the version, and rotating the
  version changes the secret. Without the key, a derived secret is never
  guessed: delivery fails closed. The secret is shown once, in the response to
  subscribe or rotate; no tool or command shows it again, and only someone
  holding the master key file can re-derive it (label and version are in the
  database). Unregistering a permanent label deletes its version. Registering
  it as permanent again starts at version 1 and yields the same secret as
  before, so rotate after re-registering. Temporary labels also use the
  registration ID in the derivation. Reclaiming an expired name produces
  a fresh derived secret. Explicit subscriber-supplied secrets are still stored as given
  (encryption at rest for them is a follow-up).
  `test:lib::knock::tests::derived_secret_shown_at_subscribe_verifies_the_signed_delivery`
  `test:lib::knock::tests::derived_webhook_secrets_follow_the_version`
  `test:lib::knock::tests::derived_rows_hold_a_version_not_a_secret`
  `test:lib::knock::tests::derived_secrets_fail_closed_without_the_master_key`
  `test:lib::knock::tests::temporary_webhook_reclaims_get_new_derived_secrets`
- Once a temporary registration expires, the name can be reclaimed without
  inheriting inbox messages, delivery history or callback subscriptions.
  `test:lib::knock::tests::temporary_registration_survives_restart_and_reclaim_is_isolated`
  `test:knock::event_subscriptions_cannot_extend_or_follow_an_expired_label`
- The master key file must lie outside the data and secrets directories, so the
  key is never stored in the data volume; relative paths, `..` and symlinks are
  resolved before the comparison. The server reads the key and never writes it,
  it must be at least 32 bytes, and its debug output is redacted.
  `test:lib::hardening::tests::key_inside_the_data_or_secrets_directory_is_refused`
  `test:lib::hardening::tests::key_location_check_sees_through_dotdot_and_relative_paths`
  `test:lib::hardening::tests::key_location_check_sees_through_symlinks`
  `test:lib::hardening::tests::short_master_keys_are_refused`
  `test:lib::hardening::tests::master_key_debug_output_is_redacted`
- `stoa doctor --hardening` reports permission and backup findings with a
  remedy, and prints nothing when none apply.
  `test:doctor::hardening_reports_permission_findings_with_remedy`
  `test:doctor::hardening_is_silent_when_all_is_well`
  `test:doctor::hardening_backup_reports_derived_secrets_without_their_master_key`
- Muse gadget credential files are owner-only, and their values never appear in
  `Debug` output or error text.
  `test:muse_gadget::credentials_never_appear_in_debug_or_errors`
- The caller's MCP access token is never forwarded to an upstream server; each
  upstream call carries only that server's own credential.
  `test:integration::mcp_access_tokens_are_not_forwarded_upstream`
- The access token a client receives from the OAuth facade is issued by Stoa,
  not passed through from the identity provider, and refresh tokens are stored
  only as hashes.
  `test:integration::facade_tokens_are_stoa_issued_and_refresh_tokens_are_not_stored_in_clear`
- Scopes are enforced per tool on the server: a caller without the scope cannot
  list or call the tool, and module scopes do not cross.
  `test:registry::admin_tools_hidden_and_refused_without_scope`
  `test:knock::openbot_scope_boundary`
  `test:lib::oauth::tests::grant_scopes_no_crossing`
- A static key's or machine client's scopes can be replaced after creation
  (`admin.set_scopes`, or the scope checkboxes on the admin UI registries page,
  which call the same function). Unknown scopes and `approvals.answer` are
  refused and change nothing; removing `stoa.admin` from the last active admin
  credential is refused; every change is audited with actor and time. An
  `approvals.answer` opt-in the operator set stays exactly as it is: this path
  can neither grant nor remove it.
  `test:registry::admin_set_scopes_refuses_unknown_scopes_and_approvals_answer_and_changes_nothing`
  `test:registry::admin_set_scopes_keeps_the_last_admin_credential_an_admin`
  `test:registry::admin_set_scopes_writes_an_audit_row_with_actor_and_time`
  `test:registry::admin_set_scopes_leaves_an_operator_approvals_opt_in_unchanged`
- A static key's scope change applies on its next request. A machine client's
  applies to tokens issued afterwards; an access token already issued keeps its
  scopes until it expires.
  `test:registry::admin_set_scopes_grants_and_revokes_for_a_static_key_on_the_next_request`
  `test:registry::admin_set_scopes_takes_effect_for_machine_clients_on_the_next_token`
- The admin UI scope form needs the same session, CSRF token and same-origin
  request as the other admin forms, and a session ends on its next request once
  its credential no longer holds `stoa.admin`.
  `test:admin_ui::scope_form_post_needs_the_csrf_token_and_a_same_origin_request`
  `test:admin_ui::scope_form_refuses_a_session_whose_credential_lost_stoa_admin`
  `test:admin_ui::scope_form_post_with_csrf_changes_the_scopes_and_shows_the_result`
  `test:admin_ui::scope_form_escapes_participant_names_and_keeps_an_approvals_opt_in`
- OpenBot operations are denied by default: a pinned host with no grant for the
  caller (an empty database, a host seeded without operations, another client's
  grant) shows and runs no operations tool, and an unreadable policy database
  fails closed. Only `stoa.admin` changes pins and grants, and the `openbot`
  scope alone cannot.
  `test:lib::openbot::policy_db_tests::no_grant_means_no_operations_tools`
  `test:lib::openbot::policy_db_tests::a_seeded_file_without_operations_grants_nothing`
  `test:lib::openbot::policy_db_tests::an_unreadable_policy_database_fails_closed`
  `test:openbot_policy::openbot_scope_alone_cannot_change_the_policy`
- An OpenBot grant is evaluated for the authenticated caller's own client id
  (never a request argument) united with the `*` grants; revoking a grant or
  unpinning a host refuses the next call, while a persistent peer watch job
  started earlier is running. Every change is audited with actor and time.
  `test:lib::openbot::policy_db_tests::star_grant_unites_with_the_callers_own_grant`
  `test:lib::openbot::tests::revoking_or_unpinning_refuses_the_next_call_while_the_watch_runs`
  `test:lib::openbot::policy_db_tests::every_change_is_audited_with_actor_and_time`
- Editing the shared house rules needs the `general.edit` scope, which is off by
  default and granted per participant by the operator through the admin tools.
  `stoa.admin` does not carry it, and reading the guidance and its history needs
  no scope. Participants are the operator's own agents acting for the operator;
  the operator decides who may change shared guidance, and every change is
  attributed and revertible through `general.guidance_history`.
  Behaviour change: `general.guidance_update` used to be open to every
  authenticated participant, so existing static keys, machine clients and local
  accounts lose guidance editing until the operator grants `general.edit`. A
  holder of `stoa.admin` is not locked out: it creates a new key or machine
  client with `general.edit` through `admin.create_static_key` or
  `admin.create_machine_client` (or the admin UI form, scopes field); an
  identity-provider participant needs the `general_edit` claim mapped. Loopback
  development mode with auth disabled still holds every surface scope.
  `test:integration::guidance_edit_tools_need_general_edit_and_reads_do_not`
  `test:integration::general_edit_is_off_by_default_and_granted_per_participant_by_the_operator`
  `test:lib::auth::tests::general_edit_entitlement_authoritative_and_implies_nothing`
- `approvals.answer` is never implied by any other scope, admin scopes
  included, and is not granted by default or in loopback development mode.
  `test:lib::auth::tests::approvals_never_implied_and_not_in_dev`
  `test:lib::oauth::tests::approvals_granted_only_on_explicit_request_and_entitlement`
- Dynamic client registration accepts only allowlisted redirect URIs.
  `test:integration::oauth_facade_flow`
- A confidential client's secret is shown once, in the registration response,
  and only its SHA-256 hash is stored.
  `test:integration::confidential_client_registers_and_obtains_tokens_with_its_secret`
- The token endpoint refuses an authorization-code or refresh request from a
  confidential client that omits its secret, presents a wrong or another
  client's secret, or presents it through a method it did not register. A
  refused refresh does not revoke the refresh token.
  `test:integration::confidential_client_token_requests_without_its_secret_are_refused`
  `test:integration::client_secret_basic_is_honored_and_secret_is_checked_on_refresh`
- A public client (no secret) that presents a client secret is refused, at the
  token and revocation endpoints, rather than having the secret ignored. An
  empty secret field counts as none.
  `test:integration::public_client_presenting_a_secret_is_refused_on_token_and_revoke`
- Token revocation authenticates the client by the rules of the token endpoint.
  A token can be revoked only by the client it was issued to. Wrong or missing
  credentials get the token endpoint's `invalid_client`; an unknown token, or
  another client's, gets the same empty 200, so the response reveals nothing.
  `test:integration::revoke_authenticates_the_client_and_only_the_issuing_client_revokes`
- Dynamic client registration is rate-limited per source address with a bounded
  in-memory counter (429 and `Retry-After` when exceeded; an IPv6 source is
  counted by its /64), and the number of
  registered clients is capped (403 at the cap). Both are set by
  `STOA_REGISTER_RATE_PER_HOUR` and `STOA_REGISTER_MAX_CLIENTS`.
  `test:integration::registration_is_rate_limited_per_source_with_retry_after`
  `test:integration::registration_stops_at_the_global_client_cap`
  `test:lib::register_limit::tests::per_source_limit_then_retry_after_counts_down`
  `test:lib::register_limit::tests::full_map_of_live_sources_fails_closed_without_eviction`
  `test:lib::register_limit::tests::memory_per_source_is_bounded_by_the_limit`
  `test:lib::register_limit::tests::ipv6_sources_share_a_slash_64`
- PKCE with S256 is required to authorize.
  `test:integration::pkce_s256_is_required`
- `/mcp` refuses a request whose `Host` header is not in the allowlist
  (`STOA_ALLOWED_HOSTS`), even with a valid key.
  `test:integration::host_allowlist_rejects_unknown_host`
- `/mcp` refuses any request that carries an `Origin` header unless
  `STOA_DENY_ORIGIN` is turned off.
  `test:integration::origin_header_is_denied_by_default`
  `test:integration::origin_denial_can_be_switched_off`
- Registered OpenCode and InstaBox server URLs may not embed credentials or
  name cloud-metadata hosts, and Krino endpoints are refused unless HTTPS (or an
  explicit loopback opt-in) and never follow redirects.
  `test:lib::opencode::tests::url_normalization`
  `test:lib::instabox::tests::base_url_validation`
  `test:krino::krino_http_requires_explicit_loopback_opt_in_and_rejects_redirects`
- Webhook callbacks must be public https or same-host loopback http unless an
  operator allows more; link-local and cloud-metadata addresses can never be
  allowed; every resolved address must pass and the checked address is the one
  connected to.
  `test:lib::knock::tests::allowed_range_admits_private_targets_over_http_and_https`
  `test:lib::knock::tests::disallowed_range_is_still_refused`
  `test:lib::knock::tests::metadata_and_link_local_are_never_allowed`
  `test:lib::knock::tests::every_resolved_address_must_pass_and_is_the_one_pinned`
  `test:registry::callback_ranges_seed_once_and_refuse_the_floor`
- Webhook delivery, OpenCode and InstaBox upstream calls do not follow
  redirects.
  `test:knock::webhook_delivery_does_not_follow_redirects`
  `test:integration::opencode_upstream_does_not_follow_redirects`
  `test:instabox::instabox_api_does_not_follow_redirects`
- The feedback module is off unless the operator sets both a target repository
  and a token file, and its tool is absent from discovery until then.
  `test:feedback::feedback_tool_is_absent_until_configured`
- Feedback submissions that contain a secret, an e-mail address or a local user
  path are refused before any upstream call, and the refusal names only the class.
  `test:feedback::content_with_secret_email_or_local_path_is_refused_upstream_never_sees_it`
  `test:lib::feedback::tests::content_rules_match_the_privacy_scan_classes`
- Feedback submissions are rate limited per client; refused attempts count, and
  the limiter's memory is bounded.
  `test:feedback::rate_limit_is_enforced_per_client`
  `test:lib::feedback::tests::rate_map_stays_bounded`
- Feedback text is stripped of invisible characters before the content check, and
  `@` mentions and issue references are defused before the issue is filed, so an
  agent cannot notify arbitrary users. The issue API client never follows redirects.
  `test:lib::feedback::tests::invisible_characters_cannot_split_a_secret`
  `test:feedback::mentions_are_neutralized_and_redirects_are_not_followed`
- The feedback GitHub token is read from a file at startup and is never part of an
  issue body, a tool result or debug output.
  `test:feedback::valid_submission_creates_one_issue_in_the_configured_repository`
  `test:lib::feedback::tests::debug_output_never_shows_the_token`
- The feedback API base URL must be HTTPS, or plain HTTP on a loopback host, and
  carries no credentials, query or fragment.
  `test:lib::feedback::tests::repo_and_base_url_validation`
- The admin UI is reachable only with a session that holds `stoa.admin`, and
  the session ends when the key that opened it is disabled.
  `test:admin_ui::admin_pages_refuse_without_a_session`
  `test:admin_ui::sign_in_requires_stoa_admin`
  `test:admin_ui::session_ends_when_its_key_is_disabled`
- The admin UI signs in through Stoa's own authorization flow as the built-in
  client `stoa-admin-ui`: PKCE, a fixed redirect to `/admin/callback`, no
  secret and no refresh token. It is the only client that can be granted
  `stoa.admin` through OAuth, and only to an identity entitled to it: a local
  account that holds `stoa.admin`, or an upstream identity with the
  `stoa_admin` claim. Dynamically registered, static and machine clients are
  refused it. The token it receives starts the UI session and is discarded: it
  is refused as a bearer at `/mcp`, so OAuth still never yields `stoa.admin`
  for MCP calls.
  `test:admin_ui::builtin_client_signs_a_local_admin_in_through_the_authorization_flow`
  `test:admin_ui::only_the_builtin_admin_client_can_be_granted_stoa_admin`
  `test:integration::upstream_admin_signs_in_through_the_built_in_client_only_with_the_claim`
  `test:lib::oauth::tests::admin_ui_grant_is_only_requested_and_entitled_stoa_admin`
- The built-in sign-in's `state` is single-use and bound to the browser that
  started it by a cookie, and its authorization code is single-use, PKCE-bound
  and redirect-bound. A mismatched state, a foreign browser, a replayed
  callback or a wrong verifier starts no session.
  `test:admin_ui::builtin_admin_sign_in_rejects_bad_state_wrong_browser_and_replayed_callbacks`
  `test:admin_ui::builtin_client_codes_are_single_use_and_pkce_and_redirect_bound`
- Admin UI sign-in with a local account needs `stoa.admin` on that account, a
  same-origin request and the local sign-in rate limit, and only when local
  sign-in is enabled. The session ends on the next request once the account is
  disabled, expires, is reset, or loses `stoa.admin`.
  `test:admin_ui::local_admin_signs_in_without_a_token`
  `test:admin_ui::local_admin_sign_in_rejects_what_it_should`
  `test:admin_ui::local_admin_sign_in_is_rate_limited`
  `test:admin_ui::local_admin_session_ends_when_the_account_loses_access`
  `test:admin_ui::builtin_admin_session_ends_when_the_account_is_disabled`
- `stoa.admin` can be listed for a local account, but an OAuth request never
  grants it, except to the built-in admin client as described above.
  `test:lib::local_auth::tests::stoa_admin_is_storable_but_never_oauth_granted`
  `test:local_auth::local_scope_intersection_no_implicit_admin_or_approvals`
  `test:admin_ui::only_the_builtin_admin_client_can_be_granted_stoa_admin`
- Every admin UI change needs a same-origin request and the session's CSRF
  token; the pages load no script or external asset and the session cookie is
  HttpOnly and SameSite=Strict.
  `test:admin_ui::mutations_need_same_origin_and_the_csrf_token`
- Admin forms use the `same-origin` referrer policy so the browser can send
  its origin on a form submission. A logout request with a null origin is
  refused even with a valid session and CSRF token.
  `test:admin_ui::admin_forms_preserve_the_browser_origin_on_same_origin_posts`
- After a successful sign-in through an external identity provider, the
  admin callback returns a script-free page that opens `/admin` in a new
  same-site navigation. This lets the browser send the Strict session cookie.
  The page uses `no-referrer` to keep the callback URL out of the next request.
  `test:integration::upstream_admin_signs_in_through_the_built_in_client_only_with_the_claim`
- The admin UI never renders keys, secrets or hashes; a new one is shown once,
  in the response that created it.
  `test:admin_ui::secrets_are_never_rendered_and_one_time_values_show_once`
- Admin UI changes go through the same registry code as the `admin.*` tools.
  `test:admin_ui::ui_changes_use_the_registry_paths_of_the_admin_tools`
- A disabled module's tools leave `tools/list` and calls to them are refused,
  immediately and across restarts; disabling every module never removes admin
  access.
  `test:admin_ui::disabling_a_module_hides_and_refuses_its_tools_immediately`
  `test:admin_ui::disabling_every_module_never_removes_admin_access`
  `test:admin_ui::module_state_survives_a_restart`
- The last active credential holding `stoa.admin` cannot be disabled or deleted
  through the tools or the UI.
  `test:admin_ui::the_last_admin_credential_cannot_be_disabled_or_deleted`
- Local sign-in stores passwords as Argon2id hashes with unique salts.
  `test:lib::local_auth::tests::password_hash_is_argon2id_with_unique_salts`
- Local sign-in requires a CSRF token and a same-origin request, and is rate
  limited.
  `test:local_auth::local_login_csrf_origin_and_transport_guards`
  `test:local_auth::local_login_rate_limit_is_bounded`
- Local sign-in ignores forwarded headers unless they come from a trusted
  proxy, and refuses plain HTTP except for direct loopback use.
  `test:lib::local_auth::tests::trusted_proxy_forwarded_and_proxied_plaintext_fail_closed`
  `test:local_auth::local_login_rejects_forwarded_only_and_proxied_plaintext`
- Disabling, expiring or resetting a local account invalidates its tokens on
  the next request.
  `test:local_auth::local_disable_expiry_reset_and_version_bump_invalidate_immediately`

## Operating notes

These are advice, not claims.

- Anyone with the signing key can mint tokens, and anyone with the secrets
  directory holds every upstream credential. Protect both, run behind a TLS
  proxy, and run as a dedicated user.
- Webhook secrets are stored as-is in the database (the signer needs them
  back), so the database file is as sensitive as the signing key.
- Backups: the database runs in WAL mode, so recent writes can sit in
  `stoa.sqlite-wal` until a checkpoint, and `stoa.sqlite-shm` is the index for
  that file. Copying `stoa.sqlite` alone can miss committed changes. Either
  stop Stoa and copy all three files together, or, while it runs, use
  `sqlite3 stoa.sqlite ".backup backup.sqlite"`, which is consistent under
  concurrent writes. A module's `receipts.sqlite` has its own sidecars and
  needs the same treatment. `stoa doctor` reports the journal mode and busy
  timeout of the live database.
- The MCP library echoes tool results, including a one-time webhook secret,
  when logging at trace level. Keep production at debug or below.
- A session for an upstream identity, whether from the built-in sign-in or a
  pasted access token, lasts at most an hour and is not re-checked against the
  identity provider: disabling or revoking that identity there does not end the
  session before then, and a restart ends it. Prefer a local account or an
  admin key, whose sessions end on the next request when the account or key is
  disabled.
- Keep one admin key as break-glass. Local accounts and IdP claims are not
  counted when Stoa protects the last admin; `stoa admin-key-add` on the host
  is the recovery path.
- An OpenCode server with no password is open to anyone who can reach it; fix
  that at that server.
