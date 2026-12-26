//! `admin.*` tools: manage the registration state (static keys, machine
//! clients, allowed OAuth redirect patterns). Hidden from `tools/list` and
//! refused at call time (middleware and handler) without `stoa.admin`.

use rmcp::{
    ErrorData as McpError, RoleServer, handler::server::wrapper::Parameters, model::*,
    service::RequestContext, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::auth::SCOPE_STOA_ADMIN;
use crate::registry::{self, RegistryKind};
use crate::tools::{StoaServer, auth_of, err, ok, require};

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CreateCredentialParams {
    /// Name (static key) or client_id (machine client): 1-64 characters of
    /// letters, digits, '.', '_' or '-'.
    pub name: String,
    /// Scopes to grant; empty means opencode.use. approvals.answer is never
    /// grantable here.
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetScopesParams {
    /// static_key or machine_client.
    pub kind: registry::ScopeKind,
    /// Key name, or machine client_id.
    pub id: String,
    /// The complete new scope list; it replaces the current one, so a scope
    /// left out is revoked. Empty means opencode.use. approvals.answer is never
    /// grantable here; an opt-in already held is kept as it is.
    #[serde(default)]
    pub scopes: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddRedirectPatternParams {
    /// Exact https redirect URI, or a prefix ending in `/*`; loopback http
    /// may use a port wildcard such as `http://localhost:*/*`.
    pub pattern: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddCallbackRangeParams {
    /// CIDR such as `192.168.1.0/24` or `fd00::/8`; a bare address is one
    /// host. Link-local, cloud-metadata, multicast and unspecified ranges
    /// are refused.
    pub cidr: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetSettingParams {
    /// openbot_api_url (https origin) or openbot_signal_url (wss URL).
    pub name: String,
    /// New value; omit or null to unset.
    #[serde(default)]
    pub value: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetModuleParams {
    /// A compiled-in module (see admin.list_modules).
    pub name: String,
    pub enabled: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListRegistryParams {
    pub kind: RegistryKind,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetDisabledParams {
    pub kind: RegistryKind,
    /// Key name, machine client_id, redirect pattern or CIDR.
    pub id: String,
    pub disabled: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DeleteRegistryParams {
    pub kind: RegistryKind,
    /// Key name, machine client_id, redirect pattern or CIDR.
    pub id: String,
}

#[tool_router(router = admin_tool_router, vis = "pub(crate)")]
impl StoaServer {
    #[tool(
        name = "admin.create_static_key",
        description = "Create a static bearer key with the given scopes. The key is returned once in this result and only its hash is stored; it cannot be read back. Takes effect immediately. Requires stoa.admin."
    )]
    async fn admin_create_static_key(
        &self,
        Parameters(p): Parameters<CreateCredentialParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::create_static_key(&self.state.db, &p.name, &p.scopes).map_err(err)?)
    }

    #[tool(
        name = "admin.create_machine_client",
        description = "Create a machine client for the client_credentials grant. The secret is returned once in this result and only its hash is stored. Takes effect immediately. Requires stoa.admin."
    )]
    async fn admin_create_machine_client(
        &self,
        Parameters(p): Parameters<CreateCredentialParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::create_machine_client(&self.state.db, &p.name, &p.scopes).map_err(err)?)
    }

    #[tool(
        name = "admin.set_scopes",
        description = "Replace the full scope list of a static key or machine client, so a scope left out is revoked. Validated against the known surface scopes. approvals.answer is refused; an operator opt-in already held is left unchanged (it can be neither granted nor removed here). A static key's change applies on its next request. A machine client's change applies to access tokens issued after it; tokens already issued keep their scopes until they expire. Every change is audited with the actor and time. Requires stoa.admin."
    )]
    async fn admin_set_scopes(
        &self,
        Parameters(p): Parameters<SetScopesParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let auth = auth_of(&ctx);
        require(&auth, SCOPE_STOA_ADMIN)?;
        ok(
            registry::set_scopes(&self.state.db, &auth.subject, p.kind, &p.id, &p.scopes)
                .map_err(err)?,
        )
    }

    #[tool(
        name = "admin.add_redirect_pattern",
        description = "Allow an OAuth client redirect URI pattern for dynamic client registration. Same matching as the built-in defaults: exact URI, or prefix ending in /*. Takes effect immediately. Requires stoa.admin."
    )]
    async fn admin_add_redirect_pattern(
        &self,
        Parameters(p): Parameters<AddRedirectPatternParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::add_redirect_pattern(&self.state.db, &p.pattern).map_err(err)?)
    }

    #[tool(
        name = "admin.add_callback_range",
        description = "Allow webhook callback URLs that resolve into a network (a LAN, VM network or tailnet), over http or https. By default only public https and same-host loopback http are allowed. Link-local and cloud-metadata ranges can never be allowed. Takes effect on the next delivery. Requires stoa.admin."
    )]
    async fn admin_add_callback_range(
        &self,
        Parameters(p): Parameters<AddCallbackRangeParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::add_callback_range(&self.state.db, &p.cidr).map_err(err)?)
    }

    #[tool(
        name = "admin.set_setting",
        description = "Set or unset a server setting (openbot_api_url, openbot_signal_url). These are required to use the OpenBot module and have no defaults; they are endpoint URLs, not secrets. Takes effect on the next OpenBot call. Requires stoa.admin."
    )]
    async fn admin_set_setting(
        &self,
        Parameters(p): Parameters<SetSettingParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::set_setting(&self.state.db, &p.name, p.value.as_deref()).map_err(err)?)
    }

    #[tool(
        name = "admin.list_settings",
        description = "List server settings and their values (endpoint URLs only, never secrets). Requires stoa.admin."
    )]
    async fn admin_list_settings(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        let items: Vec<_> = self
            .state
            .db
            .settings_list()
            .into_iter()
            .map(|(name, value)| serde_json::json!({"name": name, "value": value}))
            .collect();
        ok(serde_json::json!({"items": items}))
    }

    #[tool(
        name = "admin.list_modules",
        description = "List the modules compiled into this server and whether each is enabled. Requires stoa.admin."
    )]
    async fn admin_list_modules(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::list_modules(&self.state.db))
    }

    #[tool(
        name = "admin.set_module",
        description = "Enable or disable a module at runtime. A disabled module's tools disappear from tools/list and calls to them are refused immediately; no restart. The admin and general tools are not modules and stay available. Requires stoa.admin."
    )]
    async fn admin_set_module(
        &self,
        Parameters(p): Parameters<SetModuleParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::set_module_enabled(&self.state.db, &p.name, p.enabled).map_err(err)?)
    }

    #[tool(
        name = "admin.list",
        description = "List registered static keys, machine clients, redirect patterns or callback ranges (kind: static_key | machine_client | redirect_pattern | callback_range) with scopes and disabled state. Never returns key material. Requires stoa.admin."
    )]
    async fn admin_list(
        &self,
        Parameters(p): Parameters<ListRegistryParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        let items = self.state.db.registry_list(p.kind).map_err(err)?;
        ok(serde_json::json!({"items": items}))
    }

    #[tool(
        name = "admin.set_disabled",
        description = "Disable or re-enable a static key, machine client, redirect pattern or callback range without deleting it. A disabled static key is rejected on its next request; machine-client access tokens already issued live until they expire. Requires stoa.admin."
    )]
    async fn admin_set_disabled(
        &self,
        Parameters(p): Parameters<SetDisabledParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::set_disabled(&self.state.db, p.kind, &p.id, p.disabled).map_err(err)?)
    }

    #[tool(
        name = "admin.delete",
        description = "Delete a static key, machine client, redirect pattern or callback range. Deleted entries are not re-seeded from env or files. Requires stoa.admin."
    )]
    async fn admin_delete(
        &self,
        Parameters(p): Parameters<DeleteRegistryParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(registry::delete(&self.state.db, p.kind, &p.id).map_err(err)?)
    }
}

#[cfg(feature = "openbot")]
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetOpenBotHostParams {
    /// Host id: 1-64 characters of letters, digits, '.', '_' or '-'.
    pub host_id: String,
    /// Host fingerprint: 64 lowercase hex characters. Omit or null to unpin
    /// the host and remove its grants.
    #[serde(default)]
    pub fingerprint: Option<String>,
}

#[cfg(feature = "openbot")]
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SetOpenBotGrantParams {
    /// A pinned host id.
    pub host_id: String,
    /// Client id the grant applies to, or "*" for every caller.
    pub client_id: String,
    /// Operations document: {"inspect": bool, "agents": {"<agent id>": [grants]},
    /// "channels": {"<channel id>": [grants]}, "workflows": {...},
    /// "broadcast_members": {"<channel id>": [member ids]},
    /// "create_agent_names": [...], "create_channel_members": [...]}.
    /// Omit or null to revoke this client's grant on the host.
    #[serde(default)]
    pub operations: Option<serde_json::Value>,
}

#[cfg(feature = "openbot")]
#[tool_router(router = openbot_admin_tool_router, vis = "pub(crate)")]
impl StoaServer {
    #[tool(
        name = "admin.set_openbot_host",
        description = "Pin an OpenBot host to a fingerprint, or unpin it by omitting fingerprint (its grants are removed too). Stored in the database and read on every call, so it takes effect on the next tools/list with no restart. Every change is audited with the actor and time. Persistent peer watch jobs start from the pinned hosts at server start: a host pinned later gets no watch job (its calls use the one-shot peer) and a host re-pinned to a new fingerprint is refused through its running watch job until the server restarts; unpinning refuses calls immediately. Requires stoa.admin."
    )]
    async fn admin_set_openbot_host(
        &self,
        Parameters(p): Parameters<SetOpenBotHostParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let auth = auth_of(&ctx);
        require(&auth, SCOPE_STOA_ADMIN)?;
        ok(crate::openbot::set_host(
            &self.state.db,
            &auth.subject,
            &p.host_id,
            p.fingerprint.as_deref(),
        )
        .map_err(err)?)
    }

    #[tool(
        name = "admin.set_openbot_grant",
        description = "Grant one client (or \"*\" for every caller) operations on a pinned OpenBot host, or revoke it by omitting operations. Takes effect on the next tools/list and call with no restart. Every change is audited with the actor and time. Requires stoa.admin."
    )]
    async fn admin_set_openbot_grant(
        &self,
        Parameters(p): Parameters<SetOpenBotGrantParams>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let auth = auth_of(&ctx);
        require(&auth, SCOPE_STOA_ADMIN)?;
        ok(crate::openbot::set_grant(
            &self.state.db,
            &auth.subject,
            &p.host_id,
            &p.client_id,
            p.operations.as_ref().filter(|v| !v.is_null()),
        )
        .map_err(err)?)
    }

    #[tool(
        name = "admin.list_openbot_policy",
        description = "List the pinned OpenBot hosts, the per-client grants and the most recent 100 audit records (who granted or revoked what, and when). Requires stoa.admin."
    )]
    async fn admin_list_openbot_policy(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        require(&auth_of(&ctx), SCOPE_STOA_ADMIN)?;
        ok(crate::openbot::list_policy(&self.state.db).map_err(err)?)
    }
}
