//! `stoa connect <client>`: exact client settings, derived from the server's
//! own OAuth metadata (RFC 9728 protected-resource and RFC 8414
//! authorization-server documents), never written by hand.

use std::time::Duration;

use serde_json::Value;

use crate::config::{Config, DEFAULT_CLIENT_REDIRECTS};
use crate::oauth;

pub const CLIENTS: &[&str] = &["claude-code", "claude.ai", "chatgpt", "generic-mcp"];

/// What the server advertises about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub resource: String,
    pub authorization_servers: Vec<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub registration_endpoint: Option<String>,
    pub scopes: Vec<String>,
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

impl Metadata {
    /// Build from the two metadata documents. The authorization-server
    /// document is absent when the server runs without the OAuth facade
    /// (static keys and trusted-issuer tokens only).
    pub fn from_documents(resource: &Value, auth_server: Option<&Value>) -> anyhow::Result<Self> {
        let resource_url = resource
            .get("resource")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("protected-resource metadata has no resource"))?
            .to_string();
        let field = |name: &str| {
            auth_server
                .and_then(|d| d.get(name))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        };
        let mut scopes = strings(resource.get("scopes_supported"));
        if scopes.is_empty() {
            scopes = strings(auth_server.and_then(|d| d.get("scopes_supported")));
        }
        Ok(Metadata {
            resource: resource_url,
            authorization_servers: strings(resource.get("authorization_servers")),
            authorization_endpoint: field("authorization_endpoint"),
            token_endpoint: field("token_endpoint"),
            registration_endpoint: field("registration_endpoint"),
            scopes,
        })
    }

    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        Self::from_documents(
            &oauth::protected_resource_document(config),
            oauth::authorization_server_document(config).as_ref(),
        )
    }

    /// Fetch the documents from a running server.
    pub async fn fetch(base_url: &str) -> anyhow::Result<Self> {
        let base = base_url.trim_end_matches('/');
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let get = |url: String| {
            let client = client.clone();
            async move {
                let resp = client.get(&url).send().await?;
                if !resp.status().is_success() {
                    anyhow::bail!("{url}: HTTP {}", resp.status());
                }
                Ok::<Value, anyhow::Error>(resp.json().await?)
            }
        };
        let resource = get(format!("{base}/.well-known/oauth-protected-resource/mcp")).await?;
        let auth_server = get(format!("{base}/.well-known/oauth-authorization-server"))
            .await
            .ok();
        Self::from_documents(&resource, auth_server.as_ref())
    }

    fn oauth(&self) -> bool {
        self.authorization_endpoint.is_some()
    }

    fn https(&self) -> bool {
        self.resource.starts_with("https://")
    }
}

fn defaults_for(host: &str) -> Vec<&'static str> {
    DEFAULT_CLIENT_REDIRECTS
        .iter()
        .copied()
        .filter(|p| p.contains(host))
        .collect()
}

fn reach_note(md: &Metadata, client: &str) -> String {
    if md.https() {
        String::new()
    } else {
        format!(
            "Warning: {} is not https. {client} connects from the vendor's cloud, so it needs a \
             public https URL (see crates/knockd/README.md for tunnels).\n\n",
            md.resource
        )
    }
}

fn oauth_lines(md: &Metadata) -> String {
    let mut out = String::new();
    if md.oauth() {
        out.push_str("Sign-in is OAuth 2.1 with PKCE (S256) and dynamic client registration; the client discovers everything from the resource URL.\n");
        if let Some(e) = &md.authorization_endpoint {
            out.push_str(&format!("  authorization endpoint: {e}\n"));
        }
        if let Some(e) = &md.token_endpoint {
            out.push_str(&format!("  token endpoint:         {e}\n"));
        }
        if let Some(e) = &md.registration_endpoint {
            out.push_str(&format!("  registration endpoint:  {e}\n"));
        }
    } else {
        out.push_str("This server has no OAuth facade: send a bearer key (static key or machine-client token) or a token from a trusted issuer.\n");
        for a in &md.authorization_servers {
            out.push_str(&format!("  trusted authorization server: {a}\n"));
        }
    }
    if !md.scopes.is_empty() {
        out.push_str(&format!("Scopes offered: {}\n", md.scopes.join(" ")));
    }
    out
}

/// The text to show for `client`, or an error naming the valid clients.
pub fn render(client: &str, md: &Metadata) -> Result<String, String> {
    let mut out = String::new();
    match client {
        "claude-code" => {
            out.push_str("Add Stoa to Claude Code:\n\n");
            out.push_str(&format!(
                "  claude mcp add --transport http stoa {}\n\n",
                md.resource
            ));
            if md.oauth() {
                out.push_str("Then run /mcp inside Claude Code, select stoa and follow the steps in your browser to sign in.\n\n");
            }
            out.push_str("With a static key instead of OAuth:\n\n");
            out.push_str(&format!(
                "  claude mcp add --transport http stoa {} --header \"Authorization: Bearer <KEY>\"\n\n",
                md.resource
            ));
            out.push_str(&oauth_lines(md));
        }
        "claude.ai" => {
            out.push_str(&reach_note(md, "claude.ai"));
            out.push_str("In claude.ai open https://claude.ai/customize/connectors. If you see Your plugins, select Connectors. Choose Add > Add custom connector. Enter this Server URL and select Continue.\n\n");
            out.push_str(&format!("  {}\n\n", md.resource));
            if md.oauth() {
                out.push_str("Check the name and keep OAuth as the sign-in method. Under OAuth client, select Automatic registration (DCR). Select Add and sign in to Stoa. Check that the connector shows Connected.\n\n");
            } else {
                out.push_str("This server has no OAuth facade: choose API key as the sign-in method and enter a key, or No sign-in if the server takes none. Select Add.\n\n");
            }
            out.push_str("On Team or Enterprise plans, an Owner adds Stoa under Organization settings > Connectors. Members then select Connect and sign in individually.\n\n");
            out.push_str(&oauth_lines(md));
            let cb = defaults_for("claude.ai");
            if !cb.is_empty() {
                out.push_str(
                    "\nThe OAuth callback claude.ai uses must be in the redirect allowlist:\n",
                );
                for c in cb {
                    out.push_str(&format!("  {c}\n"));
                }
                out.push_str("Fresh installs include it; an older install adds it with the admin tool admin.add_redirect_pattern.\n");
            }
        }
        "chatgpt" => {
            out.push_str(&reach_note(md, "ChatGPT"));
            out.push_str("In ChatGPT (Business, Enterprise or Edu), open Plugins and select Add > Add custom MCP server. Enter a name. Under Connection, enter this Server URL.\n\n");
            out.push_str(&format!("  {}\n\n", md.resource));
            if md.oauth() {
                out.push_str("Select OAuth under Authentication. In Advanced OAuth settings, keep Dynamic Client Registration (DCR) and select only the scopes you need. ");
            } else {
                out.push_str("Check that the available authentication methods support this server before continuing. ");
            }
            out.push_str("Review the risk warning. If you accept it, select I understand and want to continue, then Create as a plugin. Follow the prompts to connect. Review the discovered tools before use. Developer mode is not required.\n\n");
            out.push_str(&oauth_lines(md));
            let cb = defaults_for("chatgpt.com");
            if !cb.is_empty() {
                out.push_str(
                    "\nThe OAuth callbacks ChatGPT uses must be in the redirect allowlist:\n",
                );
                for c in cb {
                    out.push_str(&format!("  {c}\n"));
                }
                out.push_str("Fresh installs include them; an older install adds them with the admin tool admin.add_redirect_pattern.\n");
            }
        }
        "generic-mcp" => {
            out.push_str("Any MCP client that speaks streamable HTTP:\n\n");
            out.push_str(&format!("  server URL: {}\n", md.resource));
            out.push_str("  transport:  streamable HTTP\n\n");
            out.push_str(&oauth_lines(md));
            out.push_str("\nStatic key: send the header\n\n  Authorization: Bearer <KEY>\n");
        }
        other => {
            return Err(format!(
                "unknown client {other:?}; valid clients: {}",
                CLIENTS.join(", ")
            ));
        }
    }
    // Suggest HTTPS or a loopback HTTP endpoint. Avoid copying arbitrary
    // paths, userinfo or query parameters into a chat prompt.
    // Setup instructions above retain the original resource URL.
    let endpoint = match url::Url::parse(&md.resource) {
        Ok(url)
            if (url.scheme() == "https"
                || (url.scheme() == "http"
                    && match url.host() {
                        Some(url::Host::Domain("localhost")) => true,
                        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                        _ => false,
                    }))
                && matches!(url.path(), "/mcp" | "/mcp/")
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none()
                && !md.resource.chars().any(char::is_control) =>
        {
            url.to_string()
        }
        _ => "<configured MCP endpoint>".to_owned(),
    };
    out.push_str(&format!(
        "\nSuggested first prompt\n\nConnect to Stoa at {endpoint}. \
         Discover its capabilities, read its guidance and prepare yourself to collaborate with other participants according to the operator's instructions.\n"
    ));
    Ok(out)
}

/// `stoa connect <client> [--url BASE_URL]`; returns the process exit code.
pub async fn cli(args: &[String], config: impl FnOnce() -> anyhow::Result<Config>) -> i32 {
    let mut client: Option<&str> = None;
    let mut url: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" => {
                i += 1;
                url = args.get(i).map(String::as_str);
                if url.is_none() {
                    eprintln!("--url needs a value");
                    return 2;
                }
            }
            a if client.is_none() && !a.starts_with("--") => client = Some(a),
            a => {
                eprintln!("unexpected argument {a}");
                return 2;
            }
        }
        i += 1;
    }
    let Some(client) = client else {
        eprintln!(
            "usage: stoa connect <client> [--url BASE_URL]\nvalid clients: {}",
            CLIENTS.join(", ")
        );
        return 2;
    };
    if !CLIENTS.contains(&client) {
        eprintln!(
            "unknown client {client:?}; valid clients: {}",
            CLIENTS.join(", ")
        );
        return 2;
    }
    let md = match url {
        Some(u) => Metadata::fetch(u).await,
        None => config().and_then(|c| Metadata::from_config(&c)),
    };
    match md
        .map_err(|e| e.to_string())
        .and_then(|m| render(client, &m))
    {
        Ok(text) => {
            print!("{text}");
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}
