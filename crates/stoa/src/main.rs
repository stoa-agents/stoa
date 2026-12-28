use std::sync::Arc;

use stoa::{AppState, build_router, config::Config};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
    let args: Vec<String> = std::env::args().collect();
    // Commands that must work without a valid configuration (or that read
    // none) run before the configuration is loaded.
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V") => {
            println!(
                "stoa {} ({})",
                env!("CARGO_PKG_VERSION"),
                env!("BUILD_REVISION")
            );
            return Ok(());
        }
        Some("--help" | "-h" | "help") => {
            print!("{}", stoa::cli::help());
            return Ok(());
        }
        Some("reference") => {
            print!("{}", stoa::reference::render()?);
            return Ok(());
        }
        Some("doctor") => {
            let mut report = stoa::doctor::run(|k| std::env::var(k).ok()).await;
            if args.iter().any(|a| a == "--hardening") {
                report
                    .probes
                    .extend(stoa::doctor::hardening(|k| std::env::var(k).ok()));
            }
            if args.iter().any(|a| a == "--json") {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.to_text());
            }
            std::process::exit(report.exit_code());
        }
        Some("connect") => {
            std::process::exit(stoa::connect::cli(&args[2..], Config::from_env).await);
        }
        _ => {}
    }
    let config = Config::from_env()?;
    if stoa::local_auth::maybe_handle_local_user_cli(&args, &config)? {
        return Ok(());
    }
    if args.iter().any(|a| a == "healthcheck") {
        // Container healthcheck: unauthenticated POST /mcp must return 401
        // with a resource_metadata challenge (auth enabled), or 200/4xx from
        // the MCP layer in dev mode. No external tools assumed in the image.
        let port = config
            .bind
            .rsplit(':')
            .next()
            .unwrap_or("18765")
            .to_string();
        let host = url::Url::parse(&config.base_url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_string()))
            .unwrap_or_else(|| "127.0.0.1".into());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let resp = client
            .post(format!("http://127.0.0.1:{port}/mcp"))
            .header("host", &host)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)
            .send()
            .await?;
        let status = resp.status();
        let challenge = resp
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if config.auth_disabled {
            if status.is_success() || status.as_u16() == 400 {
                println!("ok (dev mode, HTTP {status})");
                return Ok(());
            }
            anyhow::bail!("healthcheck failed: HTTP {status}");
        }
        if status.as_u16() == 401 && challenge.contains("resource_metadata=") {
            println!("ok (401 challenge)");
            return Ok(());
        }
        anyhow::bail!(
            "healthcheck failed: HTTP {status}, challenge present: {}",
            !challenge.is_empty()
        );
    }
    #[cfg(feature = "openbot")]
    if args.iter().any(|a| a == "openbot-login") {
        // Operator-only account sign-in (login): needs a
        // real terminal. The email code is
        // read from the terminal and never logged or stored; only
        // the issued session token is written, to the private
        // session file behind its credential_ref.
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            anyhow::bail!("Login needs a terminal");
        }
        struct TerminalPrompt;
        impl stoa::openbot::LoginPrompt for TerminalPrompt {
            fn email(&mut self) -> Result<String, stoa::openbot::OpenBotError> {
                use std::io::BufRead;
                eprint!("OpenBot account email: ");
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| stoa::openbot::OpenBotError::Unavailable(e.to_string()))?;
                Ok(line)
            }
            fn code(&mut self) -> Result<String, stoa::openbot::OpenBotError> {
                use std::io::BufRead;
                // This CLI reads a plain terminal line (still never
                // logged/stored).
                eprint!("Email code: ");
                let stdin = std::io::stdin();
                let mut line = String::new();
                stdin
                    .lock()
                    .read_line(&mut line)
                    .map_err(|e| stoa::openbot::OpenBotError::Unavailable(e.to_string()))?;
                Ok(line)
            }
        }
        let reference = config
            .openbot_session_credential_ref
            .clone()
            .ok_or_else(|| anyhow::anyhow!("STOA_OPENBOT_SESSION_CREDENTIAL_REF not set"))?;
        let secrets_dir = config
            .secrets_dir
            .clone()
            .ok_or_else(|| anyhow::anyhow!("STOA_SECRETS_DIR not set"))?;
        let db = stoa::db::Db::open(&config.db_path())?;
        stoa::registry::seed(&db, &config)?;
        let api_url = db
            .setting(stoa::registry::SETTING_OPENBOT_API_URL)
            .ok_or_else(|| anyhow::anyhow!(stoa::openbot::ENDPOINTS_NOT_CONFIGURED))?;
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()?;
        stoa::openbot::login(
            &client,
            &api_url,
            &secrets_dir,
            &reference,
            &mut TerminalPrompt,
        )
        .await?;
        println!("Signed in on a dedicated device. No browser session used.");
        return Ok(());
    }
    let state = AppState::new(config)?;
    #[cfg(feature = "openbot")]
    if args.iter().any(|a| a == "openbot-check") {
        // Account/host status report as JSON, with the check
        // exit-code mapping.
        match state.openbot.check_service().await {
            Ok(report) => {
                println!(
                    "{}",
                    serde_json::to_string(&report).unwrap_or_else(|_| "{}".into())
                );
                let code = stoa::openbot::check_exit_code(&report);
                if code != 0 {
                    std::process::exit(code);
                }
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    if args.iter().any(|a| a == "check") {
        let servers = state.db.list_servers()?;
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "registered_servers": servers.iter().map(|s| &s.name).collect::<Vec<_>>(),
                "auth_disabled": state.config.auth_disabled,
                "oauth_facade": state.config.facade_enabled(),
            })
        );
        return Ok(());
    }
    let bind = state.config.bind.clone();
    let router = build_router(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(
        "stoa {} listening on {bind}, resource {}",
        env!("CARGO_PKG_VERSION"),
        state.config.resource_url
    );
    // OpenBot watch jobs follow the server lifecycle, like the
    // server lifespan: start after the
    // listener is bound, stop on shutdown.
    #[cfg(feature = "openbot")]
    state.openbot.start_watch();
    let served = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await;
    #[cfg(feature = "openbot")]
    state.openbot.stop_watch().await;
    served?;
    Ok(())
}
