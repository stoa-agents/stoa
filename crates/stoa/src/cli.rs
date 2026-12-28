//! The command line surface, in one table so `--help` and the generated
//! reference cannot disagree with each other.

/// (usage, one-line description). `stoa` with no command runs the server.
pub const COMMANDS: &[(&str, &str)] = &[
    (
        "doctor [--json] [--hardening]",
        "Probe this installation and say what is wrong; exit 1 if any probe fails. --hardening adds permission and backup findings, printed only when there are some.",
    ),
    (
        "connect <client> [--url BASE_URL]",
        "Print the exact settings to add Stoa to a client (claude-code, claude.ai, chatgpt, generic-mcp), from the server's OAuth metadata.",
    ),
    (
        "reference",
        "Print the generated reference (docs/reference.md) as markdown.",
    ),
    (
        "healthcheck",
        "Container health probe: an unauthenticated POST /mcp must be challenged.",
    ),
    ("check", "Print registered servers and auth mode as JSON."),
    (
        "admin-key-add --name NAME [--scopes a,b]",
        "Add a static key with the key read from stdin (bootstrap or recovery; default scope stoa.admin).",
    ),
    ("admin-key-list", "List static keys: name, state, scopes."),
    (
        "admin-key-disable <name> | admin-key-enable <name>",
        "Disable or enable a static key.",
    ),
    (
        "local-user-add <username> [--scopes a,b] [--expires-at EPOCH] [--expires-in-secs N]",
        "Add a local sign-in account; the password is read from stdin.",
    ),
    (
        "local-user-passwd <username>",
        "Reset a local account's password from stdin.",
    ),
    (
        "local-user-disable <username> | local-user-enable <username>",
        "Disable or enable a local account.",
    ),
    (
        "local-user-expire <username> [EPOCH]",
        "Set or clear a local account's expiry.",
    ),
    ("local-user-list", "List local accounts."),
    (
        "openbot-login",
        "Sign in the OpenBot account on a dedicated device (needs a terminal).",
    ),
    (
        "openbot-check",
        "Print the OpenBot account and host status as JSON.",
    ),
    (
        "--version | -V",
        "Print the package version and source commit (unknown if unavailable).",
    ),
    ("--help", "Print this list."),
];

pub fn help() -> String {
    let mut out = String::from(
        "usage: stoa [command]\n\nWith no command, runs the server (configured by STOA_* environment variables).\n\n",
    );
    for (usage, doc) in COMMANDS {
        out.push_str(&format!("  {usage}\n      {doc}\n"));
    }
    out.push_str("\nEvery variable, tool and scope: stoa reference\n");
    out
}
