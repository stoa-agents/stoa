//! The generated reference is the only place tools, scopes and variables are
//! listed. These tests keep it honest; CI also regenerates it with the binary
//! and fails on any diff (`stoa reference | diff - docs/reference.md`).
use std::path::PathBuf;

fn repo_file(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

// docs/reference.md describes the default build (every module); a build with
// fewer modules legitimately generates something shorter.
#[cfg(all(
    feature = "knock",
    feature = "openbot",
    feature = "muse",
    feature = "instabox",
    feature = "krino"
))]
#[test]
fn committed_reference_matches_the_binary() {
    let generated = stoa::reference::render().unwrap();
    let path = repo_file("docs/reference.md");
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, &generated).unwrap();
    }
    let committed = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        committed == generated,
        "docs/reference.md is stale: run `stoa reference > docs/reference.md`"
    );
}

/// Every `STOA_*` name that appears in the server's sources must be in the
/// environment table, and every table row must be read by the config code.
#[test]
fn every_variable_the_code_mentions_is_in_the_reference_table() {
    let src = repo_file("crates/stoa/src");
    let mut mentioned = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let bytes = text.as_bytes();
        let mut i = 0;
        while let Some(pos) = text[i..].find("STOA_") {
            let start = i + pos;
            // `SCOPE_STOA_ADMIN` and the like are identifiers, not variables.
            let boundary = start == 0
                || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
            let mut end = start + 5;
            while end < bytes.len()
                && (bytes[end].is_ascii_uppercase()
                    || bytes[end].is_ascii_digit()
                    || bytes[end] == b'_')
            {
                end += 1;
            }
            let name = text[start..end].trim_end_matches('_').to_string();
            // A prefix such as `STOA_` in prose is not a variable.
            if boundary && name.len() > 5 {
                mentioned.insert(name);
            }
            i = end;
        }
    }
    let table: std::collections::BTreeSet<String> = stoa::config::ENV_VARS
        .iter()
        .map(|v| v.name.to_string())
        .collect();
    let missing: Vec<_> = mentioned.difference(&table).collect();
    assert!(missing.is_empty(), "not in ENV_VARS: {missing:?}");
    let config_rs = std::fs::read_to_string(src.join("config.rs")).unwrap();
    for name in &table {
        let reads = config_rs.matches(&format!("\"{name}\"")).count();
        assert!(
            reads >= 2,
            "{name} is in the table but config.rs never reads it"
        );
    }
}

#[test]
fn every_scope_has_a_description_and_every_tool_a_known_scope() {
    for scope in stoa::auth::SURFACE_SCOPES {
        assert!(
            stoa::auth::SCOPE_DOCS.iter().any(|(s, _)| s == scope),
            "no description for scope {scope}"
        );
    }
    for tool in stoa::reference::all_tools().unwrap() {
        if let Some((scope, _)) = stoa::auth::tool_scope(&tool.name) {
            assert!(stoa::auth::SURFACE_SCOPES.contains(&scope), "{}", tool.name);
        }
    }
}
