//! The hand-written docs may only say what the code can back up: every
//! security claim cites an existing test, and every troubleshooting entry
//! names a real doctor probe.
use std::collections::BTreeSet;
use std::path::PathBuf;

fn repo_file(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo_file(rel))
        .unwrap_or_else(|e| panic!("{rel}: {e}"))
        .replace("\r\n", "\n")
}

/// Citations look like `test:<target>::<name>`; `<target>` is an integration
/// test file stem or `lib` (then `<name>` is the module path of a unit test).
fn citations(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find("`test:") {
        let after = &rest[i + 6..];
        let end = after.find('`').expect("unterminated citation");
        out.push(after[..end].to_string());
        rest = &after[end..];
    }
    out
}

fn defines_test(source: &str, name: &str) -> bool {
    let needle = format!("fn {name}(");
    let lines: Vec<&str> = source.lines().collect();
    lines.iter().enumerate().any(|(i, line)| {
        line.contains(&needle)
            && lines[i.saturating_sub(4)..i]
                .iter()
                .any(|l| l.trim_start().starts_with("#[test]") || l.contains("::test]"))
    })
}

fn rust_sources(dir: PathBuf, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_sources(path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(std::fs::read_to_string(path).unwrap());
        }
    }
}

fn cited_test_exists(citation: &str) -> bool {
    let (target, name) = citation.split_once("::").expect("target::name");
    if target == "lib" {
        // `lib::<module path>::<test fn>`: the function must exist in the source.
        let test = name.rsplit("::").next().unwrap();
        let mut sources = Vec::new();
        rust_sources(repo_file("crates"), &mut sources);
        return sources.iter().any(|s| defines_test(s, test));
    }
    let path = repo_file(&format!("crates/stoa/tests/{target}.rs"));
    std::fs::read_to_string(path).is_ok_and(|s| defines_test(&s, name))
}

#[test]
fn every_security_claim_cites_an_existing_test() {
    // `scripts/check-security-claims.sh --self-test` points this at doctored
    // copies to prove the check fails; unset, the real document is checked.
    let doc = match std::env::var_os("STOA_SECURITY_DOC") {
        Some(path) => std::fs::read_to_string(path)
            .expect("STOA_SECURITY_DOC is readable")
            .replace("\r\n", "\n"),
        None => read("docs/security.md"),
    };
    let claims_section = doc
        .split("## Claims")
        .nth(1)
        .expect("a ## Claims section")
        .split("\n## ")
        .next()
        .unwrap();
    // A claim is a list item, continued on indented lines.
    let mut items: Vec<String> = Vec::new();
    for line in claims_section.lines() {
        if line.starts_with("- ") {
            items.push(line.to_string());
        } else if line.starts_with("  ") && !items.is_empty() {
            items.last_mut().unwrap().push_str(&format!("\n{line}"));
        }
    }
    assert!(items.len() > 10, "claims were not parsed");
    for item in &items {
        let cites = citations(item);
        assert!(!cites.is_empty(), "claim without a test: {item}");
        for c in cites {
            assert!(cited_test_exists(&c), "cited test not found: {c}");
        }
    }
}

#[test]
fn the_host_and_origin_claims_are_present() {
    let doc = read("docs/security.md");
    assert!(doc.contains("host_allowlist_rejects_unknown_host"));
    assert!(doc.contains("origin_header_is_denied_by_default"));
}

#[tokio::test]
async fn troubleshooting_names_only_probes_doctor_reports() {
    let dir = std::env::temp_dir().join(format!("stoa-docs-{}", std::process::id()));
    let data = dir.to_string_lossy().to_string();
    let report = stoa::doctor::run(move |k| (k == "STOA_DATA_DIR").then(|| data.clone())).await;
    let reported: BTreeSet<String> = report.to_json()["probes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();
    let doc = read("docs/troubleshooting.md");
    let mut referenced = BTreeSet::new();
    let mut rest = doc.as_str();
    while let Some(i) = rest.find("`doctor:") {
        let after = &rest[i + 8..];
        let end = after.find('`').unwrap();
        referenced.insert(after[..end].to_string());
        rest = &after[end..];
    }
    assert!(!referenced.is_empty());
    for id in &referenced {
        assert!(reported.contains(id), "unknown doctor probe {id}");
    }
    // Every entry is a symptom plus one probe id, nothing else.
    for line in doc.lines().filter(|l| l.starts_with("- ")) {
        assert_eq!(line.matches("`doctor:").count(), 1, "{line}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
