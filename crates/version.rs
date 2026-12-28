//! Both binaries must answer before configuration, authentication or startup.
use std::process::Command;

#[test]
fn version_reports_only_package_version_and_source_revision() {
    let bin = env!(concat!("CARGO_BIN_EXE_", env!("CARGO_PKG_NAME")));
    for flag in ["--version", "-V"] {
        let output = Command::new(bin)
            .arg(flag)
            .env("STOA_BASE_URL", "invalid")
            .env(
                "STOA_GIT_SHA",
                "runtime values must never replace build metadata",
            )
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        let line = String::from_utf8(output.stdout).unwrap();
        let prefix = concat!(env!("CARGO_PKG_NAME"), " ", env!("CARGO_PKG_VERSION"), " (");
        let revision = line
            .strip_prefix(prefix)
            .unwrap()
            .strip_suffix(")\n")
            .unwrap();
        assert!(
            revision == "unknown"
                || matches!(revision.len(), 40 | 64)
                    && revision
                        .bytes()
                        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(revision, env!("STOA_BUILD_SHA"));
    }
}
