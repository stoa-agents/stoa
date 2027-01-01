//! Shared by stoa and knockd. A release or Docker build can supply the
//! checkout's commit even when Git metadata is absent from the build context.
use std::{env, path::Path, process::Command};

const ROOT: &str = "../..";

fn git(args: &[&str]) -> Option<String> {
    // Never pick up an enclosing repository when compiling an archive.
    let output = Command::new("git")
        .current_dir(ROOT)
        .arg("--git-dir=.git")
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

fn watch_git_path(name: &str) {
    // Resolve the per-worktree HEAD and the shared refs through Git.
    if let Some(path) = git(&["rev-parse", "--git-path", name]) {
        let path = Path::new(ROOT).join(path);
        if path.exists() || name.starts_with("refs/") {
            // Updating a packed branch creates a new loose ref. Tell Cargo
            // to check that path even while the file is still absent.
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn checkout_revision() -> Option<String> {
    let dotgit = Path::new(ROOT).join(".git");
    if !dotgit.exists() {
        return None;
    }
    if dotgit.is_file() {
        println!("cargo:rerun-if-changed={}", dotgit.display());
    }
    watch_git_path("HEAD");
    if let Some(branch) = git(&["symbolic-ref", "--quiet", "HEAD"]) {
        watch_git_path(&branch);
        watch_git_path("packed-refs");
    }
    git(&["rev-parse", "--verify", "HEAD^{commit}"])
}

fn main() {
    println!("cargo:rerun-if-env-changed=STOA_GIT_SHA");
    println!("cargo:rerun-if-changed=../build.rs");
    let revision = env::var_os("STOA_GIT_SHA")
        .map(|value| value.into_string().unwrap_or_default())
        .or_else(checkout_revision)
        .map(|sha| {
            assert!(
                matches!(sha.len(), 40 | 64) && sha.bytes().all(|b| b.is_ascii_hexdigit()),
                "expected a full Git commit hash"
            );
            sha.to_ascii_lowercase()
        })
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=BUILD_REVISION={revision}");
}
