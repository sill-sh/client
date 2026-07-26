//! Finding what is installed, and what it is running on.
//!
//! Everything here is best-effort and says so. A version we cannot read is `None`, never a
//! guess — because a guessed version feeds the override rules, and an override that fires
//! on a guess produces a confident wrong answer, which is worse than an uncertain one.

use std::path::PathBuf;
use std::process::Command;

/// Which OS, in the vocabulary the catalogue uses.
pub fn os() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}

/// Locate an executable on `PATH`.
pub fn which(binary: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(binary))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &std::path::Path) -> bool {
    path.is_file()
}

/// Ask a tool its version and pull the first version-shaped token out of the answer.
///
/// Every CLI formats this differently — `gh version 2.87.3 (nixpkgs)`, `Vercel CLI
/// 57.0.0`, a bare `4.114.0`. Scanning for the first `N.N` token handles all of them
/// without a per-tool parser to keep in sync.
pub fn version_of(binary: &str) -> Option<String> {
    let output = Command::new(binary).arg("--version").output().ok()?;
    let text = String::from_utf8_lossy(if output.stdout.is_empty() {
        &output.stderr
    } else {
        &output.stdout
    });
    first_version(&text)
}

fn first_version(text: &str) -> Option<String> {
    text.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|token| {
            let mut parts = token.split('.');
            let major = parts
                .next()
                .filter(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
            major.is_some() && parts.next().is_some_and(|p| !p.is_empty())
        })
        .map(|token| token.trim_end_matches('.').to_string())
}

/// The major version of a runtime, where that is what decides a tool's class.
///
/// Only runtimes whose *version* changes the answer are probed. For Go and Rust the
/// discriminator is the platform, not the version, so there is nothing to ask.
pub fn runtime_major(runtime: &str) -> Option<u32> {
    let binary = match runtime {
        "node" => "node",
        "bun" => "bun",
        _ => return None,
    };
    let version = version_of(binary)?;
    version.split('.').next()?.parse().ok()
}

/// A short description of the machine, for the top of the report.
pub fn environment_summary() -> Vec<(String, String)> {
    let mut rows = vec![(
        "platform".to_string(),
        format!("{} ({})", os(), std::env::consts::ARCH),
    )];
    for (label, binary) in [("node", "node"), ("python", "python3"), ("bun", "bun")] {
        if which(binary).is_some()
            && let Some(version) = version_of(binary)
        {
            rows.push((label.to_string(), version));
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pulls_a_version_out_of_every_format_we_have_seen() {
        for (text, want) in [
            ("gh version 2.87.3 (nixpkgs)", "2.87.3"),
            ("Vercel CLI 57.0.0", "57.0.0"),
            ("flyctl version 0.4.74", "0.4.74"),
            ("railway 5.26.1", "5.26.1"),
            ("4.114.0", "4.114.0"),
            ("v26.5.0", "26.5.0"),
            ("sentry-cli 3.6.2", "3.6.2"),
            ("2.109.1", "2.109.1"),
        ] {
            assert_eq!(
                first_version(text).as_deref(),
                Some(want),
                "parsing {text:?}"
            );
        }
    }

    /// No version is better than a wrong one: it feeds the override rules, and an
    /// override firing on a guess gives a confident wrong answer.
    #[test]
    fn returns_nothing_rather_than_guessing() {
        assert_eq!(first_version(""), None);
        assert_eq!(first_version("no version here"), None);
        assert_eq!(
            first_version("build 12345"),
            None,
            "a bare integer is not a version"
        );
    }

    #[test]
    fn finds_something_that_is_certainly_on_path() {
        // `sh` exists on every platform this is expected to run on.
        assert!(which("sh").is_some() || cfg!(windows));
        assert!(which("definitely-not-a-real-binary-xyz").is_none());
    }
}
