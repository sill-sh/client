//! `sill ca` — write the certificate the Class 2 path needs, and print every variable
//! that might make a tool read it.
//!
//! The battery is not defensive padding. M0 measured `httpx` and `requests` honouring
//! **disjoint** variables — neither reads the other's — so setting one configures half a
//! Python dependency tree. Emitting all of them is the only way to be right without
//! knowing which library each tool reaches for.
//!
//! §2.3 is why this works at all: cloud sandboxes deny a persistent background process,
//! not a file write. The agent writes the PEM itself; nothing privileged is involved.
//!
//! # Why `SSL_CERT_DIR` is not here
//!
//! The brief lists it. It is omitted deliberately: it names a *directory* in OpenSSL's
//! `c_rehash` layout, so pointing it at the PEM would be plainly wrong, and the
//! verification harness measured it as ineffective for every tool tested even when given
//! a correctly hashed directory. A variable that is either wrong or useless is worse than
//! an absent one — it makes the block look more thorough than it is.

use std::path::{Path, PathBuf};

/// Every CA variable worth setting, and what reads it.
///
/// Ordered roughly by how much traffic each covers.
pub const BATTERY: &[(&str, &str)] = &[
    (
        "SSL_CERT_FILE",
        "OpenSSL, Python httpx, Rust rustls, Go on Linux",
    ),
    (
        "NODE_EXTRA_CA_CERTS",
        "Node — additive, does not replace the built-in roots",
    ),
    (
        "REQUESTS_CA_BUNDLE",
        "Python requests — does NOT read SSL_CERT_FILE",
    ),
    ("CURL_CA_BUNDLE", "curl and libcurl-based tools"),
    ("AWS_CA_BUNDLE", "AWS CLI and botocore"),
    ("GIT_SSL_CAINFO", "git over HTTPS"),
    (
        "CARGO_HTTP_CAINFO",
        "cargo — note proxy interception is broken separately",
    ),
];

pub fn default_path() -> PathBuf {
    PathBuf::from("sill-ca.pem")
}

/// Fetch the tenant CA from the relay.
///
/// The session credential authenticates it. A caller without one gets nothing, which
/// matters because this endpoint says which authority a tenant's agents will trust.
pub fn fetch(endpoint: &str, session: &str) -> anyhow::Result<String> {
    let url = format!("{}/.sill/ca", endpoint.trim_end_matches('/'));
    let response = ureq::get(&url)
        .header("sill-session", session)
        .call()
        .map_err(|e| anyhow::anyhow!("could not fetch the CA from {url}: {e}"))?;
    Ok(response.into_body().read_to_string()?)
}

pub fn write(path: &Path, pem: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        pem.contains("BEGIN CERTIFICATE"),
        "that does not look like a PEM certificate; refusing to write it"
    );
    std::fs::write(path, pem)?;
    Ok(())
}

/// The shell block to paste alongside the certificate.
pub fn env_block(path: &Path) -> String {
    let path = path.display();
    let mut out = String::new();
    out.push_str(&format!("export SILL_CA={path}\n"));
    for (var, who) in BATTERY {
        out.push_str(&format!(
            "export {var}=$SILL_CA{}# {who}\n",
            " ".repeat(22_usize.saturating_sub(var.len()))
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The disjoint-variable finding is the whole reason this is a battery. If either of
    /// these is ever dropped, half of Python stops trusting the CA and the failure looks
    /// like a bad certificate rather than a missing variable.
    #[test]
    fn the_battery_covers_both_python_stacks() {
        let vars: Vec<_> = BATTERY.iter().map(|(v, _)| *v).collect();
        assert!(vars.contains(&"SSL_CERT_FILE"), "httpx reads only this");
        assert!(
            vars.contains(&"REQUESTS_CA_BUNDLE"),
            "requests reads only this"
        );
        assert!(vars.contains(&"NODE_EXTRA_CA_CERTS"));
        assert!(vars.contains(&"CURL_CA_BUNDLE"));
    }

    /// SSL_CERT_DIR names a c_rehash directory, so pointing it at the PEM would be wrong,
    /// and the harness measured it as ineffective anyway.
    #[test]
    fn the_battery_does_not_point_a_directory_variable_at_a_file() {
        assert!(BATTERY.iter().all(|(v, _)| *v != "SSL_CERT_DIR"));
    }

    #[test]
    fn every_variable_points_at_the_one_file() {
        let block = env_block(Path::new("/tmp/sill-ca.pem"));
        assert!(block.contains("export SILL_CA=/tmp/sill-ca.pem"));
        for (var, _) in BATTERY {
            assert!(
                block.contains(&format!("export {var}=$SILL_CA")),
                "{var} missing from the block"
            );
        }
    }

    /// Writing whatever the endpoint returned would turn a captive portal or an error page
    /// into a "certificate" that fails at handshake time with a confusing message.
    #[test]
    fn refuses_to_write_something_that_is_not_a_certificate() {
        let dir = std::env::temp_dir().join("sill-ca-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.pem");
        assert!(write(&path, "<html>login required</html>").is_err());
        assert!(write(&path, "-----BEGIN CERTIFICATE-----\nMII...\n").is_ok());
        std::fs::remove_file(&path).ok();
    }
}
