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

/// Where a system trust store lives, by convention, per distribution.
///
/// Ordered by how likely each is to be the real one on a machine that has several.
const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL, Fedora, Amazon Linux
    "/etc/ssl/ca-bundle.pem",             // openSUSE
    "/etc/ssl/cert.pem",                  // macOS via OpenSSL, Alpine
];

/// Write the tenant CA **appended to the system trust store**, not on its own.
///
/// # Why this is a bundle and not one certificate
///
/// `SSL_CERT_FILE` *replaces* the root set. It does not extend it — that is what
/// `NODE_EXTRA_CA_CERTS` does, and the difference is why the battery lists both. So a file
/// containing only the tenant CA tells a client to trust that authority **and nothing
/// else**, and every other TLS connection it makes then fails: package registries, the
/// provider hosts it is not brokering, telemetry, and — the case that found this — the
/// egress proxy of a sandbox that already intercepts everything.
///
/// A cloud agent sandbox commonly terminates TLS on all outbound traffic with its own
/// authority. Handing it a trust store containing only ours removes trust for that
/// authority, so the connection dies before it reaches the relay at all. The symptom is an
/// `unexpected EOF` with nothing in the relay's logs, which reads as a relay fault and is
/// not one.
///
/// Appending is also the honest shape of the request. Sill needs the client to trust one
/// more authority; it has no reason to ask it to stop trusting the others.
pub fn write(path: &Path, pem: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        pem.contains("BEGIN CERTIFICATE"),
        "that does not look like a PEM certificate; refusing to write it"
    );

    let mut bundle = String::new();
    match system_bundle() {
        Some((source, roots)) => {
            bundle.push_str(&roots);
            if !bundle.ends_with('\n') {
                bundle.push('\n');
            }
            bundle.push_str(&format!("\n# Sill tenant CA, appended to {source}\n"));
        }
        None => {
            eprintln!(
                "warning: no system trust store found in any of {}.\n\
                 \x20        The file being written contains only Sill's CA, and \
                 SSL_CERT_FILE *replaces*\n\x20        the trust set rather than \
                 extending it — so a tool reading it will trust Sill\n\x20        and \
                 refuse every other certificate, including its own package registry.\n\
                 \x20        Concatenate your roots into {} before using it.",
                SYSTEM_BUNDLES.join(", "),
                path.display()
            );
        }
    }
    bundle.push_str(pem);
    std::fs::write(path, bundle)?;
    Ok(())
}

/// The first system trust store that exists and looks like one.
fn system_bundle() -> Option<(&'static str, String)> {
    SYSTEM_BUNDLES.iter().find_map(|candidate| {
        let contents = std::fs::read_to_string(candidate).ok()?;
        contents
            .contains("BEGIN CERTIFICATE")
            .then_some((*candidate, contents))
    })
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
    /// `SSL_CERT_FILE` replaces the trust set rather than extending it, so a file holding
    /// only the tenant CA tells a client to distrust every other authority on the machine.
    /// In a sandbox that already intercepts egress with its own CA, that kills the
    /// connection before it reaches the relay — and the symptom is an `unexpected EOF`
    /// with nothing in the relay's logs, which reads as a relay fault and is not one.
    #[test]
    fn the_written_file_extends_the_trust_store_rather_than_replacing_it() {
        let dir = std::env::temp_dir().join("sill-ca-bundle-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ca.pem");
        let tenant = "-----BEGIN CERTIFICATE-----\nTENANTCA\n-----END CERTIFICATE-----\n";
        write(&path, tenant).unwrap();

        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("TENANTCA"),
            "the tenant CA has to be in there"
        );

        // On any machine with a system trust store — every platform this runs on — the
        // file must hold more than one certificate.
        if system_bundle().is_some() {
            let count = written.matches("BEGIN CERTIFICATE").count();
            assert!(
                count > 1,
                "the bundle should carry the system roots as well, found {count} certificate(s)"
            );
        }
        std::fs::remove_file(&path).ok();
    }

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
