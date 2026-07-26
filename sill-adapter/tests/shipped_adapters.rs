//! Every adapter shipped in `client/adapters/` must parse and validate.
//!
//! These files are the ones the relay loads in production, so a typo here is not a
//! documentation bug — it is an upstream that silently loses its redaction policy, or a
//! handle forwarded to a provider unsubstituted. That has to fail the build rather than
//! fail at 3am.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use sill_adapter::{Adapter, AdapterFile};

fn adapters_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../adapters")
}

fn load_all() -> HashMap<String, (Adapter, String)> {
    let dir = adapters_dir();
    let mut all = HashMap::new();

    let entries = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .filter_map(Result::ok)
        .filter(|e| e.path().extension().is_some_and(|ext| ext == "toml"));

    for entry in entries {
        let path = entry.path();
        let file_name = path.file_name().unwrap().to_string_lossy().to_string();
        let source = fs::read_to_string(&path).expect("readable");

        let parsed = AdapterFile::parse(&source)
            .unwrap_or_else(|e| panic!("{file_name} failed to validate: {e}"));

        for (name, adapter) in parsed.adapters {
            if let Some((_, previous)) = all.insert(name.clone(), (adapter, file_name.clone())) {
                panic!("adapter `{name}` is defined in both {previous} and {file_name}");
            }
        }
    }
    all
}

#[test]
fn every_shipped_adapter_validates() {
    let all = load_all();
    assert!(
        !all.is_empty(),
        "no adapters found in {}",
        adapters_dir().display()
    );
}

/// The M1 launch set (DECISIONS.md D3). Fly needs both endpoints: the acceptance
/// criterion is a control-plane deploy, which spans GraphQL and the Machines API.
#[test]
fn the_m1_launch_providers_are_present() {
    let all = load_all();
    for required in ["openai", "anthropic", "fly-api", "fly-flaps", "railway"] {
        assert!(
            all.contains_key(required),
            "missing M1 adapter `{required}`"
        );
    }
}

/// Anthropic reads the key bare from `x-api-key`. If someone "helpfully" adds a Bearer
/// prefix, every Anthropic call 401s in a way that looks like a bad credential.
#[test]
fn anthropic_key_stays_unprefixed() {
    let all = load_all();
    let (anthropic, _) = &all["anthropic"];
    let slot = &anthropic.auth[0];
    assert_eq!(slot.name, "x-api-key");
    assert!(
        slot.scheme.is_none(),
        "anthropic must not carry a scheme prefix"
    );
}

/// Railway is in M1 specifically because it has no base-URL override and therefore
/// exercises the proxy-plus-CA path. If it is ever reclassified to 1, that coverage is
/// gone and M1's Class 2 path is untested — which is a decision, not a detail.
#[test]
fn railway_is_still_the_class_two_case() {
    let all = load_all();
    let (railway, _) = &all["railway"];
    assert_eq!(railway.class, Some(2));
    assert_eq!(railway.upstream, "backboard.railway.com");
}

/// Redaction paths are parsed lazily elsewhere; make sure every shipped one is valid now
/// rather than at the moment a credential needed redacting.
#[test]
fn every_declared_redaction_path_parses() {
    for (name, (adapter, file)) in load_all() {
        adapter
            .redact_paths()
            .unwrap_or_else(|e| panic!("adapter `{name}` in {file} has a bad redact path: {e}"));
    }
}
