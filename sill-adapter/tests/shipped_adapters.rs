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

/* --- Capture (§12) ------------------------------------------------------------------- */

/// A capture files its credential under another adapter, and that adapter has to exist —
/// otherwise the failure surfaces while the relay is holding a freshly captured secret
/// with nowhere to put it, which is the worst possible moment to find out.
#[test]
fn a_capture_naming_an_adapter_that_does_not_exist_is_rejected() {
    let source = r#"
        schema_version = 1

        [adapter.supabase]
        upstream = "api.supabase.com"
        [[adapter.supabase.auth]]
        location = "header"
        name = "authorization"
        scheme = "Bearer"
        [[adapter.supabase.capture]]
        path = "$.service_role_key"
        adapter = "supabase-data"
        label = "Supabase service role key"
    "#;
    let error = AdapterFile::parse(source).expect_err("the target adapter is not defined");
    assert!(
        error.to_string().contains("supabase-data"),
        "the message has to name the missing adapter: {error}"
    );
}

#[test]
fn a_capture_resolving_to_a_declared_adapter_parses() {
    let source = r#"
        schema_version = 1

        [adapter.supabase]
        upstream = "api.supabase.com"
        [[adapter.supabase.auth]]
        location = "header"
        name = "authorization"
        scheme = "Bearer"
        [[adapter.supabase.capture]]
        path = "$.service_role_key"
        adapter = "supabase-data"
        label = "Supabase service role key"

        [adapter.supabase-data]
        upstream = "db.supabase.co"
        [[adapter.supabase-data.auth]]
        location = "header"
        name = "apikey"
    "#;
    let file = AdapterFile::parse(source).expect("both adapters are declared");
    let capture = &file.adapters["supabase"].capture[0];
    assert_eq!(capture.adapter, "supabase-data");
    assert_eq!(capture.label, "Supabase service role key");
}

/// The path uses the same restricted grammar as `redact`, and a malformed one is an error
/// rather than a capture that silently never fires — a capture that never fires hands the
/// agent the plaintext it was declared to prevent.
#[test]
fn a_malformed_capture_path_is_rejected() {
    let source = r#"
        schema_version = 1

        [adapter.demo]
        upstream = "api.example.test"
        [[adapter.demo.auth]]
        location = "header"
        name = "authorization"
        [[adapter.demo.capture]]
        path = "service_role_key"
        adapter = "demo"
        label = "key"
    "#;
    assert!(
        AdapterFile::parse(source).is_err(),
        "a path must start at $"
    );
}

/// A label is what a person reads in the list of credentials we hold on their behalf.
/// §8's promise that this is not a secrets store is only checkable if that list is
/// legible.
#[test]
fn a_capture_without_a_label_is_rejected() {
    let source = r#"
        schema_version = 1

        [adapter.demo]
        upstream = "api.example.test"
        [[adapter.demo.auth]]
        location = "header"
        name = "authorization"
        [[adapter.demo.capture]]
        path = "$.key"
        adapter = "demo"
        label = ""
    "#;
    assert!(AdapterFile::parse(source).is_err());
}
