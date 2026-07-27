//! The Sill adapter format.
//!
//! An adapter answers two questions about one upstream: **where does the credential live
//! in a request**, and **what must never come back out in a response**. Everything else
//! about the request — path, method, body — is passed through untouched.
//!
//! The format is published and contributable, which is why it lives in the MIT tree. The
//! CLI validates adapters and the relay executes them from this same crate, so the two
//! cannot drift in their reading of a file.
//!
//! ```toml
//! schema_version = 1
//!
//! [adapter.railway]
//! upstream = "backboard.railway.com"
//!
//! [[adapter.railway.auth]]
//! location = "header"
//! name = "authorization"
//! scheme = "Bearer"
//!
//! [adapter.railway.response]
//! redact = ["$.data.token"]
//! ```
//!
//! # Why this parser is strict
//!
//! Unknown fields are rejected. A misspelled `redact` key that parsed successfully would
//! silently disable response redaction, and the adapter would look like it was enforcing
//! something it was not. In a credential broker that failure mode is indistinguishable
//! from working until an incident, so every typo is a hard error.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

mod path;

pub use path::{SlotPath, SlotPathError, SlotSegment};

/// The only schema version this crate understands.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("could not parse adapter file: {0}")]
    Toml(#[from] toml::de::Error),

    #[error(
        "adapter file declares schema_version {found}, this build understands {SCHEMA_VERSION}"
    )]
    UnsupportedSchema { found: u32 },

    #[error("adapter `{adapter}`: {message}")]
    Invalid { adapter: String, message: String },

    #[error("adapter `{adapter}`: invalid slot path `{path}`: {source}")]
    SlotPath {
        adapter: String,
        path: String,
        #[source]
        source: SlotPathError,
    },
}

/// A parsed adapter file. One file may define several upstreams.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterFile {
    pub schema_version: u32,

    #[serde(default, rename = "adapter")]
    pub adapters: BTreeMap<String, Adapter>,
}

/// Where a credential lives for one upstream, and what must not come back.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    /// Bare hostname. No scheme, no path, no port — the relay forwards the client's
    /// original path untouched (§5.1) and adding a second place that can carry a path
    /// creates ambiguity about which one wins.
    pub upstream: String,

    #[serde(default)]
    pub description: Option<String>,

    /// Informational: the client class from the compatibility matrix. Recorded so
    /// `doctor` can explain a mechanism, never used to decide one.
    #[serde(default)]
    pub class: Option<u8>,

    /// What the upstream speaks on the wire.
    ///
    /// A property of the API, not of any policy written against it: Railway's Backboard
    /// is GraphQL whether or not anyone has restricted what an agent may do with it. It
    /// lives here because the adapter is where a published, contributed fact about an
    /// upstream belongs — and because the relay needs it before a policy exists.
    #[serde(default)]
    pub protocol: Protocol,

    /// Every slot that may carry the credential. Searched in declaration order.
    ///
    /// More than one entry is normal: a provider that accepts either a header or a query
    /// parameter needs both declared, or a handle arriving in the undeclared slot would
    /// be forwarded to the upstream as-is.
    pub auth: Vec<AuthSlot>,

    #[serde(default)]
    pub response: ResponsePolicy,

    /// Positions in a response body that carry a *new* credential the relay should take
    /// custody of. See [`Capture`].
    #[serde(default)]
    pub capture: Vec<Capture>,

    /// Headers to forward verbatim that would otherwise be normalised away. Notion's
    /// `Notion-Version` is the canonical case — dropping it changes the API's behaviour.
    #[serde(default)]
    pub preserve_headers: Vec<String>,
}

/// The wire protocol an upstream speaks.
///
/// Deliberately a small closed set rather than a free string: an unrecognised value would
/// deserialise into "something", and the safest reading of "something" — treat it as plain
/// HTTP — is also the one that silently stops reading request bodies. `deny_unknown_fields`
/// covers misspelled keys; this covers misspelled values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    /// Plain HTTP. Method and path say what the request does.
    #[default]
    Http,
    // Spelled out: `rename_all` would derive `graph_ql` and `json_rpc`, and this is a
    // published format that contributors write by hand.
    #[serde(rename = "graphql")]
    GraphQl,
    #[serde(rename = "grpc")]
    Grpc,
    #[serde(rename = "jsonrpc")]
    JsonRpc,
}

/// A place a credential can be carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotLocation {
    Header,
    Query,
    /// A declared position inside a JSON request body.
    ///
    /// Only declared positions are ever read. The relay does not walk whole request
    /// payloads looking for something that resembles a credential: an agent's request
    /// body is arbitrary user data, and scanning it wholesale would mean parsing
    /// attacker-influenced structures on the hot path for no benefit.
    JsonBody,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthSlot {
    pub location: SlotLocation,

    /// Header name, query parameter name, or slot path for `json_body`.
    /// Header names are compared case-insensitively.
    pub name: String,

    /// Prefix before the credential, if any: `Bearer`, `Token`, `Basic`.
    ///
    /// Absent means the raw value *is* the credential. This distinction is not cosmetic
    /// — Linear sends an API key with no prefix but its OAuth tokens with `Bearer`, and
    /// Anthropic's `x-api-key` carries the key bare. Getting it wrong produces a 401 that
    /// looks like a bad credential rather than a bad adapter.
    #[serde(default)]
    pub scheme: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponsePolicy {
    /// Positions in a JSON response body that carry credential material and must be
    /// replaced before the response reaches the agent.
    #[serde(default)]
    pub redact: Vec<String>,

    /// Whether responses from this upstream may be streamed.
    ///
    /// Streaming is handled with an overlap window rather than by refusing to redact, so
    /// this exists to mark upstreams where that is known not to hold.
    #[serde(default)]
    pub streaming: StreamingPolicy,
}

/// Where a response hands back a credential that did not exist before.
///
/// §12 lists this as a residual risk with no mitigation: "Agent calls STS, receives a
/// fresh token in a response body. Real, never seen before, unredactable." Redaction
/// cannot help — there is nothing to match against, because the value is new.
///
/// So the relay takes custody instead. It lifts the value out, stores it, and writes a
/// handle into the response in its place. The agent receives `ref_…` where the secret
/// was, and can pass that handle straight into the next call — `fly secrets set
/// DATABASE_URL=ref_…` — where outbound substitution puts the real value back. Neither
/// value is ever in the agent's context.
///
/// # Why there is no request matcher here
///
/// A capture fires when its `path` is present in a response body, and not otherwise. It
/// could have been scoped by method and path as well, but that would be a second place to
/// get a rule wrong for no benefit: a response that does not contain `$.service_role_key`
/// is not a response we would have captured from anyway. It also costs nothing, because
/// bodies from an adapter declaring `redact` are already parsed.
///
/// # This is a declaration, not a permission
///
/// Declaring a capture does not enable it. The scope engine decides whether a given
/// request may take custody of a credential, and the default is no — an agent allowed to
/// call an endpoint is not thereby allowed to mint durable credentials in someone's
/// account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    /// Where the credential appears, in the same restricted grammar `redact` uses.
    pub path: String,

    /// The adapter the captured credential will be *used* with — which is usually not the
    /// adapter that minted it. A Supabase service-role key is issued by the management
    /// API and then used against the project's own host, so a captured credential filed
    /// under its minter would be brokered to the wrong upstream.
    pub adapter: String,

    /// What to call it where a person will read it. "Supabase service role key", not
    /// `$.service_role_key` — the dashboard has to show what we are holding in words
    /// somebody recognises, or §8's promise that we are not a secrets store is
    /// unverifiable in practice.
    pub label: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamingPolicy {
    /// Redact streamed bodies using a boundary-overlap window.
    #[default]
    Redact,
    /// Redaction cannot be guaranteed for this upstream. The relay refuses to stream it
    /// rather than passing bytes it has not inspected.
    Unsupported,
}

impl AdapterFile {
    /// Parse and validate. Validation is not optional and there is no lenient mode: an
    /// adapter that does not fully parse is an adapter whose enforcement we cannot
    /// describe, and shipping one would mean claiming protection we cannot demonstrate.
    pub fn parse(source: &str) -> Result<Self, AdapterError> {
        let file: AdapterFile = toml::from_str(source)?;
        if file.schema_version != SCHEMA_VERSION {
            return Err(AdapterError::UnsupportedSchema {
                found: file.schema_version,
            });
        }
        for (name, adapter) in &file.adapters {
            adapter.validate(name)?;
        }

        // A capture names the adapter its credential will be brokered through, and that
        // adapter has to exist. Checked after every adapter is parsed rather than inside
        // `validate`, because the target is frequently declared *below* the capture that
        // names it and an ordering-dependent error would be a puzzle.
        //
        // Failing here rather than at capture time matters: the alternative is discovering
        // it at the moment we are holding a freshly captured secret with nowhere to file
        // it, which is the worst possible time.
        for (name, adapter) in &file.adapters {
            for capture in &adapter.capture {
                if !file.adapters.contains_key(&capture.adapter) {
                    return Err(AdapterError::Invalid {
                        adapter: name.to_string(),
                        message: format!(
                            "capture `{}` files its credential under adapter `{}`, which \
                             this file does not define",
                            capture.label, capture.adapter
                        ),
                    });
                }
            }
        }

        Ok(file)
    }
}

impl Adapter {
    fn validate(&self, name: &str) -> Result<(), AdapterError> {
        let invalid = |message: &str| AdapterError::Invalid {
            adapter: name.to_string(),
            message: message.to_string(),
        };

        if self.upstream.is_empty() {
            return Err(invalid("upstream must not be empty"));
        }
        if self.upstream.contains("://") {
            return Err(invalid(
                "upstream must be a bare hostname, not a URL — the client's path is forwarded untouched",
            ));
        }
        if self.upstream.contains('/') {
            return Err(invalid("upstream must not contain a path"));
        }
        if self.upstream.contains(':') {
            return Err(invalid("upstream must not contain a port"));
        }
        if self.auth.is_empty() {
            return Err(invalid(
                "at least one auth slot is required; an adapter with none would forward handles to the upstream unchanged",
            ));
        }

        for slot in &self.auth {
            if slot.name.is_empty() {
                return Err(invalid("auth slot name must not be empty"));
            }
            if slot.location == SlotLocation::JsonBody {
                SlotPath::parse(&slot.name).map_err(|source| AdapterError::SlotPath {
                    adapter: name.to_string(),
                    path: slot.name.clone(),
                    source,
                })?;
            }
        }

        for capture in &self.capture {
            if capture.adapter.is_empty() {
                return Err(invalid(
                    "a capture must name the adapter its credential will be used with; \
                     without one there is no upstream to broker it to and the capture \
                     would take custody of a secret nobody could spend",
                ));
            }
            if capture.label.is_empty() {
                return Err(invalid(
                    "a capture must carry a label — it is what a person reads in the list \
                     of credentials we hold on their behalf",
                ));
            }
            SlotPath::parse(&capture.path).map_err(|source| AdapterError::SlotPath {
                adapter: name.to_string(),
                path: capture.path.clone(),
                source,
            })?;
        }

        for path in &self.response.redact {
            SlotPath::parse(path).map_err(|source| AdapterError::SlotPath {
                adapter: name.to_string(),
                path: path.clone(),
                source,
            })?;
        }

        Ok(())
    }

    /// Redaction paths, pre-parsed.
    pub fn redact_paths(&self) -> Result<Vec<SlotPath>, SlotPathError> {
        self.response
            .redact
            .iter()
            .map(|p| SlotPath::parse(p))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RAILWAY: &str = r#"
        schema_version = 1

        [adapter.railway]
        upstream = "backboard.railway.com"
        class = 2

        [[adapter.railway.auth]]
        location = "header"
        name = "authorization"
        scheme = "Bearer"

        [adapter.railway.response]
        redact = ["$.data.token"]
    "#;

    #[test]
    fn parses_the_documented_example() {
        let file = AdapterFile::parse(RAILWAY).expect("should parse");
        let railway = &file.adapters["railway"];
        assert_eq!(railway.upstream, "backboard.railway.com");
        assert_eq!(railway.auth.len(), 1);
        assert_eq!(railway.auth[0].scheme.as_deref(), Some("Bearer"));
        assert_eq!(railway.response.redact, vec!["$.data.token"]);
        assert_eq!(railway.response.streaming, StreamingPolicy::Redact);
    }

    /// Anthropic carries the key bare in `x-api-key`. An adapter that invented a
    /// `Bearer` prefix here would send `Bearer sk-...` and get a 401 that reads as a bad
    /// credential rather than a bad adapter.
    #[test]
    fn scheme_is_optional_for_raw_key_headers() {
        let file = AdapterFile::parse(
            r#"
            schema_version = 1
            [adapter.anthropic]
            upstream = "api.anthropic.com"
            [[adapter.anthropic.auth]]
            location = "header"
            name = "x-api-key"
        "#,
        )
        .expect("should parse");
        assert!(file.adapters["anthropic"].auth[0].scheme.is_none());
    }

    #[test]
    fn rejects_unknown_fields_rather_than_ignoring_them() {
        // `redakt` would silently disable redaction if unknown fields were tolerated.
        let err = AdapterFile::parse(
            r#"
            schema_version = 1
            [adapter.x]
            upstream = "api.example.com"
            [[adapter.x.auth]]
            location = "header"
            name = "authorization"
            [adapter.x.response]
            redakt = ["$.token"]
        "#,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterError::Toml(_)), "got {err:?}");
    }

    #[test]
    fn rejects_upstream_that_is_a_url_or_carries_a_path_or_port() {
        for upstream in [
            "https://api.example.com",
            "api.example.com/v1",
            "api.example.com:443",
        ] {
            let source = format!(
                r#"
                schema_version = 1
                [adapter.x]
                upstream = "{upstream}"
                [[adapter.x.auth]]
                location = "header"
                name = "authorization"
            "#
            );
            assert!(
                matches!(
                    AdapterFile::parse(&source),
                    Err(AdapterError::Invalid { .. })
                ),
                "{upstream} should be rejected"
            );
        }
    }

    /// An adapter with no auth slot would pass the handle straight through to the
    /// upstream, which fails open. Reject the file instead.
    #[test]
    fn rejects_adapter_with_no_auth_slot() {
        let err = AdapterFile::parse(
            r#"
            schema_version = 1
            [adapter.x]
            upstream = "api.example.com"
            auth = []
        "#,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterError::Invalid { .. }), "got {err:?}");
    }

    #[test]
    fn rejects_future_schema_version() {
        let err = AdapterFile::parse(
            r#"
            schema_version = 99
            [adapter.x]
            upstream = "api.example.com"
            [[adapter.x.auth]]
            location = "header"
            name = "authorization"
        "#,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterError::UnsupportedSchema { found: 99 }));
    }

    #[test]
    fn rejects_malformed_redaction_path() {
        let err = AdapterFile::parse(
            r#"
            schema_version = 1
            [adapter.x]
            upstream = "api.example.com"
            [[adapter.x.auth]]
            location = "header"
            name = "authorization"
            [adapter.x.response]
            redact = ["data.token"]
        "#,
        )
        .unwrap_err();
        assert!(matches!(err, AdapterError::SlotPath { .. }), "got {err:?}");
    }
}
