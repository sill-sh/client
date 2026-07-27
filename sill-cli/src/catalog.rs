//! The compatibility catalogue: what we know about each tool, and how that changes with
//! the platform and runtime underneath it.
//!
//! Loaded from `compatibility/tools.toml`, which is the machine-readable form of the
//! published matrix. Keeping it as data rather than Rust is what stops `doctor` and the
//! published table drifting apart — they are the same artifact read two ways.

use std::collections::BTreeMap;

use serde::Deserialize;

pub const CATALOG: &str = include_str!("../compatibility/tools.toml");

/// How a tool can be redirected. Ordered by preference: an endpoint override costs one
/// environment variable and cannot be defeated by a TLS change, so it always wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "u8")]
pub enum Class {
    BaseUrl = 1,
    CaInjection = 2,
    Bypass = 3,
}

impl TryFrom<u8> for Class {
    type Error = String;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::BaseUrl),
            2 => Ok(Self::CaInjection),
            3 => Ok(Self::Bypass),
            other => Err(format!("class must be 1, 2 or 3, got {other}")),
        }
    }
}

impl Class {
    pub fn number(self) -> u8 {
        self as u8
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::BaseUrl => "base-URL override",
            Self::CaInjection => "proxy + CA injection",
            Self::Bypass => "cannot be brokered — call the API directly",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalog {
    pub schema_version: u32,
    /// The platforms the published matrix has a column for, and what each is worth.
    #[serde(default, rename = "platform")]
    pub platforms: Vec<Platform>,
    #[serde(default, rename = "tool")]
    pub tools: Vec<Tool>,
    #[serde(default, rename = "runtime_profile")]
    pub runtimes: Vec<RuntimeProfile>,
}

/// A column in the published matrix.
///
/// Carrying [`Evidence`] as data rather than prose is deliberate: the site renders what it
/// is given, so a derived column cannot be presented as a measured one by omission.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    /// `macos`, `linux` — the vocabulary `detect::os()` uses.
    pub id: String,
    pub name: String,
    pub evidence: Evidence,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Evidence {
    /// The harness ran a real client here and the proxy log is the result.
    Measured,
    /// Concluded from the runtime profile and vendor source. Not run.
    Derived,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub id: String,
    pub name: String,
    /// What to look for on `PATH`.
    pub binary: String,
    /// Which runtime's version decides the overrides below.
    pub runtime: String,
    pub class: Class,
    /// The version the measurement was taken against. Shown so a mismatch is visible
    /// rather than assumed away.
    pub verified: Option<String>,
    #[serde(default)]
    pub base_url_vars: Vec<BaseUrlVar>,
    #[serde(default)]
    pub ca_vars: Vec<String>,
    #[serde(default)]
    pub proxy_env: BTreeMap<String, String>,
    /// The environment variable that normally holds the real credential — and therefore
    /// the one a handle goes into.
    pub token_var: Option<String>,
    pub bypass_upstream: Option<String>,
    pub note: Option<String>,
    #[serde(default, rename = "override")]
    pub overrides: Vec<Override>,
}

/// A condition under which a tool behaves differently from its base row.
///
/// Class is a property of the TLS stack *and* what is underneath it. Vercel is Class 2 on
/// Node 24 and Class 3 on Node 26; a Go CLI reads `SSL_CERT_FILE` on Linux and ignores it
/// on macOS. Without these the catalogue would state one of those as a fact and be wrong
/// half the time.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Override {
    /// `macos`, `linux`, `windows`.
    pub os: Option<String>,
    pub runtime_at_least: Option<u32>,
    pub runtime_below: Option<u32>,
    pub class: Class,
    pub reason: String,
}

impl Override {
    pub fn applies(&self, os: &str, runtime_major: Option<u32>) -> bool {
        if let Some(want) = &self.os
            && want != os
        {
            return false;
        }
        if let Some(min) = self.runtime_at_least
            && runtime_major.is_none_or(|v| v < min)
        {
            return false;
        }
        if let Some(max) = self.runtime_below
            && runtime_major.is_none_or(|v| v >= max)
        {
            return false;
        }
        // An override with no conditions at all would silently replace the base row.
        self.os.is_some() || self.runtime_at_least.is_some() || self.runtime_below.is_some()
    }
}

/// An endpoint override and the shape its value has to take.
///
/// A template rather than a bare variable name because the shapes genuinely differ:
/// `FLY_API_BASE_URL` wants a full URL, `GH_HOST` wants a bare hostname, and Wrangler's
/// must carry a `/client/v4` suffix or every call 404s.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaseUrlVar {
    pub var: String,
    /// Supports `{endpoint}`, `{host}` and `{session}`.
    pub template: String,
    /// Whether this override has anywhere to put the session credential.
    ///
    /// A host-only variable does not — there is no path to carry `/s/<session>/`. Such a
    /// tool is not Class 1 in practice: it can be redirected but not authenticated, so
    /// the proxy path has to carry it instead.
    #[serde(default = "yes")]
    pub carries_session: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeProfile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub ca_vars: Vec<String>,
    #[serde(default)]
    pub proxy_env: BTreeMap<String, String>,
    /// Platforms where no CA variable works for this runtime, whatever it declares.
    /// Go on macOS is the case: verification goes through Security.framework and there is
    /// no variable that changes it.
    #[serde(default)]
    pub ca_unavailable_on: Vec<String>,
    pub note: Option<String>,
}

impl Catalog {
    pub fn load() -> anyhow::Result<Self> {
        let catalog: Catalog = toml::from_str(CATALOG)?;
        anyhow::ensure!(
            catalog.schema_version == 1,
            "catalogue schema_version {} is not supported by this build",
            catalog.schema_version
        );
        Ok(catalog)
    }

    pub fn runtime(&self, id: &str) -> Option<&RuntimeProfile> {
        self.runtimes.iter().find(|r| r.id == id)
    }

    /// What to try for a tool the catalogue does not list, based on its runtime alone.
    ///
    /// The runtime rows exist so an unknown tool is not a shrug: knowing it is a Node
    /// program already tells you it needs `NODE_EXTRA_CA_CERTS` and `NODE_USE_ENV_PROXY`.
    pub fn fallback_advice(&self, runtime: &str) -> Option<(&[String], &BTreeMap<String, String>)> {
        self.runtime(runtime)
            .map(|r| (r.ca_vars.as_slice(), &r.proxy_env))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_catalogue_parses() {
        let catalog = Catalog::load().expect("catalogue must parse");
        assert!(!catalog.tools.is_empty());
        assert!(!catalog.runtimes.is_empty());
    }

    /// Every tool names a runtime that exists, or its overrides can never fire and its
    /// fallback advice is empty.
    #[test]
    fn every_tool_names_a_known_runtime() {
        let catalog = Catalog::load().unwrap();
        for tool in &catalog.tools {
            assert!(
                catalog.runtime(&tool.runtime).is_some(),
                "tool `{}` names unknown runtime `{}`",
                tool.id,
                tool.runtime
            );
        }
    }

    /// A tool we cannot broker must say where to go instead, or `doctor` reports a problem
    /// and no way out — which is the silent-bypass failure it exists to prevent.
    #[test]
    fn anything_that_can_end_up_class_three_offers_a_bypass() {
        let catalog = Catalog::load().unwrap();
        for tool in &catalog.tools {
            let reaches_bypass = tool.class == Class::Bypass
                || tool.overrides.iter().any(|o| o.class == Class::Bypass);
            if reaches_bypass {
                assert!(
                    tool.bypass_upstream.is_some(),
                    "tool `{}` can be Class 3 but names no bypass upstream",
                    tool.id
                );
            }
        }
    }

    #[test]
    fn an_unconditional_override_is_rejected() {
        let wide_open = Override {
            os: None,
            runtime_at_least: None,
            runtime_below: None,
            class: Class::Bypass,
            reason: "should never apply".into(),
        };
        assert!(!wide_open.applies("macos", Some(26)));
    }

    /// The Vercel row is the reason overrides exist. Measured: intercepted on 22 and 24,
    /// dead on 26.
    #[test]
    fn vercel_flips_class_with_the_node_version() {
        let catalog = Catalog::load().unwrap();
        let vercel = catalog.tools.iter().find(|t| t.id == "vercel").unwrap();

        let over = |v: u32| {
            vercel
                .overrides
                .iter()
                .find(|o| o.applies("linux", Some(v)))
        };
        assert!(over(22).is_none(), "Node 22 should keep the base class");
        assert!(over(24).is_none(), "Node 24 should keep the base class");
        assert_eq!(over(26).map(|o| o.class), Some(Class::Bypass));
        assert!(
            over(24).is_none() && vercel.class == Class::CaInjection,
            "base row should still be Class 2"
        );
    }

    /// An unknown runtime version must not silently satisfy a version condition.
    #[test]
    fn an_unknown_runtime_version_does_not_trigger_an_override() {
        let catalog = Catalog::load().unwrap();
        let vercel = catalog.tools.iter().find(|t| t.id == "vercel").unwrap();
        assert!(
            vercel.overrides.iter().all(|o| !o.applies("linux", None)),
            "a missing version must not be treated as satisfying `runtime_at_least`"
        );
    }
}
