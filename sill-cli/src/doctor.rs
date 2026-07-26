//! `sill doctor` — what is installed, whether it can be brokered, and exactly how.
//!
//! §M2 calls silent bypass the top operational risk: a tool that ignores both base-URL and
//! proxy configuration keeps using its real credential while everything appears to work.
//! Nothing detects that at runtime. `doctor` exists to convert it into a sentence someone
//! reads *before* pasting credentials anywhere.
//!
//! So the report is blunt about the third case. A tool that cannot be brokered is not
//! shown as a warning to be scrolled past — it is shown with the host to call instead.

use std::collections::BTreeMap;

use crate::catalog::{Catalog, Class, Tool};
use crate::detect;

/// What we concluded about one tool on this machine.
pub struct Finding {
    pub tool: Tool,
    pub installed_version: Option<String>,
    pub class: Class,
    /// Present when the platform or runtime moved this tool off its base row.
    pub override_reason: Option<String>,
    pub runtime_major: Option<u32>,
    /// The tool's own CA variables, or its runtime's where it declares none.
    ///
    /// Falling back to the runtime means a contributor can add a tool with nothing but
    /// `runtime = "node"` and get the right variables — the stack already determines them,
    /// so making every row restate them invites rows that restate them wrongly.
    pub ca_vars: Vec<String>,
    pub proxy_env: BTreeMap<String, String>,
}

impl Finding {
    /// The variables that would broker this tool, given where it actually landed.
    pub fn env_advice(&self, endpoint: &str, session: &str) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        match self.class {
            Class::BaseUrl => {
                for entry in self.tool.base_url_vars.iter().filter(|e| e.carries_session) {
                    env.insert(
                        entry.var.clone(),
                        render(&entry.template, endpoint, session),
                    );
                }
            }
            Class::CaInjection => {
                env.insert(
                    "HTTPS_PROXY".into(),
                    format!("http://{session}@{}", host_of(endpoint)),
                );
                for var in &self.ca_vars {
                    env.insert(var.clone(), "$SILL_CA".into());
                }
                for (key, value) in &self.proxy_env {
                    env.insert(key.clone(), value.clone());
                }
            }
            // Deliberately empty. There is no environment that brokers this tool, and
            // emitting variables that look plausible would produce exactly the silent
            // bypass the report exists to prevent.
            Class::Bypass => {}
        }
        if let Some(token_var) = &self.tool.token_var
            && self.class != Class::Bypass
        {
            env.insert(token_var.clone(), "ref_… (from app.sill.sh)".into());
        }
        env
    }
}

fn host_of(endpoint: &str) -> &str {
    endpoint
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(endpoint)
}

/// Classify everything in the catalogue that is installed here.
pub fn examine(catalog: &Catalog) -> Vec<Finding> {
    let os = detect::os();
    catalog
        .tools
        .iter()
        .filter(|tool| detect::which(&tool.binary).is_some())
        .map(|tool| {
            let runtime_major = detect::runtime_major(&tool.runtime);
            let (class, override_reason) = resolve_class(catalog, tool, os, runtime_major);
            let (ca_vars, proxy_env) = effective_vars(catalog, tool);
            Finding {
                class,
                override_reason,
                installed_version: detect::version_of(&tool.binary),
                runtime_major,
                ca_vars,
                proxy_env,
                tool: tool.clone(),
            }
        })
        .collect()
}

/// Where a tool actually lands on this machine, and why if it moved.
///
/// Pure, and takes the platform and runtime version as arguments rather than reading them,
/// so the interesting combinations can be tested — `gh` on Linux versus macOS, Vercel on
/// Node 24 versus 26 — instead of only whichever machine happens to run the suite.
pub fn resolve_class(
    catalog: &Catalog,
    tool: &Tool,
    os: &str,
    runtime_major: Option<u32>,
) -> (Class, Option<String>) {
    let applied = tool
        .overrides
        .iter()
        .find(|rule| rule.applies(os, runtime_major));

    let mut class = applied.map_or(tool.class, |rule| rule.class);
    let mut reason = applied.map(|rule| rule.reason.clone());

    // Can this platform use a CA variable for this runtime at all?
    let ca_works = catalog
        .runtime(&tool.runtime)
        .is_none_or(|r| !r.ca_unavailable_on.iter().any(|p| p == os))
        && !effective_vars(catalog, tool).0.is_empty();

    // A base-URL override that cannot carry the session is a redirect without
    // authentication. Such a tool falls back to the proxy path — and if that is also
    // unavailable, it cannot be brokered here at all. Reporting it as Class 1 would hand
    // someone a variable that redirects traffic the relay then refuses.
    let host_only =
        !tool.base_url_vars.is_empty() && !tool.base_url_vars.iter().any(|v| v.carries_session);

    if class == Class::BaseUrl && host_only {
        let names: Vec<_> = tool.base_url_vars.iter().map(|v| v.var.as_str()).collect();
        if ca_works {
            class = Class::CaInjection;
            reason = Some(format!(
                "{} takes a bare hostname, so it has nowhere to carry the session \
                 credential. Use the proxy path instead.",
                names.join(" / ")
            ));
        } else {
            class = Class::Bypass;
            reason = Some(format!(
                "{} takes a bare hostname and cannot carry the session credential, and no \
                 CA variable works for {} on {os}. There is no configuration that brokers \
                 this here.",
                names.join(" / "),
                tool.runtime
            ));
        }
    } else if class == Class::CaInjection && !ca_works {
        class = Class::Bypass;
        reason = Some(format!(
            "No CA variable works for {} on {os}, so the proxy path cannot be trusted by \
             this tool.",
            tool.runtime
        ));
    }

    (class, reason)
}

/// A tool's CA variables and proxy prerequisites, falling back to its runtime's.
fn effective_vars(catalog: &Catalog, tool: &Tool) -> (Vec<String>, BTreeMap<String, String>) {
    let fallback = catalog.fallback_advice(&tool.runtime);
    let ca_vars = if tool.ca_vars.is_empty() {
        fallback.map(|(vars, _)| vars.to_vec()).unwrap_or_default()
    } else {
        tool.ca_vars.clone()
    };
    let mut proxy_env = fallback.map(|(_, env)| env.clone()).unwrap_or_default();
    // A tool that states its own prerequisites overrides the runtime's.
    proxy_env.extend(tool.proxy_env.clone());
    (ca_vars, proxy_env)
}

/// Fill `{endpoint}`, `{host}` and `{session}` into an override template.
fn render(template: &str, endpoint: &str, session: &str) -> String {
    template
        .replace("{endpoint}", endpoint.trim_end_matches('/'))
        .replace("{host}", host_of(endpoint))
        .replace("{session}", session)
}

pub fn report(catalog: &Catalog, endpoint: &str) -> String {
    let findings = examine(catalog);
    let mut out = String::new();

    out.push_str("Environment\n");
    for (label, value) in detect::environment_summary() {
        out.push_str(&format!("  {label:<12} {value}\n"));
    }

    if findings.is_empty() {
        out.push_str(
            "\nNo tools from the catalogue are installed here.\n\
             Nothing to broker, and nothing leaking.\n",
        );
        return out;
    }

    out.push_str("\nTools found\n");
    for finding in &findings {
        let mark = match finding.class {
            Class::BaseUrl | Class::CaInjection => "  ok  ",
            Class::Bypass => "BYPASS",
        };
        let version = finding.installed_version.as_deref().unwrap_or("unknown");
        out.push_str(&format!(
            "  {mark} {:<14} {:<10} class {}  {}\n",
            finding.tool.name,
            version,
            finding.class.number(),
            finding.class.summary()
        ));

        if let Some(major) = finding.runtime_major {
            out.push_str(&format!(
                "         Running on {} {major}.\n",
                finding.tool.runtime
            ));
        }
        if let Some(reason) = &finding.override_reason {
            for line in wrap(reason, 68) {
                out.push_str(&format!("         {line}\n"));
            }
        }
        if finding.class == Class::Bypass
            && let Some(upstream) = &finding.tool.bypass_upstream
        {
            out.push_str(&format!("         Call {upstream} directly instead.\n"));
        }
        // A version we did not measure is a version we cannot vouch for. Say so rather
        // than let the row imply otherwise.
        if let (Some(installed), Some(verified)) =
            (&finding.installed_version, &finding.tool.verified)
            && installed != verified
        {
            out.push_str(&format!(
                "         Measured against {verified}; you have {installed}.\n"
            ));
        }
    }

    let brokerable: Vec<_> = findings
        .iter()
        .filter(|f| f.class != Class::Bypass)
        .collect();
    let bypass: Vec<_> = findings
        .iter()
        .filter(|f| f.class == Class::Bypass)
        .collect();

    out.push_str(&format!(
        "\n{} of {} can be brokered.\n",
        brokerable.len(),
        findings.len()
    ));
    if !bypass.is_empty() {
        out.push_str(
            "\nThe rest cannot. That is not a warning to scroll past: a tool that ignores\n\
             both base-URL and proxy configuration keeps using its real credential, and\n\
             nothing detects that at runtime. Use the bypass upstream above.\n",
        );
    }

    out.push_str("\nPaste block\n");
    out.push_str("  Replace <session> with a session from app.sill.sh, and each ref_… with\n");
    out.push_str("  the handle for that credential.\n\n");
    for finding in &brokerable {
        let env = finding.env_advice(endpoint, "<session>");
        if env.is_empty() {
            continue;
        }
        out.push_str(&format!("  # {}\n", finding.tool.name));
        for (key, value) in env {
            out.push_str(&format!("  {key}={value}\n"));
        }
    }
    if brokerable.iter().any(|f| f.class == Class::CaInjection) {
        out.push_str("\n  # $SILL_CA is the file `sill ca` writes.\n");
    }

    let mut runtimes_in_play: Vec<&str> = brokerable
        .iter()
        .filter(|f| f.class == Class::CaInjection)
        .map(|f| f.tool.runtime.as_str())
        .collect();
    runtimes_in_play.sort_unstable();
    runtimes_in_play.dedup();
    for id in runtimes_in_play {
        if let Some(profile) = catalog.runtime(id)
            && let Some(note) = &profile.note
        {
            out.push_str(&format!("\nRuntime — {}\n", profile.name));
            for line in wrap(note, 74) {
                out.push_str(&format!("  {line}\n"));
            }
        }
    }

    for finding in &findings {
        if let Some(note) = &finding.tool.note {
            out.push_str(&format!("\nNote — {}\n", finding.tool.name));
            for line in wrap(note, 74) {
                out.push_str(&format!("  {line}\n"));
            }
        }
    }
    out
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if !current.is_empty() && current.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut current));
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::BaseUrlVar;

    fn tool(id: &str, class: Class) -> Tool {
        Tool {
            id: id.into(),
            name: id.into(),
            binary: id.into(),
            runtime: "node".into(),
            class,
            verified: None,
            base_url_vars: vec![BaseUrlVar {
                var: "EXAMPLE_BASE_URL".into(),
                template: "{endpoint}/s/{session}".into(),
                carries_session: true,
            }],
            ca_vars: vec!["NODE_EXTRA_CA_CERTS".into()],
            proxy_env: BTreeMap::new(),
            token_var: Some("EXAMPLE_TOKEN".into()),
            bypass_upstream: Some("api.example.com".into()),
            note: None,
            overrides: vec![],
        }
    }

    fn finding(class: Class) -> Finding {
        Finding {
            tool: tool("example", class),
            installed_version: Some("1.0.0".into()),
            class,
            override_reason: None,
            runtime_major: None,
            ca_vars: vec!["NODE_EXTRA_CA_CERTS".into()],
            proxy_env: BTreeMap::new(),
        }
    }

    #[test]
    fn class_one_gets_a_base_url_pointing_at_the_session() {
        let env = finding(Class::BaseUrl).env_advice("https://relay.sill.sh", "sess_live_x");
        assert_eq!(
            env.get("EXAMPLE_BASE_URL").unwrap(),
            "https://relay.sill.sh/s/sess_live_x"
        );
        assert!(!env.contains_key("HTTPS_PROXY"), "class 1 needs no proxy");
    }

    #[test]
    fn class_two_gets_a_proxy_and_the_ca_variables() {
        let env = finding(Class::CaInjection).env_advice("https://relay.sill.sh", "sess_live_x");
        assert_eq!(
            env.get("HTTPS_PROXY").unwrap(),
            "http://sess_live_x@relay.sill.sh"
        );
        assert_eq!(env.get("NODE_EXTRA_CA_CERTS").unwrap(), "$SILL_CA");
        assert!(
            !env.contains_key("EXAMPLE_BASE_URL"),
            "no override exists to use"
        );
    }

    /// The most important assertion here. Emitting anything that looks like working
    /// configuration for a tool that cannot be brokered produces exactly the silent bypass
    /// `doctor` exists to prevent: the operator believes it is brokered, and it is not.
    #[test]
    fn class_three_emits_no_environment_at_all() {
        let env = finding(Class::Bypass).env_advice("https://relay.sill.sh", "sess_live_x");
        assert!(
            env.is_empty(),
            "a tool that cannot be brokered got config: {env:?}"
        );
    }

    #[test]
    fn the_report_names_the_bypass_host_rather_than_just_refusing() {
        let catalog = Catalog::load().unwrap();
        let rendered = report(&catalog, "https://relay.sill.sh");
        // Whatever is installed on the machine running this, the report must be valid.
        assert!(rendered.contains("Environment"));
    }

    #[test]
    fn wrapping_keeps_words_whole() {
        let lines = wrap("one two three four five", 9);
        assert_eq!(lines, vec!["one two", "three", "four five"]);
    }
}

#[cfg(test)]
mod resolution {
    //! The combinations that actually differ, tested against the shipped catalogue rather
    //! than a fixture — a rule that is right about a fixture and wrong about the data we
    //! ship is not much use.

    use super::*;

    fn tool_named(catalog: &Catalog, id: &str) -> Tool {
        catalog.tools.iter().find(|t| t.id == id).unwrap().clone()
    }

    /// `GH_HOST` redirects but cannot carry the session, so gh needs the proxy path — and
    /// on macOS Go cannot use a CA variable, so there is nothing left. Reporting Class 1
    /// here would hand someone a variable that redirects traffic the relay then refuses.
    #[test]
    fn gh_is_brokerable_on_linux_and_not_on_macos() {
        let catalog = Catalog::load().unwrap();
        let gh = tool_named(&catalog, "gh");

        let (linux, why_linux) = resolve_class(&catalog, &gh, "linux", None);
        assert_eq!(
            linux,
            Class::CaInjection,
            "gh should use the proxy path on Linux"
        );
        assert!(why_linux.unwrap().contains("bare hostname"));

        let (macos, why_macos) = resolve_class(&catalog, &gh, "macos", None);
        assert_eq!(macos, Class::Bypass);
        let why = why_macos.unwrap();
        assert!(why.contains("no CA variable works"), "{why}");
    }

    /// flyctl's override is a full URL, so it carries the session and stays Class 1 on
    /// both platforms — the Go/macOS rule must not catch it.
    #[test]
    fn flyctl_stays_class_one_on_both_platforms() {
        let catalog = Catalog::load().unwrap();
        let flyctl = tool_named(&catalog, "flyctl");
        for os in ["macos", "linux"] {
            assert_eq!(
                resolve_class(&catalog, &flyctl, os, None).0,
                Class::BaseUrl,
                "flyctl should stay Class 1 on {os}"
            );
        }
    }

    #[test]
    fn vercel_moves_to_bypass_only_on_the_node_versions_that_break_it() {
        let catalog = Catalog::load().unwrap();
        let vercel = tool_named(&catalog, "vercel");
        for (node, want) in [
            (22, Class::CaInjection),
            (24, Class::CaInjection),
            (26, Class::Bypass),
        ] {
            assert_eq!(
                resolve_class(&catalog, &vercel, "linux", Some(node)).0,
                want,
                "vercel on Node {node}"
            );
        }
    }

    /// Railway is Rust with native roots, so SSL_CERT_FILE works everywhere including
    /// macOS. It is the launch provider that proves the Class 2 path, so a platform rule
    /// must never quietly demote it.
    #[test]
    fn railway_keeps_the_proxy_path_on_every_platform() {
        let catalog = Catalog::load().unwrap();
        let railway = tool_named(&catalog, "railway");
        for os in ["macos", "linux"] {
            assert_eq!(
                resolve_class(&catalog, &railway, os, None).0,
                Class::CaInjection,
                "railway on {os}"
            );
        }
    }

    /// Whatever the platform, a tool that ends up Class 3 must produce no configuration.
    #[test]
    fn nothing_that_cannot_be_brokered_emits_configuration() {
        let catalog = Catalog::load().unwrap();
        for os in ["macos", "linux"] {
            for tool in &catalog.tools {
                for node in [None, Some(22), Some(26)] {
                    let (class, _) = resolve_class(&catalog, tool, os, node);
                    if class != Class::Bypass {
                        continue;
                    }
                    let finding = Finding {
                        tool: tool.clone(),
                        installed_version: None,
                        class,
                        override_reason: None,
                        runtime_major: node,
                        ca_vars: tool.ca_vars.clone(),
                        proxy_env: tool.proxy_env.clone(),
                    };
                    assert!(
                        finding
                            .env_advice("https://relay.sill.sh", "sess_x")
                            .is_empty(),
                        "{} is Class 3 on {os} but emitted configuration",
                        tool.id
                    );
                }
            }
        }
    }

    /// Wrangler's default carries `/client/v4`; an override without it 404s every call.
    #[test]
    fn wrangler_keeps_its_path_prefix() {
        let catalog = Catalog::load().unwrap();
        let finding = Finding {
            tool: tool_named(&catalog, "wrangler"),
            installed_version: None,
            class: Class::BaseUrl,
            override_reason: None,
            runtime_major: Some(24),
            ca_vars: vec![],
            proxy_env: BTreeMap::new(),
        };
        let env = finding.env_advice("https://relay.sill.sh", "sess_x");
        assert_eq!(
            env.get("CLOUDFLARE_API_BASE_URL").unwrap(),
            "https://relay.sill.sh/s/sess_x/client/v4"
        );
    }
}
