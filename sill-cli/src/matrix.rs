//! `sill catalog --json` — the catalogue as data, with classes already resolved.
//!
//! # Why this exists
//!
//! The published matrix (§20 calls it the wedge) and `sill doctor` have to agree. Keeping
//! the *data* in one file is not enough, because the interesting part is not the data — it
//! is [`resolve_class`], which decides that `gh` is Class 3 on macOS and Class 2 on Linux.
//! A website that re-implements that rule in TypeScript will eventually disagree with the
//! binary, and the disagreement will be invisible: both render a plausible table.
//!
//! So the resolution happens here, once, and the site renders what it is given. The site
//! cannot drift from `doctor` because it does not know how to classify anything.
//!
//! # Two deliberate choices
//!
//! **Cells are resolved with an unknown runtime version.** [`resolve_class`] treats
//! `None` as "does not satisfy `runtime_at_least`", so a version-conditional override
//! never fires here. That is what we want: a static table cannot know which Node the
//! reader has. The conditions are emitted separately as [`Condition`] rows so the site has
//! to render them somewhere — a fact that is only in the data cannot be quietly dropped
//! from the presentation, but a fact folded into a class number can.
//!
//! **Every column carries what it is worth.** `evidence` on each platform separates a
//! result the harness measured from one derived off a runtime profile. Both are useful;
//! presenting them identically is not. Windows has no column at all, because a derived
//! answer for a platform with no runtime profile is a guess wearing a table cell — the
//! failure the M0 report's "Unverified" section exists to prevent.

use serde::Serialize;

use crate::catalog::{Catalog, Evidence, Tool};
use crate::doctor::resolve_class;

/// The whole catalogue, resolved, for a consumer that is not a terminal.
#[derive(Debug, Serialize)]
pub struct Export {
    pub schema_version: u32,
    /// Which `sill` produced this. The matrix is only true of the catalogue compiled into
    /// this binary, so the page can say which version it is showing.
    pub sill_version: &'static str,
    /// The columns, in order, each carrying how much its results are worth.
    pub platforms: Vec<PlatformRow>,
    pub tools: Vec<ToolRow>,
    pub runtimes: Vec<RuntimeRow>,
}

#[derive(Debug, Serialize)]
pub struct PlatformRow {
    pub id: String,
    pub name: String,
    pub evidence: Evidence,
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ToolRow {
    pub id: String,
    pub name: String,
    pub binary: String,
    pub runtime: String,
    /// The runtime's display name — "Node / undici" rather than "node".
    pub runtime_name: Option<String>,
    /// The version the measurement was taken against.
    pub verified: Option<String>,
    /// The variable that normally holds the real credential, and therefore the one a
    /// handle goes into.
    pub token_var: Option<String>,
    pub bypass_upstream: Option<String>,
    pub note: Option<String>,
    pub base_url_vars: Vec<VarRow>,
    /// The tool's own CA variables, or its runtime's where it declares none — the same
    /// fallback `doctor` applies.
    pub ca_vars: Vec<String>,
    /// One cell per platform in [`Export::platforms`], same order.
    pub cells: Vec<Cell>,
    /// Version-dependent behaviour that no single cell can express.
    pub conditions: Vec<Condition>,
}

#[derive(Debug, Serialize)]
pub struct VarRow {
    pub var: String,
    pub template: String,
    /// False marks an override with nowhere to put the session credential — it can
    /// redirect a tool but not authenticate it (F1).
    pub carries_session: bool,
}

#[derive(Debug, Serialize)]
pub struct Cell {
    pub platform: String,
    pub class: u8,
    pub mechanism: &'static str,
    /// Why this platform differs from the tool's base row, when it does.
    pub reason: Option<String>,
}

/// A rule that changes the class for some runtime versions but not others.
#[derive(Debug, Serialize)]
pub struct Condition {
    /// Rendered for a reader: "Node 25 or newer".
    pub when: String,
    pub os: Option<String>,
    pub class: u8,
    pub reason: String,
}

pub fn export(catalog: &Catalog) -> Export {
    Export {
        schema_version: catalog.schema_version,
        sill_version: env!("CARGO_PKG_VERSION"),
        tools: catalog
            .tools
            .iter()
            .map(|tool| row(catalog, tool, &catalog.platforms))
            .collect(),
        runtimes: catalog
            .runtimes
            .iter()
            .map(|r| RuntimeRow {
                id: r.id.clone(),
                name: r.name.clone(),
                ca_vars: r.ca_vars.clone(),
                ca_unavailable_on: r.ca_unavailable_on.clone(),
                note: r.note.clone(),
            })
            .collect(),
        platforms: catalog
            .platforms
            .iter()
            .map(|p| PlatformRow {
                id: p.id.clone(),
                name: p.name.clone(),
                evidence: p.evidence,
                note: p.note.clone(),
            })
            .collect(),
    }
}

#[derive(Debug, Serialize)]
pub struct RuntimeRow {
    pub id: String,
    pub name: String,
    pub ca_vars: Vec<String>,
    /// Platforms where no CA variable works for this runtime, whatever it declares.
    pub ca_unavailable_on: Vec<String>,
    pub note: Option<String>,
}

fn row(catalog: &Catalog, tool: &Tool, platforms: &[crate::catalog::Platform]) -> ToolRow {
    let cells = platforms
        .iter()
        .map(|platform| {
            // `None` for the runtime version on purpose — see the module docs.
            let (class, reason) = resolve_class(catalog, tool, &platform.id, None);
            Cell {
                platform: platform.id.clone(),
                class: class.number(),
                mechanism: class.summary(),
                reason,
            }
        })
        .collect();

    let conditions = tool
        .overrides
        .iter()
        .filter_map(|rule| {
            Some(Condition {
                when: describe(tool, rule)?,
                os: rule.os.clone(),
                class: rule.class.number(),
                reason: rule.reason.clone(),
            })
        })
        .collect();

    ToolRow {
        id: tool.id.clone(),
        name: tool.name.clone(),
        binary: tool.binary.clone(),
        runtime_name: catalog.runtime(&tool.runtime).map(|r| r.name.clone()),
        runtime: tool.runtime.clone(),
        verified: tool.verified.clone(),
        token_var: tool.token_var.clone(),
        bypass_upstream: tool.bypass_upstream.clone(),
        note: tool.note.clone(),
        base_url_vars: tool
            .base_url_vars
            .iter()
            .map(|v| VarRow {
                var: v.var.clone(),
                template: v.template.clone(),
                carries_session: v.carries_session,
            })
            .collect(),
        ca_vars: catalog
            .fallback_advice(&tool.runtime)
            .map(|(vars, _)| vars.to_vec())
            .filter(|_| tool.ca_vars.is_empty())
            .unwrap_or_else(|| tool.ca_vars.clone()),
        cells,
        conditions,
    }
}

/// Put a version condition into words, or `None` when the rule is purely about the
/// platform — that case is already visible as a difference between two cells, and
/// repeating it below the table would read as a second, separate caveat.
fn describe(tool: &Tool, rule: &crate::catalog::Override) -> Option<String> {
    let runtime = titlecase(&tool.runtime);
    match (rule.runtime_at_least, rule.runtime_below) {
        (Some(min), None) => Some(format!("{runtime} {min} or newer")),
        (None, Some(max)) => Some(format!("{runtime} below {max}")),
        (Some(min), Some(max)) => Some(format!("{runtime} {min} to {}", max - 1)),
        (None, None) => None,
    }
}

/// Catalogue ids are lowercase because they are keys. This string is a sentence.
fn titlecase(id: &str) -> String {
    let mut chars = id.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn catalog() -> Catalog {
        Catalog::load().unwrap()
    }

    #[test]
    fn every_tool_gets_a_cell_for_every_platform() {
        let catalog = catalog();
        let export = export(&catalog);
        assert!(!export.platforms.is_empty(), "no platforms to publish");
        for tool in &export.tools {
            assert_eq!(
                tool.cells.len(),
                export.platforms.len(),
                "tool `{}` is missing a cell",
                tool.id
            );
            for (cell, platform) in tool.cells.iter().zip(&export.platforms) {
                assert_eq!(
                    cell.platform, platform.id,
                    "cells must follow platform order"
                );
            }
        }
    }

    /// The published table must not claim anything for a platform with neither a
    /// measurement nor a runtime profile to derive from. Windows is the live case:
    /// nothing in `verification/` has touched it.
    #[test]
    fn windows_gets_no_column() {
        let catalog = catalog();
        let export = export(&catalog);
        assert!(
            !export.platforms.iter().any(|p| p.id == "windows"),
            "publishing a windows column asserts results nobody produced"
        );
    }

    /// The distinction the whole matrix rests on. Linux is the column readers care about
    /// most — cloud sandboxes run there — and it is the one nobody has measured. If this
    /// ever silently flips to `measured`, the page starts presenting a derivation as
    /// evidence, which is the one thing the page must not do.
    #[test]
    fn linux_is_published_as_derived_until_the_harness_runs_there() {
        let catalog = catalog();
        let linux = catalog
            .platforms
            .iter()
            .find(|p| p.id == "linux")
            .expect("linux needs a column: it is where agent sandboxes run");
        assert_eq!(
            linux.evidence,
            Evidence::Derived,
            "COMPATIBILITY.md says Linux is source-derived. Flip this only when the CI \
             harness actually runs the CLIs on Linux — and update that document too."
        );
        assert!(
            linux.note.is_some(),
            "a derived column has to say what it is derived from"
        );
    }

    /// A platform id the CLI cannot produce would render a column that `doctor` can never
    /// agree with — the exact drift this export exists to prevent.
    #[test]
    fn every_platform_is_one_the_cli_can_detect() {
        let catalog = catalog();
        for platform in &catalog.platforms {
            assert!(
                matches!(platform.id.as_str(), "macos" | "linux" | "windows"),
                "`{}` is not a value detect::os() returns",
                platform.id
            );
        }
    }

    /// The reason the export resolves classes rather than shipping raw rows. If this ever
    /// collapses to one class, the matrix has stopped telling readers the thing they came
    /// for and `doctor` is the only place the difference survives.
    #[test]
    fn gh_differs_between_macos_and_linux() {
        let catalog = catalog();
        let export = export(&catalog);
        let gh = export.tools.iter().find(|t| t.id == "gh").unwrap();

        let class_on = |os: &str| gh.cells.iter().find(|c| c.platform == os).map(|c| c.class);
        assert_eq!(class_on("macos"), Some(3), "Go on macOS cannot be brokered");
        assert_eq!(class_on("linux"), Some(2), "SSL_CERT_FILE works on Linux");
        assert!(
            gh.cells
                .iter()
                .all(|c| c.reason.is_some() || c.class == gh.cells[0].class),
            "a cell that moved off the base row must say why"
        );
    }

    /// A version-conditional override must survive into the export. Folding it into the
    /// cell would hide it; dropping it would publish Class 2 for a tool that is dead on
    /// current Node.
    #[test]
    fn vercels_node_condition_is_exported() {
        let catalog = catalog();
        let export = export(&catalog);
        let vercel = export.tools.iter().find(|t| t.id == "vercel").unwrap();

        assert!(
            vercel.cells.iter().all(|c| c.class == 2),
            "with an unknown Node version the base row stands"
        );
        let condition = vercel
            .conditions
            .iter()
            .find(|c| c.class == 3)
            .expect("the Node 25+ override must be published");
        assert_eq!(condition.when, "Node 25 or newer");
        assert!(condition.reason.contains("undici"));
    }

    /// The site renders `ca_vars` as "set these". Falling back to the runtime is what
    /// `doctor` does, so a tool that declares none must still show its runtime's.
    #[test]
    fn ca_vars_fall_back_to_the_runtime() {
        let catalog = catalog();
        let export = export(&catalog);
        let vercel = export.tools.iter().find(|t| t.id == "vercel").unwrap();
        assert!(vercel.ca_vars.contains(&"NODE_EXTRA_CA_CERTS".to_string()));

        let railway = export.tools.iter().find(|t| t.id == "railway").unwrap();
        assert!(!railway.ca_vars.is_empty(), "a Class 2 tool needs CA vars");
    }

    /// F1: an override that cannot carry the session is not a working override, and the
    /// published table has to show that rather than list the variable as if it worked.
    #[test]
    fn a_host_only_override_is_marked() {
        let catalog = catalog();
        let export = export(&catalog);
        let gh = export.tools.iter().find(|t| t.id == "gh").unwrap();
        let host_var = gh
            .base_url_vars
            .iter()
            .find(|v| v.var == "GH_HOST")
            .unwrap();
        assert!(!host_var.carries_session);
    }

    #[test]
    fn the_export_is_valid_json_and_round_trips() {
        let catalog = catalog();
        let text = serde_json::to_string(&export(&catalog)).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert!(!parsed["sill_version"].as_str().unwrap().is_empty());
        assert!(parsed["tools"].as_array().unwrap().len() >= 6);
    }
}
