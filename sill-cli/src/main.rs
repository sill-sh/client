//! `sill` — the client.
//!
//! MIT, standalone, no account. `doctor` is useful on its own: run it and find out which
//! of your tools leak credentials into an agent's context and which can be brokered. That
//! it also answers "what do I do about it?" is the point (§20).

mod ca;
mod catalog;
mod detect;
mod doctor;
mod matrix;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

const DEFAULT_ENDPOINT: &str = "https://relay.sill.sh";

#[derive(Parser)]
#[command(
    name = "sill",
    version,
    about = "Credential brokering for cloud coding agents",
    long_about = "Find out which of your CLIs can be brokered, and which keep using their \
                  real credential no matter what you configure.\n\nRuns standalone. No \
                  account required for `doctor`."
)]
struct Cli {
    /// The relay to point tools at.
    #[arg(long, global = true, default_value = DEFAULT_ENDPOINT, env = "SILL_ENDPOINT")]
    endpoint: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Classify the tools installed here and print the environment that brokers them.
    Doctor,

    /// Fetch the certificate the proxy path needs, and print the variables that make
    /// tools read it.
    Ca {
        /// Where to write the PEM.
        #[arg(long, short)]
        out: Option<PathBuf>,

        /// Session credential. Also read from SILL_SESSION.
        #[arg(long, env = "SILL_SESSION")]
        session: Option<String>,

        /// Print the variables for a certificate you already have, without fetching.
        #[arg(long)]
        env_only: bool,
    },

    /// List everything the catalogue knows, installed or not.
    Catalog {
        /// Emit the catalogue as JSON, with each tool's class already resolved per
        /// platform.
        ///
        /// This is what generates the published matrix. The resolution happens here so
        /// the site cannot classify anything itself, and therefore cannot disagree with
        /// `doctor`.
        #[arg(long)]
        json: bool,
    },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let catalog = catalog::Catalog::load()?;

    match cli.command {
        Command::Doctor => {
            print!("{}", doctor::report(&catalog, &cli.endpoint));
        }

        Command::Catalog { json: true } => {
            // Pretty, because this is checked into the site's repository and a one-line
            // file makes every catalogue change an unreviewable diff.
            println!(
                "{}",
                serde_json::to_string_pretty(&matrix::export(&catalog))?
            );
        }

        Command::Catalog { json: false } => {
            println!(
                "Base classifications. Class depends on the platform and runtime, so run\n\
                 `sill doctor` for what applies on this machine.\n"
            );
            println!(
                "{:<16} {:<14} {:<8} {:<7} mechanism",
                "tool", "id", "runtime", "class"
            );
            for tool in &catalog.tools {
                let installed = if detect::which(&tool.binary).is_some() {
                    "*"
                } else {
                    " "
                };
                println!(
                    "{installed} {:<14} {:<14} {:<8} {:<7} {}",
                    tool.name,
                    tool.id,
                    tool.runtime,
                    tool.class.number(),
                    tool.class.summary()
                );
            }
            println!("\n* = installed here");
        }

        Command::Ca {
            out,
            session,
            env_only,
        } => {
            let path = out.unwrap_or_else(ca::default_path);

            if !env_only {
                let session = session.ok_or_else(|| {
                    anyhow::anyhow!(
                        "a session credential is needed to fetch the CA.\n\
                         Pass --session, set SILL_SESSION, or use --env-only if you \
                         already have the PEM."
                    )
                })?;
                let pem = ca::fetch(&cli.endpoint, &session)?;
                ca::write(&path, &pem)?;
                eprintln!("Wrote {}", path.display());
            }

            print!("{}", ca::env_block(&path));

            if env_only && !path.exists() {
                eprintln!(
                    "\nwarning: {} does not exist yet. These variables point at a file \
                     that is not there,\n         which tools will report as a \
                     certificate error rather than a missing one.",
                    path.display()
                );
            }
        }
    }
    Ok(())
}
