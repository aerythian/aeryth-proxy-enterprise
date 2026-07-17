#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};

mod core_gate;

#[derive(Parser)]
#[command(name = "xtask", about = "Aeryth fork/overlay tooling")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Fail if the fork modified any core (non-overlay) path.
    CoreGate {
        #[arg(long, default_value = "upstream/main")]
        base: String,
    },
    /// Scaffold a new client overlay from clients/_template.
    NewClient { name: String },
    /// Build a client's artifact from its build.profile.
    BuildClient {
        name: String,
        #[arg(long)]
        release: bool,
    },
}

// Subcommand bodies for NewClient/BuildClient are stubs here; Task 3 gives
// each arm distinct real behavior (client scaffolding, client build), at
// which point the arms naturally diverge and this lint stops firing.
#[allow(clippy::unnecessary_wraps, clippy::match_same_arms)]
fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::CoreGate { base } => {
            if core_gate::run(&base)? {
                Ok(())
            } else {
                std::process::exit(1)
            }
        }
        Cmd::NewClient { .. } => Ok(()),
        Cmd::BuildClient { .. } => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn parses_core_gate_with_default_base() {
        let cli = Cli::parse_from(["xtask", "core-gate"]);
        assert!(matches!(cli.cmd, Cmd::CoreGate { base } if base == "upstream/main"));
    }
}
