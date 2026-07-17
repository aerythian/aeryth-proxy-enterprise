#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};

mod core_gate;
mod profile;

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
        /// Fail instead of skipping when `base` can't be resolved (e.g. a
        /// fork that forgot to configure its upstream remote). Also enabled
        /// by setting the env var `AERYTH_GATE_STRICT` to "1" or "true".
        #[arg(long)]
        strict: bool,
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

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::CoreGate { base, strict } => {
            let env_strict =
                std::env::var("AERYTH_GATE_STRICT").is_ok_and(|v| matches!(v.trim(), "1" | "true"));
            let strict = strict || env_strict;
            if core_gate::run(&base, strict)? {
                Ok(())
            } else {
                std::process::exit(1)
            }
        }
        Cmd::NewClient { name } => {
            anyhow::ensure!(
                !name.contains('/') && !name.contains('\\') && !name.starts_with('.'),
                "invalid client name '{name}': must not contain '/', '\\\\', or start with '.'"
            );
            let dst = std::path::Path::new("clients").join(&name);
            anyhow::ensure!(!dst.exists(), "client '{name}' already exists");
            let tpl = std::path::Path::new("clients").join("_template");
            std::fs::create_dir_all(&dst)?;
            for f in ["build.profile", "config.toml", "README.md"] {
                std::fs::copy(tpl.join(f), dst.join(f))?;
            }
            println!("scaffolded clients/{name} — edit build.profile + config.toml");
            Ok(())
        }
        Cmd::BuildClient { name, release } => {
            let profile = std::fs::read_to_string(
                std::path::Path::new("clients")
                    .join(&name)
                    .join("build.profile"),
            )?;
            let feats = profile::parse_features(&profile);
            let mut args = vec!["build".to_string()];
            if release {
                args.push("--release".into());
            }
            if !feats.is_empty() {
                args.push("--features".into());
                args.push(feats.join(","));
            }
            println!(
                "building client '{name}' with features: {}",
                if feats.is_empty() {
                    "<none>".to_string()
                } else {
                    feats.join(",")
                }
            );
            let status = std::process::Command::new("cargo").args(&args).status()?;
            anyhow::ensure!(status.success(), "cargo build failed for client '{name}'");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn parses_core_gate_with_default_base() {
        let cli = Cli::parse_from(["xtask", "core-gate"]);
        assert!(
            matches!(cli.cmd, Cmd::CoreGate { base, strict } if base == "upstream/main" && !strict)
        );
    }

    #[test]
    fn parses_core_gate_with_strict_flag() {
        let cli = Cli::parse_from(["xtask", "core-gate", "--strict"]);
        assert!(matches!(cli.cmd, Cmd::CoreGate { strict, .. } if strict));
    }
}
