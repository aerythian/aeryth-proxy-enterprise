use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "aeryth", about = "Aeryth enterprise egress proxy")]
pub struct Args {
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the proxy (default).
    Run,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn defaults_to_run() {
        let args = Args::parse_from(["aeryth"]);
        assert!(matches!(args.command, None | Some(Command::Run)));
    }
}
