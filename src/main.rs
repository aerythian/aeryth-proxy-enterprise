#![forbid(unsafe_code)]

use aeryth_proxy_enterprise::{
    cli::{Args, Command},
    config::Config,
    run,
};
use clap::Parser;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.command {
        None | Some(Command::Run) => {
            let cfg = Config::load()?;
            run(cfg).await
        }
    }
}
