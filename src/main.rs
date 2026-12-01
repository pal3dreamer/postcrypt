use postcrypt::{config, transport};

use anyhow::Result;
use clap::{Parser, Subcommand};
use config::Config;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "postcrypt",
    version,
    about = "Zero-body-decryption OpenPGP list forwarder"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Serve {
        #[arg(long)]
        config: PathBuf,
    },
    Pipe {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        list: String,
        #[arg(long)]
        stdout: bool,
    },
    Check {
        #[arg(long)]
        config: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match cli.command {
        Command::Check { config } => {
            Config::load(&config)?.validate()?;
            println!("configuration is valid");
        }
        Command::Pipe {
            config,
            list,
            stdout,
        } => transport::pipe::run(&config, &list, stdout).await?,
        Command::Serve { config } => transport::lmtp::serve(&config).await?,
    }
    Ok(())
}
