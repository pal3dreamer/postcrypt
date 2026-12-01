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
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            let code = if matches!(
                error.downcast_ref::<postcrypt::error::PolicyViolation>(),
                Some(postcrypt::error::PolicyViolation::UnknownList)
            ) {
                67
            } else if error
                .downcast_ref::<postcrypt::error::MimeError>()
                .is_some()
                || matches!(
                    error.downcast_ref::<postcrypt::error::PolicyViolation>(),
                    Some(
                        postcrypt::error::PolicyViolation::EncryptionRequired
                            | postcrypt::error::PolicyViolation::MessageTooLarge
                    )
                )
                || matches!(
                    error.downcast_ref::<postcrypt::error::CryptoError>(),
                    Some(
                        postcrypt::error::CryptoError::UnsupportedPacketStructure
                            | postcrypt::error::CryptoError::Parse(_)
                    )
                )
            {
                69
            } else {
                75
            };
            eprintln!("postcrypt: {error:#}");
            std::process::ExitCode::from(code)
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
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
