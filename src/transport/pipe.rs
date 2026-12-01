use anyhow::{bail, Context, Result};
use std::{path::Path, io::{self, Read}};
use crate::{config::Config, mime::pgpmime, transport::smtp};

pub async fn run(path: &Path, list_address: &str, stdout: bool) -> Result<()> {
    let config = Config::load(path)?;
    config.validate()?;
    let list = config.list(list_address).context("unknown list address")?;
    let mut input = Vec::new();
    io::stdin().take(config.server.max_message_size as u64 + 1).read_to_end(&mut input)?;
    if input.len() > config.server.max_message_size { bail!("message exceeds configured size limit"); }
    let outbound = pgpmime::process(&input, list)?;
    if stdout { io::stdout().write_all(&outbound)?; } else { smtp::send(&config.smtp, &outbound, list).await?; }
    Ok(())
}

use std::io::Write;
