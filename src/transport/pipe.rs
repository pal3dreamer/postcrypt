use crate::{config::Config, mime::pgpmime, transport::smtp};
use anyhow::Result;
use std::{
    io::{self, Read},
    path::Path,
};

pub async fn run(path: &Path, list_address: &str, stdout: bool) -> Result<()> {
    let config = Config::load(path)?;
    let list = config
        .list(list_address)
        .ok_or(crate::error::PolicyViolation::UnknownList)?;
    config.validate()?;
    let mut input = Vec::new();
    io::stdin()
        .take(config.server.max_message_size as u64 + 1)
        .read_to_end(&mut input)?;
    if input.len() > config.server.max_message_size {
        return Err(crate::error::PolicyViolation::MessageTooLarge.into());
    }
    let outbound = pgpmime::prepare(&input, list)?;
    if stdout {
        io::stdout().write_all(&outbound.message)?;
    } else {
        smtp::send(&config.smtp, &outbound.message, list, &outbound.recipients).await?;
    }
    Ok(())
}

use std::io::Write;
