use crate::{config::ListConfig, error::MimeError};
use lettre::message::{header, Mailbox};
use mail_parser::MessageParser;

pub const MAX_HEADER_SIZE: usize = 256 * 1024;

/// Preserve complete header fields, including their original folding.
pub fn rewrite(raw_headers: &str, list: &ListConfig) -> Result<String, MimeError> {
    let invalid = || MimeError::InvalidHeaders("malformed or ambiguous header fields".into());
    if raw_headers.len() > MAX_HEADER_SIZE {
        return Err(invalid());
    }
    let mut fields: Vec<(String, String)> = Vec::new();
    for line in raw_headers.split("\r\n") {
        if line.is_empty()
            || line.len() > 998
            || line.bytes().any(|b| b == 127 || (b < 32 && b != b'\t'))
        {
            return Err(invalid());
        }
        if line.starts_with([' ', '\t']) {
            let Some((_, value)) = fields.last_mut() else {
                return Err(invalid());
            };
            value.push_str("\r\n");
            value.push_str(line);
        } else {
            let (name, _) = line.split_once(':').ok_or_else(invalid)?;
            if name.is_empty() || !name.bytes().all(|b| (33..=126).contains(&b) && b != b':') {
                return Err(invalid());
            }
            fields.push((name.to_ascii_lowercase(), line.into()));
        }
    }
    for name in [
        "from",
        "reply-to",
        "subject",
        "date",
        "message-id",
        "in-reply-to",
        "references",
        "content-type",
        "mime-version",
    ] {
        if fields.iter().filter(|(n, _)| n == name).count() > 1 {
            return Err(invalid());
        }
    }
    if fields
        .iter()
        .any(|(name, _)| name == "x-postcrypt-processed")
    {
        return Err(MimeError::InvalidHeaders(
            "forwarding loop marker present".into(),
        ));
    }
    let parsed_input = format!("{raw_headers}\r\n\r\n");
    let parsed = MessageParser::default()
        .parse(parsed_input.as_bytes())
        .ok_or_else(invalid)?;
    let addresses = parsed.from().ok_or_else(invalid)?;
    let mut senders = addresses.iter();
    let sender = senders.next().ok_or_else(invalid)?;
    if senders.next().is_some() {
        return Err(invalid());
    }
    let address = sender
        .address
        .as_deref()
        .ok_or_else(invalid)?
        .parse::<lettre::Address>()
        .map_err(|_| invalid())?;
    let name = sender.name.as_deref().unwrap_or(address.as_ref());
    let from = Mailbox::new(
        Some(format!("{name} via {}", list.display_name)),
        list.address.parse().map_err(|_| invalid())?,
    );
    let mut generated = header::Headers::new();
    generated.set(header::From::from(lettre::message::Mailboxes::from(from)));
    let mut output = Vec::new();
    let has_reply = fields.iter().any(|(name, _)| name == "reply-to");
    if has_reply && parsed.reply_to().is_none_or(|a| a.iter().next().is_none()) {
        return Err(invalid());
    }
    for (name, value) in fields {
        if name == "from"
            || name == "sender"
            || name == "return-path"
            || name == "bcc"
            || name == "dkim-signature"
            || name == "domainkey-signature"
            || name == "authentication-results"
            || name.starts_with("arc-")
            || name.starts_with("content-")
            || name.starts_with("list-")
            || matches!(
                name.as_str(),
                "precedence" | "auto-submitted" | "mime-version"
            )
        {
            continue;
        }
        output.push(value);
    }
    output.push(generated.to_string().trim_end_matches("\r\n").into());
    if !has_reply {
        let mut reply = header::Headers::new();
        reply.set(header::ReplyTo::from(lettre::message::Mailboxes::from(
            Mailbox::new(None, address),
        )));
        output.push(reply.to_string().trim_end_matches("\r\n").into());
    }
    output.push(format!("List-Id: <{}>", list.list_id));
    output.push(format!("List-Post: <mailto:{}>", list.address));
    output.push("X-Postcrypt-Processed: yes".into());
    output.extend([
        "Precedence: list".into(),
        "Auto-Submitted: auto-generated".into(),
        "MIME-Version: 1.0".into(),
    ]);
    Ok(output.join("\r\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn list() -> ListConfig {
        ListConfig {
            address: "team@example.com".into(),
            display_name: "Security Team".into(),
            list_id: "team.example.com".into(),
            private_key_path: "unused".into(),
            passphrase_env: None,
            subscribers_dir: "unused".into(),
            reject_unencrypted: true,
        }
    }
    #[test]
    fn strips_whole_fields_and_preserves_threading() {
        let raw = "From: Alice <alice@example.net>\r\nReply-To: Replies <reply@example.net>\r\nSubject: =?utf-8?q?hello?=\r\nMessage-ID: <original@example.net>\r\nReferences: <first@example.net>\r\n <second@example.net>\r\nDKIM-Signature: invalid\r\n signature-continuation\r\nARC-Seal: invalid\r\n arc-continuation\r\nContent-Type: multipart/encrypted;\r\n boundary=old\r\nMIME-Version: 1.0";
        let out = rewrite(raw, &list()).unwrap();
        assert!(out.contains("Alice via Security Team"));
        assert!(out.contains("<team@example.com>"));
        assert_eq!(out.matches("Reply-To:").count(), 1);
        assert!(out.contains("Reply-To: Replies <reply@example.net>"));
        assert!(out.contains("References: <first@example.net>\r\n <second@example.net>"));
        for forbidden in ["continuation", "boundary=old", "DKIM-Signature", "ARC-Seal"] {
            assert!(!out.contains(forbidden));
        }
        assert_eq!(out.matches("MIME-Version:").count(), 1);
    }
    #[test]
    fn rejects_duplicate_and_injected_headers() {
        for raw in [
            "From: a@example.com\r\nFrom: b@example.com",
            " orphan",
            "From: a@example.com\nBcc: eve@example.com",
            "From: a@example.com\r\nReferences: \0",
            "From: a@example.com, b@example.com",
        ] {
            assert!(rewrite(raw, &list()).is_err());
        }
    }
    #[test]
    fn encodes_non_ascii_names() {
        let out = rewrite("From: =?UTF-8?B?Sm9zw6k=?= <jose@example.net>", &list()).unwrap();
        let input = format!("{out}\r\n\r\n");
        let parsed = MessageParser::default().parse(input.as_bytes()).unwrap();
        assert_eq!(
            parsed.from().unwrap().first().unwrap().name.as_deref(),
            Some("José via Security Team")
        );
    }
}
