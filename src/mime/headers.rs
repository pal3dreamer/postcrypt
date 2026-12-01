use crate::config::ListConfig;

pub fn rewrite(raw_headers: &str, list: &ListConfig) -> String {
    let mut out = Vec::new();
    let mut from = None;
    let mut reply_to = None;
    for line in raw_headers.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("from:") { from = Some(line[5..].trim().to_string()); continue; }
        if lower.starts_with("reply-to:") { reply_to = Some(line[9..].trim().to_string()); }
        if lower.starts_with("dkim-signature:") || lower.starts_with("domainkey-signature:") || lower.starts_with("arc-") { continue; }
        if lower.starts_with("content-type:") || lower.starts_with("content-transfer-encoding:") || lower.starts_with("content-disposition:") { continue; }
        out.push(line.to_string());
    }
    let original = from.unwrap_or_else(|| "unknown sender".to_string());
    let sender_address = original.split('<').nth(1).and_then(|value| value.split('>').next()).unwrap_or(original.trim());
    let sender_name = original.split('<').next().unwrap_or(original.trim()).trim();
    let rewritten_sender = if sender_name.is_empty() { list.address.clone() } else { format!("{sender_name} via {} <{}>", list.display_name, list.address) };
    out.push(format!("From: {rewritten_sender}"));
    if let Some(reply) = reply_to { out.push(format!("Reply-To: {reply}")); } else { out.push(format!("Reply-To: {sender_address}")); }
    out.push(format!("List-Id: <{}>", list.list_id));
    out.push("Precedence: list".into());
    out.push("Auto-Submitted: auto-generated".into());
    out.push("MIME-Version: 1.0".into());
    out.join("\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn list() -> ListConfig {
        ListConfig { address: "team@example.com".into(), display_name: "Security Team".into(), list_id: "team.example.com".into(), private_key_path: PathBuf::from("key"), passphrase_env: None, subscribers_dir: PathBuf::from("subs"), reject_unencrypted: true }
    }

    #[test]
    fn rewrites_sender_and_strips_authentication_headers() {
        let output = rewrite("From: Alice <alice@example.net>\r\nSubject: hello\r\nDKIM-Signature: invalid", &list());
        assert!(output.contains("From: Alice via Security Team <team@example.com>"));
        assert!(output.contains("Reply-To: alice@example.net"));
        assert!(!output.contains("DKIM-Signature"));
        assert!(output.contains("List-Id: <team.example.com>"));
    }
}
