use serde::{Deserialize, Serialize};

/// Category of PII to mask for safe logging, UI display, and audit exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiKind {
    Email,
    Phone,
    NationalId,
    CardNumber,
    Generic,
}

/// Mask a PII value according to its `PiiKind` while preserving minimal diagnostic context.
pub fn mask_pii(value: &str, kind: PiiKind) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    match kind {
        PiiKind::Email => mask_email(trimmed),
        PiiKind::Phone => mask_keep_tail(trimmed, 4),
        PiiKind::NationalId => mask_edges(trimmed, 2, 3),
        PiiKind::CardNumber => mask_card(trimmed),
        PiiKind::Generic => mask_edges(trimmed, 1, 1),
    }
}

fn mask_email(value: &str) -> String {
    let Some((local, domain)) = value.split_once('@') else {
        return mask_edges(value, 1, 1);
    };
    let local_chars: Vec<char> = local.chars().collect();
    let masked_local = match local_chars.len() {
        0 => String::new(),
        1 => "*".to_string(),
        2 => format!("{}*", local_chars[0]),
        len => format!(
            "{}{}{}",
            local_chars[0],
            "*".repeat(len - 2),
            local_chars[len - 1]
        ),
    };
    format!("{masked_local}@{domain}")
}

fn mask_keep_tail(value: &str, keep_tail: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= keep_tail {
        return "*".repeat(chars.len());
    }
    let mask_len = chars.len() - keep_tail;
    let tail: String = chars[mask_len..].iter().collect();
    format!("{}{}", "*".repeat(mask_len), tail)
}

fn mask_card(value: &str) -> String {
    let digits: Vec<char> = value.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() <= 4 {
        return "*".repeat(digits.len().max(4));
    }
    let last4: String = digits[digits.len() - 4..].iter().collect();
    format!("****-****-****-{last4}")
}

fn mask_edges(value: &str, keep_head: usize, keep_tail: usize) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= keep_head + keep_tail {
        return "*".repeat(chars.len());
    }
    let head: String = chars[..keep_head].iter().collect();
    let tail: String = chars[chars.len() - keep_tail..].iter().collect();
    let mid_len = chars.len() - keep_head - keep_tail;
    format!("{}{}{}", head, "*".repeat(mid_len), tail)
}
