//! Secret masking and length cap for any text that reaches the audit journal.

const MAX_CHARS: usize = 512;
const KEYS: [&str; 7] = [
    "token",
    "secret",
    "password",
    "passwd",
    "api_key",
    "api-key",
    "authorization",
];

fn mask_after(lower: &str, text: &str, needle: &str, out: &mut Vec<(usize, usize)>) {
    let mut from = 0;
    while let Some(pos) = lower[from..].find(needle) {
        let start = from + pos + needle.len();
        let rest = &text[start..];
        let skip = rest.len() - rest.trim_start_matches([' ', '=', ':', '"', '\'']).len();
        let value_start = start + skip;
        let value_len = text[value_start..]
            .find(|c: char| c.is_whitespace() || c == ',' || c == '"' || c == '\'')
            .unwrap_or(text.len() - value_start);
        if value_len > 0 && (skip > 0 || needle == "bearer ") {
            out.push((value_start, value_start + value_len));
        }
        from = start;
    }
}

/// Mask `bearer <x>` and `key = value` fragments and cap the length.
pub fn redact(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut spans = Vec::new();
    mask_after(&lower, input, "bearer ", &mut spans);
    for key in KEYS {
        mask_after(&lower, input, key, &mut spans);
    }
    spans.sort_unstable();
    let mut text = String::with_capacity(input.len());
    let mut cursor = 0;
    for (start, end) in spans {
        if start < cursor {
            continue;
        }
        text.push_str(&input[cursor..start]);
        text.push_str("[REDACTED]");
        cursor = end;
    }
    text.push_str(&input[cursor..]);
    if text.chars().count() > MAX_CHARS {
        let cut: String = text.chars().take(MAX_CHARS).collect();
        return format!("{cut}...[truncated]");
    }
    text
}
