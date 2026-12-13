/// Sanitise an untrusted value before putting it in a log field.
///
/// Control characters are escaped so a caller cannot forge new log lines or
/// inject terminal escape sequences. Long values are truncated to keep log
/// volume bounded.
pub fn sanitize_log_value(value: &str, max_chars: usize) -> String {
    let mut output = String::with_capacity(value.len().min(max_chars.saturating_mul(2)));
    let mut truncated = false;
    for (count, character) in value.chars().enumerate() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        match character {
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(output, "\\u{{{:x}}}", c as u32);
            }
            c => output.push(c),
        }
    }
    if truncated {
        output.push('…');
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_control_characters_and_newlines() {
        assert_eq!(
            sanitize_log_value("victim\nINFO forged\x1b[31m", 100),
            "victim\\nINFO forged\\u{1b}[31m"
        );
    }

    #[test]
    fn truncates_long_values() {
        assert_eq!(sanitize_log_value("abcdef", 3), "abc…");
        assert_eq!(sanitize_log_value("abc", 3), "abc");
    }
}
