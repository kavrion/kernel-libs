//! UTF-8 aware text helpers used by the shell, the console and diagnostics.
//!
//! Everything here operates on `str`, so callers never deal with raw bytes
//! and never observe invalid UTF-8.

use alloc::string::String;

/// Byte length of the UTF-8 sequence starting with `first`, if valid.
///
/// Returns `None` for continuation bytes and for invalid leading bytes.
pub const fn utf8_len(first: u8) -> Option<usize> {
    match first {
        0x00..=0x7f => Some(1),
        0xc2..=0xdf => Some(2),
        0xe0..=0xef => Some(3),
        0xf0..=0xf4 => Some(4),
        _ => None,
    }
}

/// Truncate `input` to at most `max_bytes` without splitting a codepoint.
pub fn truncate_at(input: &str, max_bytes: usize) -> &str {
    if max_bytes >= input.len() {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Terminal column width of a codepoint.
///
/// Zero-width for control and combining marks, two for the common wide
/// (CJK, emoji, fullwidth) ranges, one otherwise.
pub fn char_width(c: char) -> usize {
    let value = c as u32;
    if c.is_control() || is_combining(value) {
        return 0;
    }
    if is_wide(value) { 2 } else { 1 }
}

/// Display width of a string in terminal columns.
pub fn display_width(input: &str) -> usize {
    input.chars().map(char_width).sum()
}

const fn is_combining(value: u32) -> bool {
    matches!(
        value,
        0x0300..=0x036f
            | 0x1ab0..=0x1aff
            | 0x1dc0..=0x1dff
            | 0x20d0..=0x20ff
            | 0xfe20..=0xfe2f
    )
}

const fn is_wide(value: u32) -> bool {
    matches!(
        value,
        0x1100..=0x115f
            | 0x2e80..=0x303e
            | 0x3041..=0x33ff
            | 0x3400..=0x4dbf
            | 0x4e00..=0x9fff
            | 0xa000..=0xa4cf
            | 0xac00..=0xd7a3
            | 0xf900..=0xfaff
            | 0xfe10..=0xfe19
            | 0xfe30..=0xfe6f
            | 0xff00..=0xff60
            | 0xffe0..=0xffe6
            | 0x1f300..=0x1faff
            | 0x20000..=0x3fffd
    )
}

/// Iterator returned by [`split_whitespace`].
#[derive(Clone, Debug)]
pub struct Whitespace<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Whitespace<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let trimmed = self.rest.trim_start();
        if trimmed.is_empty() {
            self.rest = trimmed;
            return None;
        }
        let end = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let (word, rest) = trimmed.split_at(end);
        self.rest = rest;
        Some(word)
    }
}

/// Split on Unicode whitespace.
///
/// This is a small wrapper with a stable iterator type so callers can store
/// it, unlike `str::split_whitespace` whose opaque type is not nameable.
pub fn split_whitespace(input: &str) -> Whitespace<'_> {
    Whitespace { rest: input }
}

/// Parse an unsigned integer.
///
/// Accepts decimal and the `0x`/`0o`/`0b` prefixes, ignores `_` separators and
/// rejects signs, empty digit runs and overflow.
pub fn parse_u64(input: &str) -> Option<u64> {
    let input = input.trim();
    let (radix, digits) = if let Some(rest) = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
    {
        (16u64, rest)
    } else if let Some(rest) = input
        .strip_prefix("0o")
        .or_else(|| input.strip_prefix("0O"))
    {
        (8, rest)
    } else if let Some(rest) = input
        .strip_prefix("0b")
        .or_else(|| input.strip_prefix("0B"))
    {
        (2, rest)
    } else {
        (10, input)
    };

    let mut value = 0u64;
    let mut saw_digit = false;
    for c in digits.chars() {
        if c == '_' {
            continue;
        }
        let digit = u64::from(c.to_digit(radix as u32)?);
        value = value.checked_mul(radix)?.checked_add(digit)?;
        saw_digit = true;
    }

    if saw_digit { Some(value) } else { None }
}

/// Escape control characters and quotes into a printable C-style string.
pub fn escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    escape_into(input, &mut out);
    out
}

/// Append the escaped form of `input` to `out`.
pub fn escape_into(input: &str, out: &mut String) {
    for c in input.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => push_unicode_escape(out, c as u32),
            c => out.push(c),
        }
    }
}

fn push_unicode_escape(out: &mut String, value: u32) {
    const HEX: [u8; 16] = *b"0123456789abcdef";
    out.push_str("\\u{");
    for shift in [12, 8, 4, 0] {
        let digit = ((value >> shift) & 0xf) as usize;
        out.push(HEX[digit] as char);
    }
    out.push('}');
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn utf8_lengths() {
        assert_eq!(utf8_len(b'a'), Some(1));
        assert_eq!(utf8_len(0xc3), Some(2));
        assert_eq!(utf8_len(0xe2), Some(3));
        assert_eq!(utf8_len(0xf0), Some(4));
        assert_eq!(utf8_len(0x80), None);
        assert_eq!(utf8_len(0xff), None);
    }

    #[test]
    fn truncation_keeps_char_boundaries() {
        let text = "añb";
        assert_eq!(truncate_at(text, 0), "");
        assert_eq!(truncate_at(text, 1), "a");
        assert_eq!(truncate_at(text, 2), "a");
        assert_eq!(truncate_at(text, 3), "añ");
        assert_eq!(truncate_at(text, 99), text);
    }

    #[test]
    fn widths_cover_narrow_wide_and_combining() {
        assert_eq!(char_width('a'), 1);
        assert_eq!(char_width('\u{4e2d}'), 2);
        assert_eq!(char_width('\u{0301}'), 0);
        assert_eq!(char_width('\n'), 0);
        assert_eq!(display_width("a中"), 3);
    }

    #[test]
    fn whitespace_splitting() {
        let words: Vec<_> = split_whitespace("  uno\tdos\n tres  ").collect();
        assert_eq!(words, ["uno", "dos", "tres"]);
        assert!(split_whitespace(" \t\n ").next().is_none());
    }

    #[test]
    fn parses_numbers() {
        assert_eq!(parse_u64("42"), Some(42));
        assert_eq!(parse_u64(" 42 "), Some(42));
        assert_eq!(parse_u64("0xff"), Some(255));
        assert_eq!(parse_u64("0b1010"), Some(10));
        assert_eq!(parse_u64("0o17"), Some(15));
        assert_eq!(parse_u64("1_000_000"), Some(1_000_000));
        assert_eq!(parse_u64("0xffff_ffff_ffff_ffff"), Some(u64::MAX));
    }

    #[test]
    fn rejects_invalid_numbers() {
        assert_eq!(parse_u64(""), None);
        assert_eq!(parse_u64("0x"), None);
        assert_eq!(parse_u64("_"), None);
        assert_eq!(parse_u64("-1"), None);
        assert_eq!(parse_u64("12x"), None);
        assert_eq!(parse_u64("18446744073709551616"), None);
    }

    #[test]
    fn escaping() {
        assert_eq!(escape("a\nb\t\"c\"\\"), "a\\nb\\t\\\"c\\\"\\\\");
        assert_eq!(escape("\u{1b}"), "\\u{001b}");
        let mut out = String::from("prefix:");
        escape_into("x", &mut out);
        assert_eq!(out, "prefix:x");
    }
}
