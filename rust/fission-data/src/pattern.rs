//! The regular expressions of the schemas and vocabularies.
//!
//! They are written for an engine where a final `$` also matches before a
//! trailing newline, so it is rewritten to say so. A `$` elsewhere, which would
//! mean something different here, is refused.

use std::cell::RefCell;
use std::collections::HashMap;

use regex::Regex;

use crate::error::{Error, Result};

thread_local! {
    static CACHE: RefCell<HashMap<String, Regex>> = RefCell::new(HashMap::new());
}

/// White space includes the information separators, and a word character is a
/// letter, a number or `_`.
fn class(escape: char, in_class: bool) -> Option<&'static str> {
    Some(match (escape, in_class) {
        ('s', false) => r"[\s\x1c-\x1f]",
        ('s', true) => r"\s\x1c-\x1f",
        ('S', _) => r"[^\s\x1c-\x1f]",
        ('w', false) => r"[\p{L}\p{N}_]",
        ('w', true) => r"\p{L}\p{N}_",
        ('W', _) => r"[^\p{L}\p{N}_]",
        _ => return None,
    })
}

fn translate(pattern: &str) -> Result<String> {
    let mut out = String::new();
    let mut escaped = false;
    let mut in_class = false;
    for (index, c) in pattern.char_indices() {
        if escaped {
            escaped = false;
            match class(c, in_class) {
                Some(class) => out.push_str(class),
                None => out.extend(['\\', c]),
            }
            continue;
        }
        match c {
            '\\' => {
                escaped = true;
                continue;
            }
            '[' => in_class = true,
            ']' => in_class = false,
            '$' if !in_class => {
                if index + 1 != pattern.len() {
                    return Err(Error::type_error(format!(
                        "unsupported pattern {pattern:?}: `$` is only supported at the end"
                    )));
                }
                out.push_str("\n?\\z");
                continue;
            }
            _ => {}
        }
        out.push(c);
    }
    if escaped {
        out.push('\\');
    }
    Ok(out)
}

/// Runs `body` with the compiled form of `pattern`.
pub fn with<T>(pattern: &str, body: impl FnOnce(&Regex) -> T) -> Result<T> {
    CACHE.with(|cache| {
        let mut cache = cache.borrow_mut();
        if !cache.contains_key(pattern) {
            let compiled = Regex::new(&translate(pattern)?)
                .map_err(|error| Error::type_error(error.to_string()))?;
            cache.insert(pattern.to_owned(), compiled);
        }
        Ok(body(&cache[pattern]))
    })
}

/// Whether `pattern` matches anywhere in `text`.
pub fn search(pattern: &str, text: &str) -> Result<bool> {
    with(pattern, |regex| regex.is_match(text))
}

/// Whether `text`, apart from one trailing newline, is `length` lower-case hex digits.
pub fn is_hex(text: &str, length: usize) -> bool {
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.len() == length && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_final_dollar_allows_one_trailing_newline() {
        assert!(search("^a+$", "aa").unwrap());
        assert!(search("^a+$", "aa\n").unwrap());
        assert!(!search("^a+$", "aa\n\n").unwrap());
        assert!(search(r"a\$", "a$").unwrap());
        assert!(search("[$]$", "$").unwrap());
        assert!(search(r"^\s[\s]\w$", " \u{1c}\u{e9}").unwrap());
        assert!(search("(a$|b)", "a").is_err());
        assert!(is_hex("0f\n", 2));
        assert!(!is_hex("0F", 2));
    }
}
