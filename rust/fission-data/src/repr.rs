//! How values are spelled inside validation messages: `'text'`, `None`,
//! `[1, 2]`. The messages are part of the validator's contract.

use unicode_general_category::{get_general_category, GeneralCategory};

fn printable(c: char) -> bool {
    use GeneralCategory as G;
    !matches!(
        get_general_category(c),
        G::Control
            | G::Format
            | G::Surrogate
            | G::PrivateUse
            | G::Unassigned
            | G::LineSeparator
            | G::ParagraphSeparator
            | G::SpaceSeparator
    )
}

/// A quoted string literal.
pub fn repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::with_capacity(text.len() + 2);
    out.push(quote);
    for c in text.chars() {
        let code = u32::from(c);
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ if c == quote => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ if !c.is_ascii() && printable(c) => out.push(c),
            _ if code <= 0xff => out.push_str(&format!("\\x{code:02x}")),
            _ if code <= 0xffff => out.push_str(&format!("\\u{code:04x}")),
            _ => out.push_str(&format!("\\U{code:08x}")),
        }
    }
    out.push(quote);
    out
}

/// A byte string literal, `b'...'`.
pub fn repr_bytes(bytes: &[u8]) -> String {
    let quote = if bytes.contains(&b'\'') && !bytes.contains(&b'"') {
        b'"'
    } else {
        b'\''
    };
    let mut out = String::from("b");
    out.push(char::from(quote));
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            _ if byte == quote => {
                out.push('\\');
                out.push(char::from(byte));
            }
            b' '..=b'~' => out.push(char::from(byte)),
            _ => out.push_str(&format!("\\x{byte:02x}")),
        }
    }
    out.push(char::from(quote));
    out
}

/// The digits and exponent of the shortest decimal that reads back as `value`.
/// Of two equally short ones, the one nearer to the binary value is taken, the
/// even one on a tie.
fn shortest(value: f64) -> (String, i32) {
    let mut scientific = format!("{value:e}");
    let digits = scientific
        .bytes()
        .take_while(|&b| b != b'e')
        .filter(u8::is_ascii_digit)
        .count();
    // `{:e}` rounds a tie away from zero; fixed precision rounds it to even.
    let nearest = format!("{value:.*e}", digits.saturating_sub(1));
    if nearest.parse() == Ok(value) {
        scientific = nearest;
    }
    let (mantissa, exponent) = scientific
        .split_once('e')
        .expect("`{:e}` always writes an exponent");
    let exponent = exponent.parse().expect("exponent is an integer");
    (mantissa.to_owned(), exponent)
}

/// The shortest decimal that reads back as `value`, with `.0` on integers and
/// an exponent below 1e-4 and from 1e16.
pub fn repr_float(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    if value.is_infinite() {
        return if value > 0.0 { "inf" } else { "-inf" }.to_owned();
    }
    let (mantissa, exponent) = shortest(value);
    if !(-4..16).contains(&exponent) {
        let sign = if exponent < 0 { '-' } else { '+' };
        return format!("{mantissa}e{sign}{:02}", exponent.abs());
    }
    let (sign, mantissa) = match mantissa.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", mantissa.as_str()),
    };
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    // The number of digits before the decimal point.
    let point = exponent + 1;
    let fixed = if point <= 0 {
        format!("0.{}{digits}", "0".repeat(point.unsigned_abs() as usize))
    } else if point as usize >= digits.len() {
        format!("{digits}{}.0", "0".repeat(point as usize - digits.len()))
    } else {
        format!(
            "{}.{}",
            &digits[..point as usize],
            &digits[point as usize..]
        )
    };
    format!("{sign}{fixed}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_choose_quotes_and_escape_the_unprintable() {
        assert_eq!(repr_str("a"), "'a'");
        assert_eq!(repr_str("it's"), "\"it's\"");
        assert_eq!(repr_str("'\""), "'\\'\"'");
        assert_eq!(
            repr_str("a\\\n\t\x00\u{a0}\u{2028}é"),
            "'a\\\\\\n\\t\\x00\\xa0\\u2028é'"
        );
    }

    #[test]
    fn floats_keep_a_point_or_an_exponent() {
        assert_eq!(repr_float(1.0), "1.0");
        assert_eq!(repr_float(-0.0), "-0.0");
        assert_eq!(repr_float(0.0001), "0.0001");
        assert_eq!(repr_float(0.00001), "1e-05");
        assert_eq!(repr_float(1e15), "1000000000000000.0");
        assert_eq!(repr_float(1.5e16), "1.5e+16");
        assert_eq!(repr_float(-0.00012), "-0.00012");
        // Halfway between two shortest forms: the even digit is taken.
        let halfway = -874_280_162_140_091.0 - 0.25;
        assert_eq!(repr_float(halfway), "-874280162140091.2");
    }

    #[test]
    fn bytes_are_prefixed() {
        assert_eq!(repr_bytes(b"FPK0"), "b'FPK0'");
        assert_eq!(repr_bytes(b"\0'\xff"), "b\"\\x00'\\xff\"");
    }
}
