//! Package, receiver and base-name helpers for Go symbol and pclntab names.
//!
//! These follow the `debug/gosym` rules for Go 1.20+ names: generic
//! instantiations are skipped while looking for the package and receiver,
//! and the compiler-generated `type:` and `go:` prefixes belong to no
//! package.

/// `name` with the contents of a generic instantiation's outermost brackets
/// removed.
pub fn name_without_inst(name: &str) -> String {
    let Some(start) = name.find('[') else {
        return name.to_owned();
    };
    let Some(end) = name.rfind(']') else {
        return name.to_owned();
    };
    if end < start {
        return name.to_owned();
    }
    format!("{}{}", &name[..start], &name[end + 1..])
}

/// A same-length byte view of `name` whose generic bracket contents are
/// spaces, so that indices into the mask are indices into `name`.
fn mask_generics(name: &str) -> Vec<u8> {
    let mut masked = name.as_bytes().to_vec();
    let mut depth = 0usize;
    for (index, byte) in name.bytes().enumerate() {
        match byte {
            b'[' => {
                depth += 1;
                masked[index] = b' ';
            }
            b']' => {
                depth = depth.saturating_sub(1);
                masked[index] = b' ';
            }
            _ if depth > 0 => masked[index] = b' ',
            _ => {}
        }
    }
    masked
}

/// The import path of a function or symbol name, or the empty string.
pub fn symbol_package(name: &str) -> String {
    if name.starts_with("type:") || name.starts_with("go:") {
        return String::new();
    }
    let masked = mask_generics(name);
    let pathend = masked
        .iter()
        .rposition(|&byte| byte == b'/')
        .map_or(0, |at| at + 1);
    let Some(relative_dot) = masked[pathend..].iter().position(|&byte| byte == b'.') else {
        return String::new();
    };
    name[..pathend + relative_dot].to_owned()
}

/// The receiver type of a method name, with generic brackets removed, or
/// `None` when the name has no receiver.
pub fn symbol_receiver(name: &str) -> Option<String> {
    let masked = mask_generics(name);
    let pathend = masked
        .iter()
        .rposition(|&byte| byte == b'/')
        .map_or(0, |at| at + 1);
    let tail = &masked[pathend..];
    let left = tail.iter().position(|&byte| byte == b'.')?;
    let right = tail.iter().rposition(|&byte| byte == b'.')?;
    if left == right {
        return None;
    }
    Some(name[pathend + left + 1..pathend + right].to_owned())
}

/// The name without its package and receiver prefix.
pub fn symbol_base_name(name: &str) -> String {
    let masked = mask_generics(name);
    let Some(dot) = masked.iter().rposition(|&byte| byte == b'.') else {
        return name.to_owned();
    };
    name[dot + 1..].to_owned()
}
