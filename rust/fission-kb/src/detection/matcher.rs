//! Whether the conditions of a rule hold for the facts of a binary.
//!
//! The facts come from an untrusted file: they are bounded before anything is
//! read, and nothing kept from them grows with their size.

use std::collections::BTreeSet;

use super::rules::{Condition, Conditions, SectionString, VersionSource};
use super::{
    BinaryFacts, Evidence, MAX_EVIDENCE_STRINGS, MAX_EVIDENCE_TEXT, MAX_REQUIRED_VERSIONS,
    MAX_SCANNED_BYTES, MAX_SECTIONS, MAX_SECTION_BYTES, MAX_VERSION_NAME,
};
use crate::error::{Error, Result};

/// Longest dotted number that is read as a version.
const MAX_VERSION: usize = 32;
/// Bytes kept before the match when a string of evidence is cut.
const EVIDENCE_LEAD: usize = 32;

/// Fail if `facts` are larger than what `rules` may be run on. Only the
/// sections that a rule of the binary's format looks at count by their bytes.
pub(crate) fn check_limits<'a>(
    facts: &BinaryFacts<'_>,
    rules: impl Iterator<Item = &'a Conditions>,
) -> Result<()> {
    let too_large = |message: String| Err(Error::Detection(message));
    if facts.sections.len() > MAX_SECTIONS {
        return too_large(format!("more than {MAX_SECTIONS} sections"));
    }
    if facts.required_versions.len() > MAX_REQUIRED_VERSIONS {
        return too_large(format!(
            "more than {MAX_REQUIRED_VERSIONS} required versions"
        ));
    }
    if facts
        .required_versions
        .iter()
        .any(|name| name.len() > MAX_VERSION_NAME)
    {
        return too_large(format!(
            "a required version name is longer than {MAX_VERSION_NAME} bytes"
        ));
    }
    let scanned: BTreeSet<&str> = rules
        .filter(|rule| rule.binary_format == facts.format)
        .flat_map(Conditions::section_names)
        .collect();
    let mut total = 0_usize;
    for section in &facts.sections {
        if !scanned.contains(section.name) {
            continue;
        }
        if section.bytes.len() > MAX_SECTION_BYTES {
            return too_large(format!(
                "section {:?} is larger than {MAX_SECTION_BYTES} bytes",
                section.name
            ));
        }
        total = total.saturating_add(section.bytes.len());
        if total > MAX_SCANNED_BYTES {
            return too_large(format!(
                "the sections to scan are larger than {MAX_SCANNED_BYTES} bytes in all"
            ));
        }
    }
    Ok(())
}

pub(crate) struct Found {
    pub(crate) version: Option<String>,
    pub(crate) evidence: Vec<Evidence>,
}

/// What `rule` finds in `facts`, or `None` if it does not hold.
pub(crate) fn evaluate(rule: &Conditions, facts: &BinaryFacts<'_>) -> Option<Found> {
    if rule.binary_format != facts.format {
        return None;
    }
    // An exclusion that cannot be decided stops the rule as well.
    if rule
        .excludes
        .iter()
        .any(|condition| holds(condition, facts) != Some(false))
    {
        return None;
    }
    let mut version = Version::default();
    let mut evidence = Vec::new();
    for condition in &rule.requires {
        let mut strings = Strings::default();
        match condition {
            Condition::SectionString(wanted) => {
                for (run, at) in section_matches(wanted, facts) {
                    let new = match &rule.version {
                        Some(VersionSource::InStringAfter(after)) => {
                            version_after(run, after).is_some_and(|stated| version.agree(stated))
                        }
                        _ => false,
                    };
                    strings.add(excerpt(run, at), new);
                }
                if strings.is_empty() {
                    return None;
                }
                for text in strings.into_vec() {
                    push_new(
                        &mut evidence,
                        Evidence::SectionString {
                            section: wanted.section.clone(),
                            text,
                        },
                    );
                }
            }
            Condition::RequiredVersion(wanted) => {
                for name in facts
                    .required_versions
                    .iter()
                    .filter(|name| name.starts_with(&wanted.starts_with))
                {
                    let newer = match &rule.version {
                        Some(VersionSource::NewestRequiredAfter(after)) => {
                            version_after(name, after).is_some_and(|stated| version.newest(stated))
                        }
                        _ => false,
                    };
                    strings.add(name, newer);
                }
                if strings.is_empty() {
                    return None;
                }
                for name in strings.into_vec() {
                    push_new(&mut evidence, Evidence::RequiredVersion { name });
                }
            }
            Condition::RichHeader => {
                if facts.rich_header != Some(true) {
                    return None;
                }
                push_new(&mut evidence, Evidence::RichHeader);
            }
        }
    }
    if rule.version == Some(VersionSource::Linker) {
        if let Some(linker) = facts.linker_version {
            version.stated = Some(format!("{}.{}", linker.major, linker.minor));
            push_new(
                &mut evidence,
                Evidence::LinkerVersion {
                    major: linker.major,
                    minor: linker.minor,
                },
            );
        }
    }
    Some(Found {
        version: version.stated.filter(|_| !version.disputed),
        evidence,
    })
}

fn push_new(evidence: &mut Vec<Evidence>, item: Evidence) {
    if !evidence.contains(&item) {
        evidence.push(item);
    }
}

/// Whether `condition` holds, or `None` if the facts do not say.
fn holds(condition: &Condition, facts: &BinaryFacts<'_>) -> Option<bool> {
    match condition {
        Condition::SectionString(wanted) => Some(section_matches(wanted, facts).next().is_some()),
        Condition::RequiredVersion(wanted) => Some(
            facts
                .required_versions
                .iter()
                .any(|name| name.starts_with(&wanted.starts_with)),
        ),
        Condition::RichHeader => facts.rich_header,
    }
}

/// Whether `byte` can be part of a printable string.
pub(super) fn is_printable(byte: u8) -> bool {
    byte == b'\t' || (b' '..=b'~').contains(&byte)
}

/// The printable strings of the sections `wanted` names that it matches, each
/// with where the match starts.
fn section_matches<'a>(
    wanted: &'a SectionString,
    facts: &'a BinaryFacts<'_>,
) -> impl Iterator<Item = (&'a str, usize)> {
    facts
        .sections
        .iter()
        .filter(move |section| section.name == wanted.section)
        .flat_map(|section| section.bytes.split(|byte| !is_printable(*byte)))
        .filter(|run| !run.is_empty())
        // Printable runs are ASCII, so this does not fail.
        .filter_map(|run| std::str::from_utf8(run).ok())
        .filter_map(move |run| position(run, wanted).map(|at| (run, at)))
}

/// Where `run` matches `wanted`.
fn position(run: &str, wanted: &SectionString) -> Option<usize> {
    if let Some(equals) = &wanted.equals {
        return (run == equals).then_some(0);
    }
    let text = wanted.contains.as_deref()?;
    let Some(hex) = &wanted.followed_by else {
        return run.find(text);
    };
    occurrences(run, text).find(|at| {
        let rest = &run.as_bytes()[at + text.len()..];
        let is_hex = |byte: &u8| matches!(byte, b'0'..=b'9' | b'a'..=b'f');
        let digits = rest
            .iter()
            .take(hex.hex_digits + 1)
            .take_while(|byte| is_hex(byte))
            .count();
        digits == hex.hex_digits
            && hex
                .then
                .as_ref()
                .is_none_or(|then| rest[digits..].starts_with(then.as_bytes()))
    })
}

/// Every position of the non-empty ASCII `text` in `run`, including
/// overlapping ones, in time linear in both. Most runs need the first one
/// only, or have none; the others are read once more for all of theirs.
fn occurrences<'a>(run: &'a str, text: &'a str) -> impl Iterator<Item = usize> + 'a {
    let first = run.find(text);
    first
        .into_iter()
        .chain(first.into_iter().flat_map(move |first| {
            let from = first + 1;
            overlapping(&run.as_bytes()[from..], text.as_bytes()).map(move |at| from + at)
        }))
}

/// Knuth-Morris-Pratt: every position of the non-empty `needle` in `haystack`.
/// Searching anew after each position would cost the length of the needle for
/// every one of them.
fn overlapping<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    // For each prefix of the needle, the length of its longest proper prefix
    // that is also its suffix: what is still matched when it cannot grow.
    let mut border = vec![0; needle.len()];
    let mut length = 0;
    for index in 1..needle.len() {
        while length > 0 && needle[index] != needle[length] {
            length = border[length - 1];
        }
        length += usize::from(needle[index] == needle[length]);
        border[index] = length;
    }
    let mut matched = 0;
    haystack
        .iter()
        .enumerate()
        .filter_map(move |(index, byte)| {
            while matched > 0 && *byte != needle[matched] {
                matched = border[matched - 1];
            }
            matched += usize::from(*byte == needle[matched]);
            (matched == needle.len()).then(|| {
                matched = border[matched - 1];
                index + 1 - needle.len()
            })
        })
}

/// The first dotted number that directly follows `after` in `text`.
fn version_after<'a>(text: &'a str, after: &'a str) -> Option<&'a str> {
    occurrences(text, after).find_map(|at| dotted_number(&text[at + after.len()..]))
}

/// The number with at least one dot that `text` starts with. None if it is too
/// long: a part of it would be another version.
fn dotted_number(text: &str) -> Option<&str> {
    // Two bytes more than a version may have show that there is more of it.
    let head = &text.as_bytes()[..text.len().min(MAX_VERSION + 2)];
    let digits = |from: usize| {
        head[from..]
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count()
    };
    let mut end = digits(0);
    let mut dots = 0;
    while end > 0 && head.get(end) == Some(&b'.') {
        let more = digits(end + 1);
        if more == 0 {
            break;
        }
        end += 1 + more;
        dots += 1;
    }
    (dots > 0 && end <= MAX_VERSION).then(|| &text[..end])
}

/// Orders dotted numbers by the value of their parts, of any length.
fn parts(version: &str) -> Vec<(usize, &str)> {
    version
        .split('.')
        .map(|part| part.trim_start_matches('0'))
        .map(|part| (part.len(), part))
        .collect()
}

/// The version the matched strings state.
#[derive(Default)]
struct Version {
    stated: Option<String>,
    disputed: bool,
}

impl Version {
    /// Take a version that all strings must agree on; whether it is new.
    fn agree(&mut self, version: &str) -> bool {
        match &self.stated {
            None => self.stated = Some(version.to_owned()),
            Some(stated) if stated == version || self.disputed => return false,
            Some(_) => self.disputed = true,
        }
        true
    }

    /// Keep the higher of two versions; whether `version` is it.
    fn newest(&mut self, version: &str) -> bool {
        let newer = self
            .stated
            .as_deref()
            .is_none_or(|stated| parts(version) > parts(stated));
        if newer {
            self.stated = Some(version.to_owned());
        }
        newer
    }
}

/// The matched strings of one condition that are kept as evidence: those that
/// gave a version first, the latest of them foremost, then the first others.
#[derive(Default)]
struct Strings {
    versioned: Vec<String>,
    others: Vec<String>,
}

impl Strings {
    fn add(&mut self, text: &str, gave_version: bool) {
        if gave_version {
            self.versioned.insert(0, text.to_owned());
            self.versioned.truncate(MAX_EVIDENCE_STRINGS);
        } else if self.others.len() < MAX_EVIDENCE_STRINGS
            && !self.others.iter().any(|kept| kept == text)
        {
            self.others.push(text.to_owned());
        }
    }

    fn is_empty(&self) -> bool {
        self.versioned.is_empty() && self.others.is_empty()
    }

    fn into_vec(self) -> Vec<String> {
        let mut kept = self.versioned;
        for text in self.others {
            if !kept.contains(&text) {
                kept.push(text);
            }
        }
        kept.truncate(MAX_EVIDENCE_STRINGS);
        kept
    }
}

/// `run`, or the part of it around the match at `at` if it is too long.
fn excerpt(run: &str, at: usize) -> &str {
    if run.len() <= MAX_EVIDENCE_TEXT {
        return run;
    }
    let start = at
        .saturating_sub(EVIDENCE_LEAD)
        .min(run.len() - MAX_EVIDENCE_TEXT);
    &run[start..start + MAX_EVIDENCE_TEXT]
}

#[cfg(test)]
mod tests {
    use super::occurrences;

    /// Every string over `a` and `b` of up to `longest` bytes.
    fn strings(longest: u32) -> impl Iterator<Item = String> {
        (0..=longest).flat_map(|length| {
            (0..1_u32 << length).map(move |bits| {
                (0..length)
                    .map(|at| if bits >> at & 1 == 0 { 'a' } else { 'b' })
                    .collect()
            })
        })
    }

    #[test]
    fn occurrences_are_those_of_a_check_at_every_position() {
        for text in strings(5).filter(|text| !text.is_empty()) {
            for run in strings(10) {
                let wanted: Vec<usize> = (0..run.len())
                    .filter(|at| run[*at..].starts_with(&text))
                    .collect();
                let found: Vec<usize> = occurrences(&run, &text).collect();
                assert_eq!(found, wanted, "{text:?} in {run:?}");
            }
        }
    }
}
