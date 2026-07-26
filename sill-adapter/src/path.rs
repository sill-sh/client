//! Slot paths — the restricted address grammar used to point at one position in a JSON
//! document.
//!
//! This is deliberately **not** JSONPath. A partial JSONPath implementation is the worst
//! outcome available here: an adapter author writes a filter or a wildcard, it parses,
//! and it silently matches nothing — so a credential that was supposed to be redacted is
//! returned to the agent while the adapter appears configured. A small grammar that
//! rejects everything it does not fully implement cannot fail that way.
//!
//! ```text
//! path    := "$" segment+
//! segment := "." name | "[" index "]"
//! name    := one or more characters other than '.' '[' ']'
//! index   := decimal digits
//! ```
//!
//! `$.data.token`, `$.items[0].secret` are valid. `$..token`, `$.items[*]`,
//! `$.items[?(@.x)]` are errors, not silent no-ops.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SlotPathError {
    #[error("path must start with `$`")]
    MissingRoot,

    #[error("path must address at least one field, e.g. `$.token`")]
    Empty,

    #[error("empty field name — `..` and a trailing `.` are not valid")]
    EmptyName,

    #[error("unterminated `[` — expected a decimal index like `[0]`")]
    UnterminatedIndex,

    #[error("`[{0}]` is not a decimal index; wildcards and filters are not supported")]
    NonNumericIndex(String),

    #[error("unexpected `{0}` — expected `.` or `[`")]
    UnexpectedChar(char),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotSegment {
    Field(String),
    Index(usize),
}

/// A parsed path to one position in a JSON document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotPath {
    segments: Vec<SlotSegment>,
    source: String,
}

impl SlotPath {
    pub fn parse(input: &str) -> Result<Self, SlotPathError> {
        let mut chars = input.chars().peekable();
        if chars.next() != Some('$') {
            return Err(SlotPathError::MissingRoot);
        }

        let mut segments = Vec::new();
        while let Some(&c) = chars.peek() {
            match c {
                '.' => {
                    chars.next();
                    let mut name = String::new();
                    while let Some(&c) = chars.peek() {
                        if c == '.' || c == '[' {
                            break;
                        }
                        name.push(c);
                        chars.next();
                    }
                    if name.is_empty() {
                        return Err(SlotPathError::EmptyName);
                    }
                    segments.push(SlotSegment::Field(name));
                }
                '[' => {
                    chars.next();
                    let mut raw = String::new();
                    let mut closed = false;
                    for c in chars.by_ref() {
                        if c == ']' {
                            closed = true;
                            break;
                        }
                        raw.push(c);
                    }
                    if !closed {
                        return Err(SlotPathError::UnterminatedIndex);
                    }
                    let index = raw
                        .parse::<usize>()
                        .map_err(|_| SlotPathError::NonNumericIndex(raw))?;
                    segments.push(SlotSegment::Index(index));
                }
                other => return Err(SlotPathError::UnexpectedChar(other)),
            }
        }

        if segments.is_empty() {
            return Err(SlotPathError::Empty);
        }
        Ok(Self {
            segments,
            source: input.to_string(),
        })
    }

    pub fn segments(&self) -> &[SlotSegment] {
        &self.segments
    }

    pub fn as_str(&self) -> &str {
        &self.source
    }
}

impl fmt::Display for SlotPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_field_and_index_segments() {
        let path = SlotPath::parse("$.items[0].secret").unwrap();
        assert_eq!(
            path.segments(),
            &[
                SlotSegment::Field("items".into()),
                SlotSegment::Index(0),
                SlotSegment::Field("secret".into()),
            ]
        );
        assert_eq!(path.as_str(), "$.items[0].secret");
    }

    #[test]
    fn parses_the_documented_example() {
        assert_eq!(
            SlotPath::parse("$.data.token").unwrap().segments(),
            &[
                SlotSegment::Field("data".into()),
                SlotSegment::Field("token".into())
            ]
        );
    }

    /// Each of these is valid JSONPath that this grammar does not implement. They must be
    /// errors: parsing them and matching nothing would silently disable redaction.
    #[test]
    fn rejects_jsonpath_syntax_it_does_not_implement() {
        for input in ["$..token", "$.items[*]", "$.items[?(@.x)]", "$.a[-1]"] {
            assert!(
                SlotPath::parse(input).is_err(),
                "{input} parsed but is not supported"
            );
        }
    }

    #[test]
    fn rejects_structurally_broken_paths() {
        assert_eq!(
            SlotPath::parse("data.token"),
            Err(SlotPathError::MissingRoot)
        );
        assert_eq!(SlotPath::parse("$"), Err(SlotPathError::Empty));
        assert_eq!(SlotPath::parse("$.a."), Err(SlotPathError::EmptyName));
        assert_eq!(SlotPath::parse("$..a"), Err(SlotPathError::EmptyName));
        assert_eq!(
            SlotPath::parse("$.a[0"),
            Err(SlotPathError::UnterminatedIndex)
        );
        assert_eq!(
            SlotPath::parse("$a"),
            Err(SlotPathError::UnexpectedChar('a'))
        );
    }

    #[test]
    fn field_names_may_contain_characters_that_need_no_escaping() {
        let path = SlotPath::parse("$.access-token").unwrap();
        assert_eq!(
            path.segments(),
            &[SlotSegment::Field("access-token".into())]
        );
    }
}
