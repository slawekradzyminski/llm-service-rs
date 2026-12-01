//! Bean Validation as the Java DTOs use it: the constraint checks (Hibernate Validator's
//! semantics and default messages, plus the backend's own `VisibleText`, `MinLengthUnlessBlank`
//! and `MaxUtf8Bytes`) and `ValidationMessages.byField`, which turns the violations into the
//! one-message-per-field 400 body.
//!
//! Lengths are Java `String.length()`: UTF-16 code units.
//!
//! ```ignore
//! let mut v = Violations::new();
//! v.field("username", dto.username.as_deref())
//!     .not_null("Username is required")
//!     .size_min(4, "Minimum username length: 4 characters");
//! v.finish()?;
//! ```

use unicode_general_category::{GeneralCategory, get_general_category};

use crate::error::ApiError;

/// One failed constraint: the field (or object) name, the constraint's simple annotation name and
/// the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Violation {
    pub field: String,
    pub code: &'static str,
    pub message: String,
}

/// `ValidationMessages.rank`: required first, then format, then length or range.
fn rank(code: &str) -> u8 {
    match code {
        "NotNull" | "NotBlank" | "NotEmpty" | "VisibleText" => 0,
        "Size"
        | "Length"
        | "MinLengthUnlessBlank"
        | "Min"
        | "Max"
        | "DecimalMin"
        | "DecimalMax"
        | "Digits"
        | "Positive"
        | "PositiveOrZero"
        | "Negative"
        | "NegativeOrZero"
        | "MaxUtf8Bytes" => 2,
        _ => 1,
    }
}

/// `ValidationMessages.byField`: sorted by rank, then by message (`String.compareTo`, UTF-16
/// order); the first message per field wins and the map keeps that order.
#[must_use]
pub(crate) fn by_field(mut violations: Vec<Violation>) -> Vec<(String, String)> {
    violations.sort_by(|a, b| {
        rank(a.code)
            .cmp(&rank(b.code))
            .then_with(|| a.message.encode_utf16().cmp(b.message.encode_utf16()))
    });
    let mut out: Vec<(String, String)> = Vec::new();
    for violation in violations {
        if !out.iter().any(|(field, _)| *field == violation.field) {
            out.push((violation.field, violation.message));
        }
    }
    out
}

/// The violations of one request body.
#[derive(Debug, Default)]
pub(crate) struct Violations {
    list: Vec<Violation>,
}

impl Violations {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The checks of one string field.
    pub(crate) fn field<'a>(&'a mut self, name: &'a str, value: Option<&'a str>) -> Field<'a> {
        Field {
            violations: self,
            name,
            value,
        }
    }

    /// Records a violation directly (object-level checks, non-string fields).
    pub(crate) fn add(&mut self, field: &str, code: &'static str, message: &str) {
        self.list.push(Violation {
            field: field.to_owned(),
            code,
            message: message.to_owned(),
        });
    }

    /// `Ok` without violations, else the 400 validation body.
    pub(crate) fn finish(self) -> Result<(), ApiError> {
        if self.list.is_empty() {
            Ok(())
        } else {
            Err(ApiError::Validation(by_field(self.list)))
        }
    }
}

/// The constraint checks of one string field, each null-tolerant except the `Not*` ones.
pub(crate) struct Field<'a> {
    violations: &'a mut Violations,
    name: &'a str,
    value: Option<&'a str>,
}

impl Field<'_> {
    fn check(&mut self, ok: bool, code: &'static str, message: &str) -> &mut Self {
        if !ok {
            self.violations.add(self.name, code, message);
        }
        self
    }

    /// `@NotBlank`: not null and something left after `String.trim()`.
    pub(crate) fn not_blank(&mut self, message: &str) -> &mut Self {
        let ok = self.value.is_some_and(|v| !java_trim(v).is_empty());
        self.check(ok, "NotBlank", message)
    }
}

/// `String.trim()`: strips code points up to U+0020 at both ends.
#[must_use]
pub(crate) fn java_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c <= ' ')
}

/// `Character.isWhitespace`.
#[must_use]
pub(crate) fn java_is_whitespace(c: char) -> bool {
    match c {
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | '\u{001C}'..='\u{001F}' => true,
        '\u{00A0}' | '\u{2007}' | '\u{202F}' => false,
        _ => matches!(
            get_general_category(c),
            GeneralCategory::SpaceSeparator
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
        ),
    }
}

/// `String.isBlank()`.
#[must_use]
pub(crate) fn java_is_blank(text: &str) -> bool {
    text.chars().all(java_is_whitespace)
}

/// `StringUtils.hasText`: at least one non-whitespace character.
#[must_use]
pub(crate) fn has_text(text: &str) -> bool {
    !java_is_blank(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn by_field_keeps_the_first_message_per_field_after_sorting() {
        let violation = |field: &str, code: &'static str, message: &str| Violation {
            field: field.into(),
            code,
            message: message.into(),
        };
        let map = by_field(vec![
            violation("a", "Size", "a size"),
            violation("b", "Pattern", "b pattern"),
            violation("a", "NotBlank", "a blank"),
            violation("c", "Max", "B max"),
            violation("c", "Min", "A min"),
        ]);
        assert_eq!(
            map,
            [
                ("a".to_owned(), "a blank".to_owned()),
                ("b".to_owned(), "b pattern".to_owned()),
                ("c".to_owned(), "A min".to_owned()),
            ]
        );
        assert_eq!(by_field(Vec::new()), Vec::new());
        assert!(Violations::new().finish().is_ok());
    }

    #[test]
    fn messages_compare_in_utf16_order() {
        // U+1F600 is the surrogate pair D83D DE00, which sorts before U+FF5E in UTF-16.
        let map = by_field(vec![
            Violation {
                field: "f".into(),
                code: "Pattern",
                message: "\u{FF5E}".into(),
            },
            Violation {
                field: "f".into(),
                code: "Pattern",
                message: "😀".into(),
            },
        ]);
        assert_eq!(map[0].1, "😀");
    }
}
