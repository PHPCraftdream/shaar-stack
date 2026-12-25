//! Pure core limits and validated values shared by the messenger application.

pub mod contacts;
pub mod state;

#[cfg(test)]
mod model_tests;

use std::fmt;

pub mod proto;
pub mod rotation;
pub mod share;

/// Shortest allowed display name, counted in characters after trimming.
pub const DISPLAY_NAME_MIN: usize = 1;
/// Longest allowed display name, counted in characters after trimming.
pub const DISPLAY_NAME_MAX: usize = 64;

/// A language of the page that the user can choose.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    En,
    Ru,
    He,
}

impl Language {
    /// Parse the code of the page: `en`, `ru` or `he`.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" => Some(Self::En),
            "ru" => Some(Self::Ru),
            "he" => Some(Self::He),
            _ => None,
        }
    }
}

/// A trimmed, display-safe peer name.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DisplayName(String);

/// Why a display name was rejected. The rejected input is never stored or echoed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DisplayNameError {
    /// The trimmed candidate is shorter than [`DISPLAY_NAME_MIN`].
    Empty,
    /// The trimmed candidate is longer than [`DISPLAY_NAME_MAX`].
    TooLong,
    /// The candidate contains a control character.
    Control,
    /// The candidate contains a bidi override or isolate character.
    BidiControl,
}

impl DisplayName {
    /// Trim and validate a peer display name.
    pub fn new(candidate: &str) -> Result<Self, DisplayNameError> {
        let trimmed = candidate.trim();
        let length = trimmed.chars().count();
        if length < DISPLAY_NAME_MIN {
            return Err(DisplayNameError::Empty);
        }
        if length > DISPLAY_NAME_MAX {
            return Err(DisplayNameError::TooLong);
        }
        for character in trimmed.chars() {
            if character.is_control() {
                return Err(DisplayNameError::Control);
            }
            if is_bidi_control(character) {
                return Err(DisplayNameError::BidiControl);
            }
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// The validated name text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Display for DisplayNameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Empty => "display name is empty after trimming",
            Self::TooLong => "display name exceeds the 64-character limit",
            Self::Control => "display name contains a control character",
            Self::BidiControl => "display name contains a bidirectional control character",
        })
    }
}

impl std::error::Error for DisplayNameError {}

fn is_bidi_control(character: char) -> bool {
    matches!(character, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_reviewed_limits() {
        assert_eq!(DISPLAY_NAME_MIN, 1);
        assert_eq!(DISPLAY_NAME_MAX, 64);
    }

    #[test]
    fn accepts_ascii_and_trims_surrounding_whitespace() {
        let name = DisplayName::new("  Ada  ").unwrap();
        assert_eq!(name.as_str(), "Ada");
        assert_eq!(name.to_string(), "Ada");
        assert_eq!(name, DisplayName::new("Ada").unwrap());
    }

    #[test]
    fn accepts_russian_hebrew_and_emoji() {
        for candidate in ["Ирина", "דנה", "Ada 🚀", "Олег 🧑‍💻"] {
            assert!(DisplayName::new(candidate).is_ok(), "{candidate:?}");
        }
    }

    #[test]
    fn enforces_one_to_sixty_four_characters() {
        assert!(DisplayName::new("A").is_ok());
        assert!(DisplayName::new(&"я".repeat(64)).is_ok());
        assert!(DisplayName::new(&"🚀".repeat(64)).is_ok());
        assert_eq!(
            DisplayName::new(&"a".repeat(65)).unwrap_err(),
            DisplayNameError::TooLong
        );
        assert_eq!(
            DisplayName::new(&"🚀".repeat(65)).unwrap_err(),
            DisplayNameError::TooLong
        );
        for empty in ["", "   ", "\t\n", "\u{00A0}"] {
            assert_eq!(
                DisplayName::new(empty).unwrap_err(),
                DisplayNameError::Empty
            );
        }
    }

    #[test]
    fn rejects_control_characters() {
        for candidate in [
            "a\u{0}b",
            "line\nbreak",
            "tab\there",
            "bell\u{7}",
            "del\u{7f}",
            "c\u{85}d",
        ] {
            assert_eq!(
                DisplayName::new(candidate).unwrap_err(),
                DisplayNameError::Control
            );
        }
    }

    #[test]
    fn rejects_bidi_overrides_and_isolates_without_echoing_input() {
        for marker in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}',
        ] {
            let candidate = format!("Ada{marker}name");
            let error = DisplayName::new(&candidate).unwrap_err();
            assert_eq!(error, DisplayNameError::BidiControl);
            let text = error.to_string();
            assert_eq!(
                text,
                "display name contains a bidirectional control character"
            );
            assert!(!text.contains("Ada"));
            let _: &dyn std::error::Error = &error;
        }
    }

    #[test]
    fn error_messages_do_not_echo_rejected_input() {
        let long = "z".repeat(65);
        let error = DisplayName::new(&long).unwrap_err();
        assert_eq!(error, DisplayNameError::TooLong);
        assert!(!error.to_string().contains(&long));
        assert_eq!(
            DisplayNameError::Empty.to_string(),
            "display name is empty after trimming"
        );
        assert_eq!(
            DisplayNameError::Control.to_string(),
            "display name contains a control character"
        );
    }
}
