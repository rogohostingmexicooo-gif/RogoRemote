
pub(crate) const LOCAL_OPTION: &str = "rogoremote-display-name";

pub(crate) fn validate(raw: &str) -> Option<String> {
    if raw.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200e}'
                    | '\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2066}'..='\u{2069}'
            )
    }) {
        return None;
    }

    let name = raw.trim();

    if name.is_empty() || name.chars().count() > 64 {
        return None;
    }

    Some(name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_original_case() {
        let name = "RogoHosting";
        assert_eq!(validate(name).as_deref(), Some(name));
    }

    #[test]
    fn accepts_unicode() {
        let name = "RogoHosting — Soporte Técnico";
        assert_eq!(validate(name).as_deref(), Some(name));
    }

    #[test]
    fn trims_outer_spaces() {
        assert_eq!(
            validate("  RogoHosting  ").as_deref(),
            Some("RogoHosting")
        );
    }

    #[test]
    fn empty_uses_automatic_name() {
        assert!(validate("").is_none());
        assert!(validate("   ").is_none());
    }

    #[test]
    fn enforces_length() {
        assert!(validate(&"a".repeat(64)).is_some());
        assert!(validate(&"a".repeat(65)).is_none());
    }

    #[test]
    fn rejects_control_characters() {
        assert!(validate("Name\nOther").is_none());
        assert!(validate("Name\tOther").is_none());
        assert!(validate("Name\u{0000}").is_none());
    }

    #[test]
    fn rejects_direction_overrides() {
        assert!(validate("Name\u{202e}").is_none());
        assert!(validate("Name\u{2067}").is_none());
    }
}
