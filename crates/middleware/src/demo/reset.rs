use std::env;

pub const DEMO_MODE_VAR: &str = "DEMO_MODE";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("demo-reset refused: {DEMO_MODE_VAR} is not set to true")]
pub struct DemoResetError;

#[must_use]
pub fn demo_mode_enabled() -> bool {
    parse_flag(env::var(DEMO_MODE_VAR).ok().as_deref())
}

pub fn demo_reset_allowed() -> Result<(), DemoResetError> {
    if demo_mode_enabled() {
        Ok(())
    } else {
        Err(DemoResetError)
    }
}

pub(crate) fn parse_flag(value: Option<&str>) -> bool {
    value.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_true_variants_enable() {
        assert!(parse_flag(Some("true")));
        assert!(parse_flag(Some("TRUE")));
        assert!(parse_flag(Some(" true ")));
    }

    #[test]
    fn flag_unset_or_other_values_disable() {
        assert!(!parse_flag(None));
        assert!(!parse_flag(Some("")));
        assert!(!parse_flag(Some("false")));
        assert!(!parse_flag(Some("1")));
        assert!(!parse_flag(Some("yes")));
        assert!(!parse_flag(Some("truee")));
    }
}
