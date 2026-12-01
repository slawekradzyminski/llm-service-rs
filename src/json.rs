//! JSON output and the identifier and date formats of the JDK.
//!
//! Bodies are plain compact `serde_json` output: consumers parse JSON, so Jackson's text layout
//! is not reproduced (`PORTING.md` section 9). Field order, value types and values still match.
//! Decimals keep their scale (`arbitrary_precision`), so money prints exactly as stored.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Serialize;

/// Serialises `value` as compact JSON.
#[must_use]
pub(crate) fn to_bytes<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
    // Serialising to memory fails only for maps with non-string keys, which no DTO has.
    serde_json::to_vec(value).expect("JSON serialisation of a response")
}

/// [`to_bytes`] as a string.
#[must_use]
pub(crate) fn to_string<T: Serialize + ?Sized>(value: &T) -> String {
    String::from_utf8(to_bytes(value)).expect("serde_json writes UTF-8")
}

/// `Instant` as Jackson writes it (`ISO_INSTANT`): the fraction in groups of three digits, none
/// for a whole second (`2026-11-29T18:29:32.637877Z`, `2026-11-29T18:29:32Z`).
#[must_use]
pub(crate) fn format_instant(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::AutoSi, true)
}

/// `java.util.Date` as Jackson writes it (Spring Boot's `/error` timestamp): always
/// milliseconds (`2026-11-29T22:23:27.000Z`).
#[must_use]
pub(crate) fn format_date(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;
    use serde_json::json;

    #[test]
    fn output_is_compact() {
        let health = json!({"groups": ["liveness", "readiness"], "status": "UP"});
        assert_eq!(
            to_string(&health),
            r#"{"groups":["liveness","readiness"],"status":"UP"}"#
        );
        assert_eq!(to_string(&json!({})), "{}");
        assert_eq!(to_string(&json!([])), "[]");
    }

    #[test]
    fn decimals_keep_their_scale() {
        let value: serde_json::Value = serde_json::from_str(r#"{"p":10.00,"z":0}"#).unwrap();
        assert_eq!(to_string(&value), r#"{"p":10.00,"z":0}"#);
    }

    #[derive(Serialize)]
    struct Score {
        score: f64,
    }

    #[test]
    fn doubles_keep_a_fraction() {
        assert_eq!(to_string(&Score { score: 3.0 }), r#"{"score":3.0}"#);
    }

    #[test]
    fn instants_and_dates_use_their_fraction_rules() {
        let instant: DateTime<Utc> = "2026-11-29T18:29:32.1Z".parse().unwrap();
        assert_eq!(format_instant(instant), "2026-11-29T18:29:32.100Z");
        assert_eq!(format_date(instant), "2026-11-29T18:29:32.100Z");
        let micros: DateTime<Utc> = "2026-11-29T18:29:32.000001Z".parse().unwrap();
        assert_eq!(format_instant(micros), "2026-11-29T18:29:32.000001Z");
        assert_eq!(format_date(micros), "2026-11-29T18:29:32.000Z");
    }
}
