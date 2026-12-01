//! Settings lookup: an environment variable when it is set, otherwise the default of the last
//! active profile that has one (`profiles`), otherwise the caller's default.

use std::collections::HashMap;
use std::time::Duration;

use super::profiles;

/// A configuration problem that stops start-up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

pub type Result<T> = std::result::Result<T, ConfigError>;

/// The environment of one start: variables plus the property layers of the active profiles.
pub struct Properties {
    env: HashMap<String, String>,
    profiles: Vec<String>,
    layers: Vec<&'static [(&'static str, &'static str)]>,
}

/// The profiles named by `SPRING_PROFILES_INCLUDE` and `SPRING_PROFILES_ACTIVE`, included ones
/// first, without duplicates. A later profile's defaults win over an earlier one's.
#[must_use]
pub fn active_profiles<S: std::hash::BuildHasher>(env: &HashMap<String, String, S>) -> Vec<String> {
    let list = |name: &str| {
        env.get(name)
            .map_or_else(Vec::new, |value| split_list(value))
    };
    let mut profiles: Vec<String> = Vec::new();
    for profile in list("SPRING_PROFILES_INCLUDE")
        .into_iter()
        .chain(list("SPRING_PROFILES_ACTIVE"))
    {
        if !profiles.contains(&profile) {
            profiles.push(profile);
        }
    }
    profiles
}

/// Spring's comma-delimited list conversion: split on commas, trim, drop empty elements.
#[must_use]
pub fn split_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Properties {
    /// The properties for `env`, with the packaged profile files of the active profiles.
    #[must_use]
    pub fn new(env: HashMap<String, String>) -> Self {
        let profiles = active_profiles(&env);
        let mut layers = vec![profiles::BASE];
        for profile in &profiles {
            if let Some(layer) = profiles::layer(profile) {
                layers.push(layer);
            }
        }
        Properties {
            env,
            profiles,
            layers,
        }
    }

    /// The active profiles, in activation order.
    #[must_use]
    pub fn profiles(&self) -> &[String] {
        &self.profiles
    }

    /// Whether `profile` is active.
    #[must_use]
    pub fn has_profile(&self, profile: &str) -> bool {
        self.profiles.iter().any(|active| active == profile)
    }

    /// The raw value of a setting: the environment variable, then the last profile layer that
    /// sets it.
    pub fn get(&self, name: &str) -> Result<Option<String>> {
        if let Some(value) = self.env.get(name) {
            return Ok(Some(value.clone()));
        }
        Ok(self
            .layers
            .iter()
            .rev()
            .find_map(|layer| layer.iter().find(|(key, _)| *key == name))
            .map(|(_, value)| (*value).to_owned()))
    }

    /// A string property, or `default` when it is not set anywhere.
    pub fn string(&self, name: &str, default: &str) -> Result<String> {
        Ok(self.get(name)?.unwrap_or_else(|| default.to_owned()))
    }

    /// A string property that may be absent.
    pub fn optional(&self, name: &str) -> Result<Option<String>> {
        self.get(name)
    }

    pub fn boolean(&self, name: &str, default: bool) -> Result<bool> {
        match self.get(name)? {
            None => Ok(default),
            Some(text) if text.trim().is_empty() => Ok(default),
            Some(text) => parse_bool(&text).ok_or_else(|| bind_error(name, &text, "boolean")),
        }
    }

    pub fn int<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T> {
        match self.get(name)? {
            None => Ok(default),
            Some(text) => text
                .trim()
                .parse()
                .map_err(|_| bind_error(name, &text, std::any::type_name::<T>())),
        }
    }

    pub fn float(&self, name: &str, default: f64) -> Result<f64> {
        match self.get(name)? {
            None => Ok(default),
            Some(text) => text
                .trim()
                .parse()
                .map_err(|_| bind_error(name, &text, "double")),
        }
    }

    /// A `java.time.Duration` (ISO-8601 or Spring's simple form; bare numbers in `unit`).
    pub fn duration_in(&self, name: &str, default: &str, unit: Unit) -> Result<Duration> {
        let text = self.string(name, default)?;
        parse_duration(&text, unit).ok_or_else(|| bind_error(name, &text, "java.time.Duration"))
    }

    /// A duration whose bare numbers are milliseconds (Spring's default unit).
    pub fn duration(&self, name: &str, default: &str) -> Result<Duration> {
        self.duration_in(name, default, Unit::Millis)
    }

    /// A `DataSize` (`64KB`, `2MB`; bare numbers are bytes) in bytes.
    pub fn size(&self, name: &str, default: &str) -> Result<u64> {
        let text = self.string(name, default)?;
        parse_size(&text)
            .ok_or_else(|| bind_error(name, &text, "org.springframework.util.unit.DataSize"))
    }

    /// A comma-separated list.
    pub fn list(&self, name: &str, default: &str) -> Result<Vec<String>> {
        Ok(split_list(&self.string(name, default)?))
    }
}

fn bind_error(name: &str, text: &str, target: &str) -> ConfigError {
    ConfigError(format!("{name}={text}: not a valid {target}"))
}

/// Spring's boolean conversion: true/on/yes/1 and false/off/no/0, any case.
#[must_use]
pub fn parse_bool(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "true" | "on" | "yes" | "1" => Some(true),
        "false" | "off" | "no" | "0" => Some(false),
        _ => None,
    }
}

/// The unit of a bare number in a duration (`@DurationUnit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    Millis,
    Seconds,
}

/// Spring's `DurationStyle`: ISO-8601 (`PT5S`, `P1D`, `PT0.5S`) or the simple form (`10s`,
/// `500ms`, `2m`, `1h`, `1d`, `10us`, `10ns`); a bare number is in `unit`. Negative durations
/// are rejected (no property here accepts one).
#[must_use]
pub fn parse_duration(text: &str, unit: Unit) -> Option<Duration> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    let upper = text.to_ascii_uppercase();
    if upper.starts_with('P') || upper.starts_with("+P") {
        return parse_iso_duration(upper.trim_start_matches('+'));
    }
    let digits = text.strip_prefix('+').unwrap_or(text);
    let split = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let (number, suffix) = digits.split_at(split);
    let value: u64 = number.parse().ok()?;
    Some(match suffix.to_ascii_lowercase().as_str() {
        "" => match unit {
            Unit::Millis => Duration::from_millis(value),
            Unit::Seconds => Duration::from_secs(value),
        },
        "ms" => Duration::from_millis(value),
        "ns" => Duration::from_nanos(value),
        "us" => Duration::from_micros(value),
        "s" => Duration::from_secs(value),
        "m" => Duration::from_secs(value.checked_mul(60)?),
        "h" => Duration::from_secs(value.checked_mul(3600)?),
        "d" => Duration::from_secs(value.checked_mul(86_400)?),
        _ => return None,
    })
}

/// `java.time.Duration.parse`: `PnDTnHnMn.nS`, every part optional but at least one present.
fn parse_iso_duration(text: &str) -> Option<Duration> {
    let body = text.strip_prefix('P')?;
    let (days_part, time_part) = match body.split_once('T') {
        Some((days, time)) => (days, Some(time)),
        None => (body, None),
    };
    let mut nanos: u128 = 0;
    let mut any = false;
    if !days_part.is_empty() {
        let days: u128 = days_part.strip_suffix('D')?.parse().ok()?;
        nanos += days * 86_400 * 1_000_000_000;
        any = true;
    }
    if let Some(mut time) = time_part {
        if time.is_empty() {
            return None;
        }
        for (unit, factor) in [('H', 3_600u128), ('M', 60), ('S', 1)] {
            if let Some(position) = time.find(unit) {
                let value = &time[..position];
                nanos += parse_decimal_seconds(value, factor, unit == 'S')?;
                time = &time[position + 1..];
                any = true;
            }
        }
        if !time.is_empty() {
            return None;
        }
    }
    if !any {
        return None;
    }
    let secs = u64::try_from(nanos / 1_000_000_000).ok()?;
    let sub = u32::try_from(nanos % 1_000_000_000).ok()?;
    Some(Duration::new(secs, sub))
}

/// `value` (an integer, or with a fraction of up to 9 digits for seconds) times `factor`
/// seconds, in nanoseconds.
fn parse_decimal_seconds(value: &str, factor: u128, fraction_allowed: bool) -> Option<u128> {
    let (whole, fraction) = match value.split_once(['.', ',']) {
        Some((whole, fraction)) if fraction_allowed => (whole, fraction),
        Some(_) => return None,
        None => (value, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let whole: u128 = whole.parse().ok()?;
    let fraction_nanos: u128 = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<9}").parse().ok()?
    };
    Some(whole * factor * 1_000_000_000 + fraction_nanos)
}

/// Spring's `DataSize.parse`: `<number><unit>` with B, KB, MB, GB, TB (powers of 1024).
#[must_use]
pub fn parse_size(text: &str) -> Option<u64> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: u64 = number.parse().ok()?;
    let factor: u64 = match unit.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1 << 10,
        "MB" => 1 << 20,
        "GB" => 1 << 30,
        "TB" => 1 << 40,
        _ => return None,
    };
    value.checked_mul(factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn durations_follow_spring() {
        let ms = |text| parse_duration(text, Unit::Millis);
        assert_eq!(ms("PT5S"), Some(Duration::from_secs(5)));
        assert_eq!(ms("pt15s"), Some(Duration::from_secs(15)));
        assert_eq!(ms("PT0.5S"), Some(Duration::from_millis(500)));
        assert_eq!(ms("P1D"), Some(Duration::from_hours(24)));
        assert_eq!(ms("P30D"), Some(Duration::from_hours(720)));
        assert_eq!(ms("PT24H"), Some(Duration::from_hours(24)));
        assert_eq!(ms("P1DT1H30M"), Some(Duration::from_mins(1530)));
        assert_eq!(ms("5m"), Some(Duration::from_mins(5)));
        assert_eq!(ms("1h"), Some(Duration::from_hours(1)));
        assert_eq!(ms("30s"), Some(Duration::from_secs(30)));
        assert_eq!(ms("100"), Some(Duration::from_millis(100)));
        assert_eq!(
            parse_duration("30", Unit::Seconds),
            Some(Duration::from_secs(30))
        );
        assert_eq!(ms("10us"), Some(Duration::from_micros(10)));
        for bad in ["", "soon", "PT", "P", "5x", "-5s", "PT1.5M"] {
            assert_eq!(ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn sizes_follow_spring() {
        assert_eq!(parse_size("64KB"), Some(65_536));
        assert_eq!(parse_size("2MB"), Some(2_097_152));
        assert_eq!(parse_size("10"), Some(10));
        assert_eq!(parse_size("1kb"), Some(1024));
        assert_eq!(parse_size("1XB"), None);
    }

    #[test]
    fn later_profiles_win_and_environment_wins_over_files() {
        let props = Properties::new(env(&[("SPRING_PROFILES_ACTIVE", "local,docker")]));
        assert_eq!(props.profiles(), ["local", "docker"]);
        assert_eq!(
            props.get("OLLAMA_BASE_URL").unwrap(),
            Some("http://ollama:11434".into())
        );
        let props = Properties::new(env(&[
            ("SPRING_PROFILES_ACTIVE", "local,docker"),
            ("OLLAMA_BASE_URL", "http://a"),
        ]));
        assert_eq!(
            props.get("OLLAMA_BASE_URL").unwrap(),
            Some("http://a".into())
        );
        assert_eq!(
            props.get("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK").unwrap(),
            Some("TRACE".into())
        );
        assert!(
            Properties::new(env(&[]))
                .get("LOGGING_LEVEL_ORG_ZALANDO_LOGBOOK")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn included_profiles_come_before_active_ones() {
        let profiles = active_profiles(&env(&[
            ("SPRING_PROFILES_ACTIVE", "docker, server"),
            ("SPRING_PROFILES_INCLUDE", "graphql,grpc,docker"),
        ]));
        assert_eq!(profiles, ["graphql", "grpc", "docker", "server"]);
    }

    #[test]
    fn iso_durations_cover_fractions_and_reject_junk() {
        let ms = |text| parse_duration(text, Unit::Millis);
        assert_eq!(ms("+PT1S"), Some(Duration::from_secs(1)));
        assert_eq!(ms("PT1,25S"), Some(Duration::from_millis(1250)));
        assert_eq!(ms("PT0.000000001S"), Some(Duration::from_nanos(1)));
        assert_eq!(ms("PT1H1M1S"), Some(Duration::from_secs(3661)));
        assert_eq!(ms(" PT2M "), Some(Duration::from_mins(2)));
        for bad in [
            "PT0.0000000001S",
            "P1DT",
            "PT1S1H",
            "PTS",
            "PT.5S",
            "P1W",
            "PT1X",
            "P-1D",
            "PT1H2",
        ] {
            assert_eq!(ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn simple_durations_take_units_case_insensitively() {
        let ms = |text| parse_duration(text, Unit::Millis);
        assert_eq!(ms("+5s"), Some(Duration::from_secs(5)));
        assert_eq!(ms("5S"), Some(Duration::from_secs(5)));
        assert_eq!(ms("2d"), Some(Duration::from_hours(48)));
        assert_eq!(ms("250MS"), Some(Duration::from_millis(250)));
        assert_eq!(ms("7ns"), Some(Duration::from_nanos(7)));
        assert_eq!(ms("0"), Some(Duration::ZERO));
        assert_eq!(ms("1.5s"), None);
        assert_eq!(ms("5 s"), None);
        assert_eq!(ms("s"), None);
        let huge = format!("{}d", u64::MAX);
        assert_eq!(ms(&huge), None);
        assert_eq!(ms("99999999999999999999"), None);
    }

    #[test]
    fn sizes_take_spaces_bytes_and_refuse_overflow() {
        assert_eq!(parse_size(" 1 GB "), Some(1 << 30));
        assert_eq!(parse_size("3B"), Some(3));
        assert_eq!(parse_size("1TB"), Some(1 << 40));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("KB"), None);
        assert_eq!(parse_size("-1KB"), None);
        assert_eq!(parse_size("1.5MB"), None);
        assert_eq!(parse_size(&format!("{}TB", u64::MAX)), None);
    }

    #[test]
    fn booleans_take_springs_spellings() {
        for yes in ["true", "TRUE", " on ", "Yes", "1"] {
            assert_eq!(parse_bool(yes), Some(true), "{yes}");
        }
        for no in ["false", "Off", "NO", "0"] {
            assert_eq!(parse_bool(no), Some(false), "{no}");
        }
        for bad in ["", "2", "y", "enabled"] {
            assert_eq!(parse_bool(bad), None, "{bad}");
        }
    }

    #[test]
    fn lists_split_on_commas_and_drop_blanks() {
        assert_eq!(split_list(" a , ,b,"), ["a", "b"]);
        assert_eq!(split_list(""), Vec::<String>::new());
        assert_eq!(split_list("a b"), ["a b"]);
        assert_eq!(
            active_profiles(&env(&[
                ("SPRING_PROFILES_ACTIVE", "local, docker ,local"),
                ("SPRING_PROFILES_INCLUDE", "docker"),
            ])),
            ["docker", "local"]
        );
        assert_eq!(active_profiles(&env(&[])), Vec::<String>::new());
    }

    #[test]
    fn typed_getters_name_the_variable_and_target_type() {
        let props = Properties::new(env(&[
            ("FLAG", "maybe"),
            ("BLANK_FLAG", "  "),
            ("NUMBER", " 42 "),
            ("BAD_NUMBER", "4x"),
            ("RATIO", "0.25"),
            ("WAIT", "later"),
            ("SIZE", "lots"),
            ("NAMES", "a,b"),
        ]));
        assert_eq!(
            props.boolean("FLAG", false).unwrap_err().0,
            "FLAG=maybe: not a valid boolean"
        );
        assert!(props.boolean("BLANK_FLAG", true).unwrap());
        assert!(!props.boolean("MISSING", false).unwrap());
        assert_eq!(props.int::<i32>("NUMBER", 0).unwrap(), 42);
        assert_eq!(props.int::<u16>("MISSING", 7).unwrap(), 7);
        assert_eq!(
            props.int::<i32>("BAD_NUMBER", 0).unwrap_err().0,
            "BAD_NUMBER=4x: not a valid i32"
        );
        assert!((props.float("RATIO", 1.0).unwrap() - 0.25).abs() < f64::EPSILON);
        assert_eq!(
            props.float("FLAG", 1.0).unwrap_err().0,
            "FLAG=maybe: not a valid double"
        );
        assert_eq!(
            props.duration("WAIT", "1s").unwrap_err().0,
            "WAIT=later: not a valid java.time.Duration"
        );
        assert_eq!(
            props.duration("MISSING", "1s").unwrap(),
            Duration::from_secs(1)
        );
        assert_eq!(
            props.duration_in("MISSING", "3", Unit::Seconds).unwrap(),
            Duration::from_secs(3)
        );
        assert!(
            props
                .size("SIZE", "1KB")
                .unwrap_err()
                .0
                .ends_with("not a valid org.springframework.util.unit.DataSize")
        );
        assert_eq!(props.list("NAMES", "").unwrap(), ["a", "b"]);
        assert_eq!(props.optional("MISSING").unwrap(), None);
        assert_eq!(props.string("MISSING", "dflt").unwrap(), "dflt");
        assert!(!props.has_profile("local"));
    }

    #[test]
    fn an_empty_environment_value_is_still_set() {
        let props = Properties::new(env(&[
            ("SPRING_PROFILES_ACTIVE", "local"),
            ("OLLAMA_BASE_URL", ""),
        ]));
        assert_eq!(props.get("OLLAMA_BASE_URL").unwrap(), Some(String::new()));
    }
}
