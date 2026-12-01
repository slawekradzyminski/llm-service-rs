//! Path variables and query parameters as Spring MVC binds them (`@PathVariable`,
//! `@RequestParam`): Tomcat's query decoding, Spring's conversions (`NumberUtils.parseNumber`,
//! `StringToBooleanConverter`, `StringToEnumConverterFactory`) and the 400 bodies of
//! `ArgumentMismatchMessages` for a value that does not convert.

/// Whether an argument error is a conversion failure of a path or query argument
/// (`whole_number`, `unknown_constant`, the boolean message), which Spring raises while it
/// resolves arguments, before the body binder runs.
#[must_use]
pub(crate) fn is_conversion_error(message: &str) -> bool {
    (message.starts_with("Invalid ")
        && (message.ends_with("': must be a whole number")
            || message.ends_with("': must be true or false")))
        || (message.starts_with("Unknown ") && message.contains("'. Allowed values: "))
}
