//! Logging as the Java backend configures it: a console log in the profile's pattern
//! (`%d{HH:mm:ss.SSS}` under local and docker, `%d{yyyy-MM-dd HH:mm:ss}` otherwise) or as ECS
//! JSON (`LOGGING_STRUCTURED_FORMAT_CONSOLE=ecs`), and the file `logs/application.log` in the
//! base pattern. Both carry `[traceId,requestId]` from the current correlation scope; the ECS
//! lines carry `traceId`, `spanId` and `requestId` as top-level fields.
//!
//! Like `JwtAuthServiceApp.cleanupLogs`, the files left in `logs/` by the previous run are
//! deleted at start-up (the directory is created when missing).

use std::fmt;
use std::fmt::Write as _;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, MakeWriter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;

use crate::config::LoggingConfig;
use crate::correlation;

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            value.clone_into(&mut self.0);
        } else {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
}

fn level(event: &Event<'_>) -> &'static str {
    match *event.metadata().level() {
        tracing::Level::ERROR => "ERROR",
        tracing::Level::WARN => "WARN",
        tracing::Level::INFO => "INFO",
        tracing::Level::DEBUG => "DEBUG",
        tracing::Level::TRACE => "TRACE",
    }
}

fn thread() -> String {
    std::thread::current().name().unwrap_or("main").to_owned()
}

/// The chrono format of a logback `%d{...}` conversion (only the two patterns the profiles
/// use, plus logback's default ISO form).
#[must_use]
pub(crate) fn date_format(pattern: &str) -> &'static str {
    if pattern.starts_with("%d{HH:mm:ss.SSS}") {
        "%H:%M:%S%.3f"
    } else if pattern.starts_with("%d{yyyy-MM-dd HH:mm:ss}") {
        "%Y-%m-%d %H:%M:%S"
    } else {
        "%Y-%m-%d %H:%M:%S%.3f"
    }
}

/// One line in the pattern `%d [%thread] %-5level [%X{traceId:-},%X{requestId:-}] %logger - %msg`.
#[must_use]
pub(crate) fn plain_line(
    date: &str,
    thread: &str,
    level: &str,
    ids: Option<&correlation::Ids>,
    logger: &str,
    message: &str,
) -> String {
    let (trace_id, request_id) = ids.map_or(("", ""), |ids| {
        (ids.trace_id.as_str(), ids.request_id.as_str())
    });
    format!("{date} [{thread}] {level:<5} [{trace_id},{request_id}] {logger} - {message}")
}

/// One ECS line as Spring Boot's `EcsStructuredLogFormatter` writes it (no `service.name`:
/// `spring.application.name` is not set).
#[must_use]
pub(crate) fn ecs_line(
    timestamp: &str,
    thread: &str,
    level: &str,
    ids: Option<&correlation::Ids>,
    logger: &str,
    message: &str,
) -> String {
    let mut line = Map::new();
    line.insert("@timestamp".into(), Value::String(timestamp.to_owned()));
    line.insert("log".into(), json!({ "level": level, "logger": logger }));
    line.insert(
        "process".into(),
        json!({ "pid": std::process::id(), "thread": { "name": thread } }),
    );
    line.insert("service".into(), json!({ "node": {} }));
    line.insert("message".into(), Value::String(message.to_owned()));
    if let Some(ids) = ids {
        line.insert("traceId".into(), Value::String(ids.trace_id.clone()));
        line.insert("spanId".into(), Value::String(ids.span_id.clone()));
        line.insert("requestId".into(), Value::String(ids.request_id.clone()));
    }
    line.insert("ecs".into(), json!({ "version": "8.11" }));
    crate::json::to_string(&Value::Object(line))
}

/// The formats of the console and the file.
pub(crate) enum Format {
    Plain { date: &'static str },
    Ecs,
}

impl<S, N> FormatEvent<S, N> for Format
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        _ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let mut message = Message(String::new());
        event.record(&mut message);
        let ids = correlation::current_ids();
        let logger = event.metadata().target();
        let now = chrono::Utc::now();
        let line = match self {
            Format::Plain { date } => plain_line(
                &now.format(date).to_string(),
                &thread(),
                level(event),
                ids.as_ref(),
                logger,
                &message.0,
            ),
            Format::Ecs => ecs_line(
                &now.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                &thread(),
                level(event),
                ids.as_ref(),
                logger,
                &message.0,
            ),
        };
        writeln!(writer, "{line}")
    }
}

/// The log file, shared by all threads.
#[derive(Clone)]
struct FileWriter(Arc<Mutex<File>>);

struct FileGuard<'a>(std::sync::MutexGuard<'a, File>);

impl io::Write for FileGuard<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<'a> MakeWriter<'a> for FileWriter {
    type Writer = FileGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        FileGuard(
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }
}

/// `JwtAuthServiceApp.cleanupLogs`: deletes every file in the log directory, or creates it.
pub(crate) fn cleanup_logs(directory: &Path) {
    if directory.is_dir() {
        if let Ok(entries) = std::fs::read_dir(directory) {
            for entry in entries.flatten() {
                if let Err(error) = std::fs::remove_file(entry.path()) {
                    eprintln!("Failed to delete log file: {error}");
                }
            }
        }
    } else if let Err(error) = std::fs::create_dir_all(directory) {
        eprintln!("Error cleaning logs directory: {error}");
    }
}

/// Cleans the log directory and installs the console and file loggers. `RUST_LOG` overrides the
/// levels (default: `logging.level.root` for everything, `logging.level.com.awesome.testing`
/// for this crate).
/// Logs panics through `tracing` (one ERROR line with the location, like Java's stack trace of an
/// unhandled exception) instead of only on stderr.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "panic".to_owned());
        let location = info
            .location()
            .map_or_else(String::new, |at| format!("{}:{}", at.file(), at.line()));
        tracing::error!("Unhandled panic at {location}: {message}");
    }));
}

pub fn init(config: &LoggingConfig) {
    let file_path = Path::new(&config.file_name);
    if let Some(directory) = file_path.parent()
        && !directory.as_os_str().is_empty()
    {
        cleanup_logs(directory);
    }
    let levels = format!(
        "{},backend_rs={},sqlx=warn,opentelemetry=warn",
        config.root_level.to_ascii_lowercase(),
        config.app_level.to_ascii_lowercase()
    );
    // One global filter: an `EnvFilter` per layer made some events disappear from both outputs.
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&levels));
    let console = if config.structured_console.as_deref() == Some("ecs") {
        Format::Ecs
    } else {
        Format::Plain {
            date: date_format(&config.console_pattern),
        }
    };
    let console_layer = tracing_subscriber::fmt::layer().event_format(console);
    let file_layer = OpenOptions::new()
        .create(true)
        .append(true)
        .open(file_path)
        .ok()
        .map(|file| {
            tracing_subscriber::fmt::layer()
                .event_format(Format::Plain {
                    date: date_format(&config.file_pattern),
                })
                .with_ansi(false)
                .with_writer(FileWriter(Arc::new(Mutex::new(file))))
        });
    let _ = tracing_subscriber::registry()
        .with(filter)
        .with(console_layer)
        .with(file_layer)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> correlation::Ids {
        correlation::Ids {
            request_id: "ecs-probe-1".into(),
            trace_id: "1bfc9b7ffdecddd765d780aa9ad6d213".into(),
            span_id: "8f0ccd20dd09342b".into(),
            sampled: true,
        }
    }

    #[test]
    fn plain_lines_follow_the_logback_pattern() {
        assert_eq!(
            plain_line(
                "22:21:54.313",
                "main",
                "INFO",
                None,
                "backend_rs",
                "Started"
            ),
            "22:21:54.313 [main] INFO  [,] backend_rs - Started"
        );
        assert_eq!(
            plain_line("x", "t", "DEBUG", Some(&ids()), "l", "m"),
            "x [t] DEBUG [1bfc9b7ffdecddd765d780aa9ad6d213,ecs-probe-1] l - m"
        );
        assert_eq!(date_format("%d{HH:mm:ss.SSS} [%thread]"), "%H:%M:%S%.3f");
        assert_eq!(
            date_format("%d{yyyy-MM-dd HH:mm:ss} [%thread]"),
            "%Y-%m-%d %H:%M:%S"
        );
    }

    #[test]
    fn ecs_lines_follow_spring_boot() {
        let line = ecs_line(
            "2026-11-29T22:36:10.840820422Z",
            "http-nio-4001-exec-4",
            "INFO",
            Some(&ids()),
            "backend_rs",
            "a \"b\"",
        );
        let pid = std::process::id();
        assert_eq!(
            line,
            format!(
                "{{\"@timestamp\":\"2026-11-29T22:36:10.840820422Z\",\"log\":{{\"level\":\"INFO\",\"logger\":\"backend_rs\"}},\"process\":{{\"pid\":{pid},\"thread\":{{\"name\":\"http-nio-4001-exec-4\"}}}},\"service\":{{\"node\":{{}}}},\"message\":\"a \\\"b\\\"\",\"traceId\":\"1bfc9b7ffdecddd765d780aa9ad6d213\",\"spanId\":\"8f0ccd20dd09342b\",\"requestId\":\"ecs-probe-1\",\"ecs\":{{\"version\":\"8.11\"}}}}"
            )
        );
    }

    #[test]
    fn cleanup_removes_old_files_or_creates_the_directory() {
        let base = std::env::temp_dir().join(format!("backend-rs-logs-{}", uuid::Uuid::new_v4()));
        cleanup_logs(&base);
        assert!(base.is_dir());
        std::fs::write(base.join("application.log"), "old").unwrap();
        cleanup_logs(&base);
        assert_eq!(std::fs::read_dir(&base).unwrap().count(), 0);
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn unknown_date_patterns_fall_back_to_logbacks_iso_form() {
        assert_eq!(date_format(""), "%Y-%m-%d %H:%M:%S%.3f");
        assert_eq!(date_format("%d [%thread]"), "%Y-%m-%d %H:%M:%S%.3f");
        // Only a leading conversion counts.
        assert_eq!(
            date_format("[%thread] %d{HH:mm:ss.SSS}"),
            "%Y-%m-%d %H:%M:%S%.3f"
        );
    }

    #[test]
    fn levels_are_padded_to_five_and_messages_kept_verbatim() {
        assert_eq!(
            plain_line("d", "t", "WARN", None, "l", "line 1\nline 2"),
            "d [t] WARN  [,] l - line 1\nline 2"
        );
        assert_eq!(
            plain_line("d", "t", "ERROR", None, "l", ""),
            "d [t] ERROR [,] l - "
        );
    }

    #[test]
    fn ecs_lines_without_ids_have_no_id_fields_and_escape_text() {
        let line = ecs_line("ts", "main", "WARN", None, "l", "tab\tand \u{1F600}");
        let parsed: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed["message"], "tab\tand \u{1F600}");
        assert_eq!(parsed["log"]["level"], "WARN");
        assert!(parsed.get("traceId").is_none());
        assert!(parsed.get("requestId").is_none());
        assert!(line.ends_with(r#""ecs":{"version":"8.11"}}"#));
    }
}
