//! csv-pii-scrub — offline CSV / TSV / JSONL PII scanner and scrubber, pure Rust.

pub mod cli;
pub mod csv;
pub mod detect;
pub mod files;
pub mod json;
pub mod mask;
pub mod report;
pub mod rules;
pub mod sha256;

/// Crate version (kept in sync with `Cargo.toml`).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// CLI / report tool name.
pub const TOOL_NAME: &str = "csv-pii-scrub";
