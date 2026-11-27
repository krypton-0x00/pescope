//! `pescope` - static triage for Windows PE files.
//!
//! The crate is split into four layers:
//!
//! 1. [`pe`] - pure parsing of headers and data directories. Nothing here
//!    interprets the results; it only turns bytes into structs.
//! 2. [`analysis`] - string extraction and heuristic indicators.
//! 3. [`report`] - assembles everything into one serializable [`Report`].
//! 4. [`output`] - renders a report as text (JSON comes from serde).
//!
//! The binary in `src/main.rs` is a thin CLI around [`Report::build`].
//!
//! # Example
//!
//! ```no_run
//! use std::path::Path;
//! use pescope::{Report, ReportOptions};
//!
//! let data = std::fs::read("sample.exe")?;
//! let report = Report::build(Path::new("sample.exe"), &data, &ReportOptions::default())?;
//! for indicator in &report.indicators {
//!     println!("{:?}: {}", indicator.severity, indicator.title);
//! }
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod analysis;
pub mod error;
pub mod hash;
pub mod output;
pub mod pe;
pub mod report;
pub mod util;

pub use error::{PeError, Result};
pub use report::{Report, ReportOptions};
