//! Error type shared by the whole crate.
//!
//! Every parser in `src/pe/` returns [`Result`] so that malformed or
//! truncated samples fail with a readable message instead of panicking.

use std::fmt;
use std::io;

pub type Result<T> = std::result::Result<T, PeError>;

#[derive(Debug)]
pub enum PeError {
    /// Reading the input file failed.
    Io(io::Error),
    /// The file is not a PE, or uses a feature we do not understand.
    Parse(String),
    /// A read went past the end of the buffer.
    Truncated {
        offset: usize,
        needed: usize,
        available: usize,
    },
    /// An RVA does not point inside the image on disk.
    RvaNotMapped(u32),
}

impl PeError {
    pub fn parse(message: impl Into<String>) -> Self {
        Self::Parse(message.into())
    }
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "i/o error: {err}"),
            Self::Parse(message) => write!(f, "parse error: {message}"),
            Self::Truncated {
                offset,
                needed,
                available,
            } => write!(
                f,
                "unexpected end of file at offset {offset:#x} (needed {needed} bytes, {available} available)"
            ),
            Self::RvaNotMapped(rva) => write!(f, "RVA {rva:#x} is not mapped to file data"),
        }
    }
}

impl std::error::Error for PeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for PeError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}
