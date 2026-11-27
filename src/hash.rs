//! File and import hashing.

use md5::{Digest, Md5};
use serde::Serialize;
use sha1::Sha1;
use sha2::Sha256;

use crate::pe::imports::ImportLibrary;
use crate::util::hex;

pub fn md5_hex(data: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

pub fn sha1_hex(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

#[derive(Debug, Clone, Serialize)]
pub struct Hashes {
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    /// MD5 of the bound import list, in the same format pefile uses.
    pub imphash: Option<String>,
    /// MD5 of the decoded Rich header; correlates builds across samples.
    pub rich_header_md5: Option<String>,
}

/// Compute the three file hashes in a single pass over the data.
pub fn file_hashes(data: &[u8]) -> Hashes {
    let mut md5 = Md5::new();
    let mut sha1 = Sha1::new();
    let mut sha256 = Sha256::new();
    md5.update(data);
    sha1.update(data);
    sha256.update(data);
    Hashes {
        md5: hex(&md5.finalize()),
        sha1: hex(&sha1.finalize()),
        sha256: hex(&sha256.finalize()),
        imphash: None,
        rich_header_md5: None,
    }
}

/// Compute the "imphash" fingerprint of an import table.
///
/// The format matches pefile: lowercased library name without its
/// extension, a dot, then the lowercased function name (or `ordN` for
/// imports by ordinal), joined by commas and hashed with MD5.
pub fn imphash(libraries: &[ImportLibrary]) -> Option<String> {
    let mut parts = Vec::new();
    for library in libraries {
        let name = library.name.to_ascii_lowercase();
        let base = name
            .strip_suffix(".dll")
            .or_else(|| name.strip_suffix(".ocx"))
            .or_else(|| name.strip_suffix(".sys"))
            .unwrap_or(&name);
        for function in &library.functions {
            match (&function.name, function.ordinal) {
                (Some(name), _) => parts.push(format!("{base}.{}", name.to_ascii_lowercase())),
                (None, Some(ordinal)) => parts.push(format!("{base}.ord{ordinal}")),
                (None, None) => {}
            }
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(md5_hex(parts.join(",").as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::imports::ImportedFunction;

    #[test]
    fn imphash_is_stable_and_lowercased() {
        let libraries = vec![ImportLibrary {
            name: "KERNEL32.dll".to_string(),
            functions: vec![
                ImportedFunction {
                    name: Some("ExitProcess".to_string()),
                    ordinal: None,
                },
                ImportedFunction {
                    name: None,
                    ordinal: Some(5),
                },
            ],
        }];
        let expected = md5_hex(b"kernel32.exitprocess,kernel32.ord5");
        assert_eq!(imphash(&libraries), Some(expected));
        assert_eq!(imphash(&[]), None);
    }
}
