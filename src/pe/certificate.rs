//! Authenticode certificate table parsing.
//!
//! This reports *presence* and fingerprints the certificates; it does not
//! verify signatures or trust chains. Verification needs a full PKCS#7 and
//! X.509 implementation with a trust store, which is deliberately out of
//! scope for a static triage tool.

use serde::Serialize;

use crate::hash::sha256_hex;

use super::Pe;

const DIRECTORY_SECURITY: usize = 4;

#[derive(Debug, Clone, Serialize, Default)]
pub struct SignatureInfo {
    pub present: bool,
    pub certificates: Vec<CertificateEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CertificateEntry {
    pub revision: u16,
    pub certificate_type: u16,
    pub length: u32,
    pub sha256: String,
}

/// The security directory's "RVA" is actually a file offset.
pub fn parse(pe: &Pe<'_>) -> SignatureInfo {
    let Some(directory) = pe.directory(DIRECTORY_SECURITY) else {
        return SignatureInfo::default();
    };

    let start = directory.virtual_address as usize;
    let end = start
        .saturating_add(directory.size as usize)
        .min(pe.data.len());
    let mut offset = start;
    let mut certificates = Vec::new();

    // WIN_CERTIFICATE: u32 length, u16 revision, u16 type, then the blob.
    // Entries are 8-byte aligned.
    while offset + 8 <= end {
        let Some(header) = pe.data.get(offset..offset + 8) else {
            break;
        };
        let length = u32::from_le_bytes(header[0..4].try_into().unwrap_or_default());
        let revision = u16::from_le_bytes([header[4], header[5]]);
        let certificate_type = u16::from_le_bytes([header[6], header[7]]);
        if length < 8 {
            break;
        }

        let payload_start = offset + 8;
        let payload_end = offset.saturating_add(length as usize).min(pe.data.len());
        certificates.push(CertificateEntry {
            revision,
            certificate_type,
            length,
            sha256: sha256_hex(&pe.data[payload_start..payload_end]),
        });

        // Advance to the next 8-byte boundary, always making progress.
        let advance = ((length as usize + 7) & !7).max(8);
        offset = offset.saturating_add(advance);
    }

    SignatureInfo {
        present: !certificates.is_empty(),
        certificates,
    }
}
