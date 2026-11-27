//! Appended-data ("overlay") detection.
//!
//! Anything after the last section is not part of the mapped image. It is
//! often an installer payload, a signature, or data a packer appends.

use serde::Serialize;

use crate::hash::md5_hex;
use crate::util::{entropy, round3};

use super::Pe;

#[derive(Debug, Clone, Serialize)]
pub struct Overlay {
    /// File offset where the overlay starts.
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub md5: String,
}

pub fn parse(pe: &Pe<'_>) -> Option<Overlay> {
    let mut end = 0usize;
    for section in &pe.sections {
        let section_end = (section.raw_pointer as usize).saturating_add(section.raw_size as usize);
        end = end.max(section_end);
    }

    // The certificate table is not covered by any section; do not report
    // a valid Authenticode signature as overlay data.
    if let Some(certificates) = pe.directory(4) {
        let certificate_end =
            (certificates.virtual_address as usize).saturating_add(certificates.size as usize);
        end = end.max(certificate_end);
    }

    if end == 0 || end >= pe.data.len() {
        return None;
    }
    let bytes = &pe.data[end..];
    Some(Overlay {
        offset: end as u64,
        size: bytes.len() as u64,
        entropy: round3(entropy(bytes)),
        md5: md5_hex(bytes),
    })
}
