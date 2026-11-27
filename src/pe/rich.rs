//! Rich header parsing.
//!
//! The Rich header is an undocumented, XOR-obfuscated structure written by
//! Microsoft's linker between the DOS stub and the PE header. Its hash is
//! a strong build fingerprint (useful for clustering samples), and the
//! entries reveal which toolchain and build numbers produced the binary.

use serde::Serialize;

use crate::hash::md5_hex;

const DANS_MAGIC: u32 = 0x536e_6144; // "DanS"
const RICH_MAGIC: &[u8; 4] = b"Rich";

#[derive(Debug, Clone, Serialize)]
pub struct RichEntry {
    pub comp_id: u32,
    pub product_id: u16,
    pub build_id: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct RichHeader {
    /// MD5 of the decoded header, matching the value used by pefile and
    /// most malware databases.
    pub md5: String,
    pub entries: Vec<RichEntry>,
}

/// Locate and decode the Rich header. Returns `None` when absent, which
/// is normal for binaries built by other toolchains.
pub fn parse(data: &[u8], pe_offset: usize) -> Option<RichHeader> {
    // The structure lives in the DOS stub, never past the NT headers.
    let region = data.get(..pe_offset.min(data.len()))?;
    let rich_offset = region.windows(4).rposition(|window| window == RICH_MAGIC)?;
    let key_bytes = data.get(rich_offset + 4..rich_offset + 8)?;
    let key = u32::from_le_bytes(key_bytes.try_into().ok()?);

    // Walk backwards to the encoded "DanS" marker that starts the header.
    let mut dans_offset = None;
    let mut position = rich_offset.checked_sub(4)?;
    loop {
        if position < 0x40 {
            break;
        }
        let bytes = data.get(position..position + 4)?;
        let value = u32::from_le_bytes(bytes.try_into().ok()?);
        if value ^ key == DANS_MAGIC {
            dans_offset = Some(position);
            break;
        }
        if position < 4 {
            break;
        }
        position -= 4;
    }
    let dans_offset = dans_offset?;

    // Rebuild the plaintext header. The first 16 bytes are the DanS
    // marker plus three padding dwords; entries follow as (id, count).
    let mut decoded = Vec::with_capacity(rich_offset - dans_offset);
    for offset in (dans_offset..rich_offset).step_by(4) {
        let bytes = data.get(offset..offset + 4)?;
        let value = u32::from_le_bytes(bytes.try_into().ok()?);
        decoded.extend_from_slice(&(value ^ key).to_le_bytes());
    }

    let entries = decoded
        .get(16..)
        .unwrap_or_default()
        .chunks_exact(8)
        .map(|chunk| {
            let comp_id = u32::from_le_bytes(chunk[0..4].try_into().unwrap_or_default());
            let count = u32::from_le_bytes(chunk[4..8].try_into().unwrap_or_default());
            RichEntry {
                comp_id,
                product_id: (comp_id >> 16) as u16,
                build_id: (comp_id & 0xffff) as u16,
                count,
            }
        })
        .collect();

    Some(RichHeader {
        md5: md5_hex(&decoded),
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_a_synthetic_rich_header() {
        let key = 0x1234_5678u32;
        let mut data = vec![0u8; 0x80];
        data[0..2].copy_from_slice(b"MZ");

        let encode = |value: u32| (value ^ key).to_le_bytes();
        data[0x40..0x44].copy_from_slice(&encode(DANS_MAGIC));
        // Entry: product 261 (VS 2019), build 29806, used 3 times.
        let comp_id = (261u32 << 16) | 29806;
        data[0x50..0x54].copy_from_slice(&encode(comp_id));
        data[0x54..0x58].copy_from_slice(&encode(3));
        data[0x58..0x5c].copy_from_slice(b"Rich");
        data[0x5c..0x60].copy_from_slice(&key.to_le_bytes());

        let rich = parse(&data, 0x80).expect("rich header");
        assert_eq!(rich.entries.len(), 1);
        assert_eq!(rich.entries[0].product_id, 261);
        assert_eq!(rich.entries[0].build_id, 29806);
        assert_eq!(rich.entries[0].count, 3);
        assert_eq!(rich.md5.len(), 32);
    }

    #[test]
    fn absent_rich_header_is_not_an_error() {
        assert!(parse(b"MZ\x90\x00", 4).is_none());
    }
}
