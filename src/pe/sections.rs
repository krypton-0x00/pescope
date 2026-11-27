//! Section table parsing and section-level metadata.

use serde::Serialize;

use crate::error::Result;
use crate::hash::{md5_hex, sha256_hex};
use crate::util::{entropy, round3};

use super::reader::Reader;

/// A single entry of the section table, enriched with the statistics an
/// analyst cares about (entropy and hashes of the raw bytes).
#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_pointer: u32,
    pub raw_size: u32,
    /// Shannon entropy of the raw section data (0.0 - 8.0).
    pub entropy: f64,
    pub md5: String,
    pub sha256: String,
    pub characteristics: u32,
    pub flags: Vec<&'static str>,
}

impl Section {
    fn parse(reader: &Reader<'_>, offset: usize) -> Result<Self> {
        let name_raw = reader.bytes(offset, 8)?;
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_raw[..name_end])
            .trim_end()
            .to_string();

        let virtual_size = reader.u32(offset + 8)?;
        let virtual_address = reader.u32(offset + 12)?;
        let raw_size = reader.u32(offset + 16)?;
        let raw_pointer = reader.u32(offset + 20)?;
        let characteristics = reader.u32(offset + 36)?;

        // Malformed samples sometimes claim more raw data than exists.
        // Hash what is actually on disk instead of failing the whole parse.
        let data = raw_section_bytes(reader.data(), raw_pointer, raw_size);

        Ok(Self {
            name,
            virtual_address,
            virtual_size,
            raw_pointer,
            raw_size,
            entropy: round3(entropy(data)),
            md5: md5_hex(data),
            sha256: sha256_hex(data),
            characteristics,
            flags: decode_characteristics(characteristics),
        })
    }

    /// Size of the section in memory, preferring the virtual size but
    /// falling back to the raw size for object files where it is zero.
    pub fn memory_size(&self) -> u64 {
        u64::from(self.virtual_size.max(self.raw_size))
    }

    pub fn has_flag(&self, flag: &str) -> bool {
        self.flags.contains(&flag)
    }
}

pub fn parse_all(reader: &Reader<'_>, table_offset: usize, count: u16) -> Result<Vec<Section>> {
    let mut sections = Vec::with_capacity(count.min(96) as usize);
    for index in 0..count as usize {
        sections.push(Section::parse(reader, table_offset + index * 40)?);
    }
    Ok(sections)
}

/// Return the bytes a section points at, clamped to the file size.
pub fn raw_section_bytes(data: &[u8], raw_pointer: u32, raw_size: u32) -> &[u8] {
    let start = raw_pointer as usize;
    if start >= data.len() {
        return &[];
    }
    let end = start.saturating_add(raw_size as usize).min(data.len());
    &data[start..end]
}

/// Turn the raw characteristics bitmask into readable flag names.
pub fn decode_characteristics(value: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (0x0000_0020, "CNT_CODE"),
        (0x0000_0040, "CNT_INITIALIZED_DATA"),
        (0x0000_0080, "CNT_UNINITIALIZED_DATA"),
        (0x0000_0200, "LNK_INFO"),
        (0x0000_0800, "LNK_REMOVE"),
        (0x0000_1000, "LNK_COMDAT"),
        (0x0000_8000, "GPREL"),
        (0x0200_0000, "MEM_DISCARDABLE"),
        (0x0400_0000, "MEM_NOT_CACHED"),
        (0x0800_0000, "MEM_NOT_PAGED"),
        (0x1000_0000, "MEM_SHARED"),
        (0x2000_0000, "MEM_EXECUTE"),
        (0x4000_0000, "MEM_READ"),
        (0x8000_0000, "MEM_WRITE"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_execute_read_flags() {
        let flags = decode_characteristics(0x6000_0020);
        assert!(flags.contains(&"MEM_EXECUTE"));
        assert!(flags.contains(&"MEM_READ"));
        assert!(flags.contains(&"CNT_CODE"));
        assert!(!flags.contains(&"MEM_WRITE"));
    }

    #[test]
    fn clamps_truncated_section_data() {
        let data = [1u8, 2, 3, 4];
        assert_eq!(raw_section_bytes(&data, 2, 100), &[3, 4]);
        assert!(raw_section_bytes(&data, 100, 10).is_empty());
    }
}
