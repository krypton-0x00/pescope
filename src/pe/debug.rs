//! Debug directory parsing, including the CodeView PDB path.
//!
//! PDB paths leak build-machine user names and project layout, and are a
//! great pivot for clustering samples from the same builder.

use serde::Serialize;

use crate::error::Result;

use super::Pe;

const DIRECTORY_DEBUG: usize = 6;
const DEBUG_ENTRY_SIZE: usize = 28;
const MAX_ENTRIES: usize = 64;
const MAX_PDB_PATH: usize = 512;
const MAX_CODEVIEW_SIZE: usize = 4096;

#[derive(Debug, Clone, Serialize)]
pub struct DebugEntry {
    pub type_id: u32,
    pub debug_type: String,
    pub size: u32,
    pub timestamp: u32,
    pub pdb: Option<PdbInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PdbInfo {
    /// GUID in the usual `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` form.
    pub guid: String,
    pub age: u32,
    pub path: String,
}

impl<'a> Pe<'a> {
    pub fn debug_entries(&self) -> Result<Vec<DebugEntry>> {
        let Some(directory) = self.directory(DIRECTORY_DEBUG) else {
            return Ok(Vec::new());
        };
        let count = (directory.size as usize / DEBUG_ENTRY_SIZE).min(MAX_ENTRIES);

        let mut entries = Vec::new();
        for index in 0..count {
            let Some(entry_rva) = directory
                .virtual_address
                .checked_add((index * DEBUG_ENTRY_SIZE) as u32)
            else {
                break;
            };
            let Ok(entry) = self.rva_slice(entry_rva, DEBUG_ENTRY_SIZE) else {
                break;
            };

            let timestamp = read_u32(entry, 4);
            let type_id = read_u32(entry, 12);
            let size = read_u32(entry, 16);
            let raw_pointer = read_u32(entry, 24);

            let pdb = if type_id == 2 {
                // CodeView data is usually addressed by file offset, but
                // some linkers only fill the RVA field.
                let offset = if raw_pointer != 0 {
                    Some(raw_pointer as usize)
                } else {
                    self.rva_to_offset(read_u32(entry, 20))
                };
                offset
                    .and_then(|offset| {
                        self.reader
                            .bytes(offset, (size as usize).min(MAX_CODEVIEW_SIZE))
                            .ok()
                    })
                    .and_then(parse_code_view)
            } else {
                None
            };

            entries.push(DebugEntry {
                type_id,
                debug_type: debug_type_name(type_id).to_string(),
                size,
                timestamp,
                pdb,
            });
        }

        Ok(entries)
    }
}

fn parse_code_view(bytes: &[u8]) -> Option<PdbInfo> {
    if bytes.len() >= 24 && bytes.starts_with(b"RSDS") {
        let guid = format_guid(&bytes[4..20]);
        let age = read_u32(bytes, 20);
        let path = cstring_from(bytes, 24)?;
        return Some(PdbInfo { guid, age, path });
    }
    if bytes.len() >= 16 && bytes.starts_with(b"NB10") {
        let age = read_u32(bytes, 12);
        let path = cstring_from(bytes, 16)?;
        return Some(PdbInfo {
            guid: String::new(),
            age,
            path,
        });
    }
    None
}

fn cstring_from(bytes: &[u8], offset: usize) -> Option<String> {
    let tail = bytes.get(offset..offset.checked_add(MAX_PDB_PATH)?.min(bytes.len()))?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&tail[..end]).trim_end().to_string())
}

fn format_guid(bytes: &[u8]) -> String {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[0..4]);
    let data1 = u32::from_le_bytes(raw);
    let data2 = u16::from_le_bytes([bytes[4], bytes[5]]);
    let data3 = u16::from_le_bytes([bytes[6], bytes[7]]);
    format!(
        "{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn debug_type_name(type_id: u32) -> &'static str {
    match type_id {
        0 => "UNKNOWN",
        1 => "COFF",
        2 => "CODEVIEW",
        3 => "FPO",
        4 => "MISC",
        5 => "EXCEPTION",
        6 => "FIXUP",
        7 => "OMAP_TO_SRC",
        8 => "OMAP_FROM_SRC",
        9 => "BORLAND",
        10 => "RESERVED10",
        11 => "CLSID",
        12 => "VC_FEATURE",
        13 => "POGO",
        14 => "ILTCG",
        15 => "MPX",
        16 => "REPRO",
        20 => "EX_DLLCHARACTERISTICS",
        _ => "OTHER",
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(raw)
}
