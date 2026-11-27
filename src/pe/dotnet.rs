//! .NET / CLR runtime header parsing.
//!
//! Managed samples hide their real logic in the metadata and IL streams.
//! Detecting the CLR header is the first step; a future extension could
//! parse the metadata tables and disassemble IL here.

use serde::Serialize;

use super::Pe;

const DIRECTORY_CLR: usize = 14;
/// The CLR header is 72 bytes, but only the first 24 are needed here.
const MIN_HEADER_SIZE: usize = 24;

#[derive(Debug, Clone, Serialize)]
pub struct DotNetInfo {
    /// Runtime version string, e.g. `v4.0`.
    pub runtime_version: String,
    pub metadata_size: u32,
    pub flags: Vec<&'static str>,
    pub entry_point_token: u32,
}

pub fn parse(pe: &Pe<'_>) -> Option<DotNetInfo> {
    let directory = pe.directory(DIRECTORY_CLR)?;
    let header = pe
        .rva_slice(directory.virtual_address, MIN_HEADER_SIZE)
        .ok()?;

    let major = u16::from_le_bytes([header[4], header[5]]);
    let minor = u16::from_le_bytes([header[6], header[7]]);
    let metadata_size = u32::from_le_bytes(header[12..16].try_into().ok()?);
    let flags = u32::from_le_bytes(header[16..20].try_into().ok()?);
    let entry_point_token = u32::from_le_bytes(header[20..24].try_into().ok()?);

    Some(DotNetInfo {
        runtime_version: format!("v{major}.{minor}"),
        metadata_size,
        flags: decode_flags(flags),
        entry_point_token,
    })
}

fn decode_flags(value: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (0x0000_0001, "IL_ONLY"),
        (0x0000_0002, "32BIT_REQUIRED"),
        (0x0000_0004, "IL_LIBRARY"),
        (0x0000_0008, "STRONG_NAME_SIGNED"),
        (0x0000_0010, "NATIVE_ENTRY_POINT"),
        (0x0001_0000, "TRACK_DEBUG_DATA"),
        (0x0002_0000, "32BIT_PREFERRED"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}
