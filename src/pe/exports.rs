//! Export directory parsing.

use std::collections::HashMap;

use serde::Serialize;

use crate::error::Result;

use super::Pe;

const EXPORT_DIRECTORY_SIZE: usize = 40;
const MAX_EXPORTS: usize = 65_536;
const MAX_NAME_LENGTH: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ExportFunction {
    pub name: Option<String>,
    pub ordinal: u32,
    pub rva: u32,
    /// For forwarded exports, the target string (e.g. `NTDLL.RtlAlloc`).
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExportTable {
    pub dll_name: Option<String>,
    pub ordinal_base: u32,
    pub functions: Vec<ExportFunction>,
}

impl<'a> Pe<'a> {
    /// Parse the export directory, if the image has one.
    pub fn exports(&self) -> Result<Option<ExportTable>> {
        let Some(directory) = self.directory(0) else {
            return Ok(None);
        };
        let header = self.rva_slice(directory.virtual_address, EXPORT_DIRECTORY_SIZE)?;

        let dll_name_rva = read_u32(header, 12);
        let ordinal_base = read_u32(header, 16);
        let number_of_functions = read_u32(header, 20).min(MAX_EXPORTS as u32);
        let number_of_names = read_u32(header, 24).min(MAX_EXPORTS as u32);
        let functions_rva = read_u32(header, 28);
        let names_rva = read_u32(header, 32);
        let ordinals_rva = read_u32(header, 36);

        // Map "index into the function array" -> exported name.
        let mut names = HashMap::new();
        for index in 0..number_of_names as usize {
            let Some(name_rva) = self.read_u32_rva(names_rva, index * 4) else {
                break;
            };
            let Some(ordinal_index) = self.read_u16_rva(ordinals_rva, index * 2) else {
                break;
            };
            if let Some(name) = self.rva_cstring(name_rva, MAX_NAME_LENGTH) {
                names.insert(u32::from(ordinal_index), name);
            }
        }

        let mut functions = Vec::new();
        for index in 0..number_of_functions as usize {
            let Some(rva) = self.read_u32_rva(functions_rva, index * 4) else {
                break;
            };
            if rva == 0 {
                continue; // unused slot
            }
            // An export whose RVA points inside the export directory is a
            // forwarder string rather than code.
            let forwarder = if rva >= directory.virtual_address
                && rva < directory.virtual_address.saturating_add(directory.size)
            {
                self.rva_cstring(rva, MAX_NAME_LENGTH)
            } else {
                None
            };
            functions.push(ExportFunction {
                name: names.get(&(index as u32)).cloned(),
                ordinal: ordinal_base.saturating_add(index as u32),
                rva,
                forwarder,
            });
        }

        Ok(Some(ExportTable {
            dll_name: self.rva_cstring(dll_name_rva, MAX_NAME_LENGTH),
            ordinal_base,
            functions,
        }))
    }

    fn read_u32_rva(&self, base_rva: u32, delta: usize) -> Option<u32> {
        let rva = base_rva.checked_add(u32::try_from(delta).ok()?)?;
        let bytes = self.rva_slice(rva, 4).ok()?;
        Some(read_u32(bytes, 0))
    }

    fn read_u16_rva(&self, base_rva: u32, delta: usize) -> Option<u16> {
        let rva = base_rva.checked_add(u32::try_from(delta).ok()?)?;
        let bytes = self.rva_slice(rva, 2).ok()?;
        Some(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(raw)
}
