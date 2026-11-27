//! Import table parsing, including delay-load imports.

use serde::Serialize;

use crate::error::Result;

use super::Pe;

const DESCRIPTOR_SIZE: usize = 20;
const DELAY_DESCRIPTOR_SIZE: usize = 32;
const MAX_DESCRIPTORS: usize = 4096;
const MAX_FUNCTIONS_PER_LIBRARY: usize = 100_000;
const MAX_NAME_LENGTH: usize = 512;

/// The directory indexes from the optional header we care about.
const DIRECTORY_IMPORT: usize = 1;
const DIRECTORY_DELAY_IMPORT: usize = 13;

#[derive(Debug, Clone, Serialize)]
pub struct ImportedFunction {
    /// Function name, when imported by name.
    pub name: Option<String>,
    /// Ordinal, when imported by ordinal.
    pub ordinal: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportLibrary {
    pub name: String,
    pub functions: Vec<ImportedFunction>,
}

impl<'a> Pe<'a> {
    /// Parse the standard import table (`IMAGE_DIRECTORY_ENTRY_IMPORT`).
    pub fn imports(&self) -> Result<Vec<ImportLibrary>> {
        parse_table(self, DIRECTORY_IMPORT, false)
    }

    /// Parse delay-load imports (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`).
    pub fn delay_imports(&self) -> Result<Vec<ImportLibrary>> {
        parse_table(self, DIRECTORY_DELAY_IMPORT, true)
    }
}

fn parse_table(pe: &Pe<'_>, directory_index: usize, delay: bool) -> Result<Vec<ImportLibrary>> {
    let Some(directory) = pe.directory(directory_index) else {
        return Ok(Vec::new());
    };

    let descriptor_size = if delay {
        DELAY_DESCRIPTOR_SIZE
    } else {
        DESCRIPTOR_SIZE
    };

    let mut libraries = Vec::new();
    for index in 0..MAX_DESCRIPTORS {
        let descriptor_rva = match directory
            .virtual_address
            .checked_add((index * descriptor_size) as u32)
        {
            Some(rva) => rva,
            None => break,
        };
        let descriptor = match pe.rva_slice(descriptor_rva, descriptor_size) {
            Ok(bytes) => bytes,
            Err(_) if index == 0 => {
                return Err(crate::error::PeError::RvaNotMapped(descriptor_rva))
            }
            Err(_) => break,
        };

        let (name_rva, thunk_rva, attributes) = if delay {
            (
                read_u32(descriptor, 4),
                read_u32(descriptor, 16),
                read_u32(descriptor, 0),
            )
        } else {
            (read_u32(descriptor, 12), read_u32(descriptor, 0), 0)
        };

        if name_rva == 0 && thunk_rva == 0 {
            break; // end of the descriptor array
        }

        // Old-style delay descriptors store virtual addresses instead of
        // RVAs; the low bit of the attributes field says which.
        let uses_va = delay && attributes & 1 != 0;
        let name_rva = to_rva(pe, name_rva, uses_va);
        let thunk_rva = if thunk_rva == 0 && !delay {
            read_u32(descriptor, 16) // fall back to FirstThunk
        } else {
            thunk_rva
        };
        let thunk_rva = to_rva(pe, thunk_rva, uses_va);

        let Some(name) = pe.rva_cstring(name_rva, MAX_NAME_LENGTH) else {
            continue;
        };
        let functions = read_thunks(pe, thunk_rva)?;

        libraries.push(ImportLibrary { name, functions });
    }

    Ok(libraries)
}

/// Read the INT/IAT thunk array for one library.
fn read_thunks(pe: &Pe<'_>, thunk_rva: u32) -> Result<Vec<ImportedFunction>> {
    let mut functions = Vec::new();
    if thunk_rva == 0 {
        return Ok(functions);
    }

    let pointer_size = pe.pointer_size();
    let ordinal_flag = 1u64 << (pointer_size * 8 - 1);
    let name_mask = ordinal_flag - 1;

    for index in 0..MAX_FUNCTIONS_PER_LIBRARY {
        let Some(entry_rva) = thunk_rva.checked_add((index * pointer_size) as u32) else {
            break;
        };
        let Some(entry_offset) = pe.rva_to_offset(entry_rva) else {
            break;
        };
        let value = pe.read_pointer(entry_offset)?;
        if value == 0 {
            break;
        }

        if value & ordinal_flag != 0 {
            functions.push(ImportedFunction {
                name: None,
                ordinal: Some((value & 0xffff) as u16),
            });
        } else {
            // A name entry is a 2-byte hint followed by a C string.
            let name = pe.rva_cstring((value & name_mask) as u32 + 2, MAX_NAME_LENGTH);
            match name {
                Some(name) => functions.push(ImportedFunction {
                    name: Some(name),
                    ordinal: None,
                }),
                None => functions.push(ImportedFunction {
                    name: None,
                    ordinal: None,
                }),
            }
        }
    }

    Ok(functions)
}

fn to_rva(pe: &Pe<'_>, value: u32, uses_va: bool) -> u32 {
    if !uses_va {
        return value;
    }
    let image_base = pe.optional.image_base;
    let value = u64::from(value);
    if value >= image_base {
        (value - image_base) as u32
    } else {
        0
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(raw)
}
