//! Thread Local Storage (TLS) directory parsing.
//!
//! TLS callbacks run before the entry point. Legitimate programs use them
//! (C++ thread-local objects), but malware uses them to run code before a
//! debugger breakpoint on `main` is reached.

use serde::Serialize;

use crate::error::Result;

use super::Pe;

const DIRECTORY_TLS: usize = 9;
const MAX_CALLBACKS: usize = 1024;

#[derive(Debug, Clone, Serialize)]
pub struct TlsCallback {
    /// Absolute virtual address stored in the callback array.
    pub virtual_address: u64,
    /// The same address converted to an RVA, for use in a disassembler.
    pub rva: u32,
}

impl<'a> Pe<'a> {
    pub fn tls_callbacks(&self) -> Result<Vec<TlsCallback>> {
        let Some(directory) = self.directory(DIRECTORY_TLS) else {
            return Ok(Vec::new());
        };

        // `AddressOfCallBacks` sits at offset 12 in PE32 and 24 in PE32+.
        let callbacks_field = if self.is_64() { 24 } else { 12 };
        let header = self.rva_slice(
            directory.virtual_address,
            callbacks_field + self.pointer_size(),
        )?;
        let callbacks_va = read_pointer(header, callbacks_field, self.is_64());
        if callbacks_va == 0 {
            return Ok(Vec::new());
        }

        let image_base = self.optional.image_base;
        if callbacks_va < image_base {
            return Ok(Vec::new());
        }
        let Some(callbacks_rva) = u32::try_from(callbacks_va - image_base).ok() else {
            return Ok(Vec::new());
        };

        let mut callbacks = Vec::new();
        for index in 0..MAX_CALLBACKS {
            let Some(rva) = callbacks_rva.checked_add((index * self.pointer_size()) as u32) else {
                break;
            };
            let Some(offset) = self.rva_to_offset(rva) else {
                break;
            };
            let Ok(value) = self.read_pointer(offset) else {
                break;
            };
            if value == 0 {
                break;
            }
            let callback_rva = value
                .checked_sub(image_base)
                .and_then(|rva| u32::try_from(rva).ok())
                .unwrap_or(0);
            callbacks.push(TlsCallback {
                virtual_address: value,
                rva: callback_rva,
            });
        }

        Ok(callbacks)
    }
}

fn read_pointer(bytes: &[u8], offset: usize, is_64: bool) -> u64 {
    if is_64 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[offset..offset + 8]);
        u64::from_le_bytes(raw)
    } else {
        let mut raw = [0u8; 4];
        raw.copy_from_slice(&bytes[offset..offset + 4]);
        u64::from(u32::from_le_bytes(raw))
    }
}
