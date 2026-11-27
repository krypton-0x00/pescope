//! Resource directory parsing.
//!
//! Resources are a three-level tree (type -> name -> language). They are
//! flattened into entries whose `path` looks like `ICON/1/1033`, which is
//! much easier to filter in JSON than a nested structure.

use serde::Serialize;

use crate::error::Result;
use crate::util::{entropy, round3};

use super::Pe;

const DIRECTORY_RESOURCE: usize = 2;
const MAX_ENTRIES: usize = 4096;
const MAX_NAME_CHARS: usize = 512;

#[derive(Debug, Clone, Serialize)]
pub struct ResourceEntry {
    /// Slash-separated resource path, for example `ICON/1/1033`.
    pub path: String,
    pub rva: u32,
    pub size: u32,
    pub entropy: f64,
}

impl<'a> Pe<'a> {
    /// Walk the resource tree and flatten it.
    pub fn resources(&self) -> Result<Vec<ResourceEntry>> {
        let Some(directory) = self.directory(DIRECTORY_RESOURCE) else {
            return Ok(Vec::new());
        };
        let base = directory.virtual_address;
        let mut entries = Vec::new();
        let mut budget = MAX_ENTRIES;
        let mut path = Vec::new();
        walk(self, base, base, 0, &mut path, &mut entries, &mut budget)?;
        Ok(entries)
    }
}

fn walk(
    pe: &Pe<'_>,
    base_rva: u32,
    directory_rva: u32,
    depth: usize,
    path: &mut Vec<String>,
    entries: &mut Vec<ResourceEntry>,
    budget: &mut usize,
) -> Result<()> {
    if depth >= 4 || *budget == 0 {
        return Ok(());
    }

    let header = pe.rva_slice(directory_rva, 16)?;
    let named = u16::from_le_bytes([header[12], header[13]]) as u32;
    let ids = u16::from_le_bytes([header[14], header[15]]) as u32;
    let count = named.saturating_add(ids).min(1024);

    for index in 0..count as usize {
        let entry_rva = directory_rva
            .saturating_add(16)
            .saturating_add((index * 8) as u32);
        let entry = match pe.rva_slice(entry_rva, 8) {
            Ok(entry) => entry,
            Err(_) => break,
        };
        let name_field = read_u32(entry, 0);
        let offset_field = read_u32(entry, 4);

        let label = if name_field & 0x8000_0000 != 0 {
            read_unicode_name(pe, base_rva, name_field & 0x7fff_ffff)
                .unwrap_or_else(|| format!("@{}", name_field & 0x7fff_ffff))
        } else {
            id_label(depth, name_field)
        };

        if offset_field & 0x8000_0000 != 0 {
            let child = base_rva.saturating_add(offset_field & 0x7fff_ffff);
            path.push(label);
            walk(pe, base_rva, child, depth + 1, path, entries, budget)?;
            path.pop();
        } else {
            let Some(data_entry_rva) = base_rva.checked_add(offset_field) else {
                continue;
            };
            let Ok(data_entry) = pe.rva_slice(data_entry_rva, 16) else {
                continue;
            };
            let rva = read_u32(data_entry, 0);
            let size = read_u32(data_entry, 4);
            let entropy = pe
                .rva_slice(rva, size as usize)
                .map(|bytes| round3(entropy(bytes)))
                .unwrap_or(0.0);

            let mut components = path.clone();
            components.push(label);
            entries.push(ResourceEntry {
                path: components.join("/"),
                rva,
                size,
                entropy,
            });
            *budget = budget.saturating_sub(1);
        }
    }

    Ok(())
}

/// Resource name strings are UTF-16LE, prefixed with their length in
/// characters, and stored relative to the resource directory base.
fn read_unicode_name(pe: &Pe<'_>, base_rva: u32, offset: u32) -> Option<String> {
    let rva = base_rva.checked_add(offset)?;
    let length_bytes = pe.rva_slice(rva, 2).ok()?;
    let length = u16::from_le_bytes([length_bytes[0], length_bytes[1]]) as usize;
    let length = length.min(MAX_NAME_CHARS);
    let raw = pe.rva_slice(rva + 2, length * 2).ok()?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// In practice all three levels are IDs, but resources may also use
/// string names at any level. Only the first level has standard names.
fn id_label(depth: usize, id: u32) -> String {
    if depth != 0 {
        return id.to_string();
    }
    const TYPE_NAMES: &[(u32, &str)] = &[
        (1, "CURSOR"),
        (2, "BITMAP"),
        (3, "ICON"),
        (4, "MENU"),
        (5, "DIALOG"),
        (6, "STRING"),
        (7, "FONTDIR"),
        (8, "FONT"),
        (9, "ACCELERATOR"),
        (10, "RCDATA"),
        (11, "MESSAGETABLE"),
        (12, "GROUP_CURSOR"),
        (14, "GROUP_ICON"),
        (16, "VERSION"),
        (17, "DLGINCLUDE"),
        (19, "PLUGPLAY"),
        (20, "VXD"),
        (21, "ANICURSOR"),
        (22, "ANIICON"),
        (23, "HTML"),
        (24, "MANIFEST"),
    ];
    match TYPE_NAMES.iter().find(|(known, _)| *known == id) {
        Some((_, name)) => (*name).to_string(),
        None => id.to_string(),
    }
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[offset..offset + 4]);
    u32::from_le_bytes(raw)
}
