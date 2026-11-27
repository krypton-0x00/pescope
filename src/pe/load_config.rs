//! Load configuration directory parsing.
//!
//! The load config is the PE "hardening config": it exposes the security
//! cookie, the SafeSEH handler table and Control Flow Guard metadata. The
//! structure grew over Windows versions, so fields are read only when the
//! declared size actually covers them.

use serde::Serialize;

use super::Pe;

const DIRECTORY_LOAD_CONFIG: usize = 10;

#[derive(Debug, Clone, Serialize)]
pub struct LoadConfig {
    /// Size declared by the structure itself (not the directory size).
    pub size: u32,
    pub security_cookie_rva: Option<u32>,
    pub se_handler_table_rva: Option<u32>,
    pub se_handler_count: u64,
    pub guard_cf_check_rva: Option<u32>,
    pub guard_cf_table_rva: Option<u32>,
    pub guard_cf_function_count: u64,
    /// Decoded `IMAGE_GUARD_*` flags.
    pub guard_flags: Vec<&'static str>,
}

impl<'a> Pe<'a> {
    pub fn load_config(&self) -> Option<LoadConfig> {
        let directory = self.directory(DIRECTORY_LOAD_CONFIG)?;

        // The first field is the structure size; read it before trusting
        // any other offset. Then fetch at most 0x100 bytes, clamped to the
        // directory size and the file.
        let size = u32::from_le_bytes(
            self.rva_slice(directory.virtual_address, 4)
                .ok()?
                .try_into()
                .ok()?,
        );
        let available = (size as usize).min(directory.size as usize).min(0x100);
        if available < 4 {
            return None;
        }
        let bytes = self.rva_slice(directory.virtual_address, available).ok()?;

        let is_64 = self.is_64();
        let pointer_size = self.pointer_size();
        let image_base = self.optional.image_base;

        // Offsets differ between PE32 and PE32+ because pointers grow.
        let (security_cookie, se_handler_table, se_handler_count) = if is_64 {
            (0x58, 0x60, 0x68)
        } else {
            (0x3c, 0x40, 0x44)
        };
        let (guard_check, guard_table, guard_count, guard_flags) = if is_64 {
            (0x70, 0x80, 0x88, 0x90)
        } else {
            (0x48, 0x50, 0x54, 0x58)
        };

        let pointer_at = |offset: usize| -> Option<u64> {
            let raw = bytes.get(offset..offset + pointer_size)?;
            if is_64 {
                Some(u64::from_le_bytes(raw.try_into().ok()?))
            } else {
                Some(u64::from(u32::from_le_bytes(raw.try_into().ok()?)))
            }
        };
        let u32_at = |offset: usize| -> Option<u32> {
            Some(u32::from_le_bytes(
                bytes.get(offset..offset + 4)?.try_into().ok()?,
            ))
        };
        // Pointers in this directory are virtual addresses; report RVAs.
        let to_rva = |value: u64| {
            value
                .checked_sub(image_base)
                .and_then(|rva| u32::try_from(rva).ok())
        };

        Some(LoadConfig {
            size,
            security_cookie_rva: pointer_at(security_cookie)
                .filter(|value| *value != 0)
                .and_then(to_rva),
            se_handler_table_rva: pointer_at(se_handler_table)
                .filter(|value| *value != 0)
                .and_then(to_rva),
            se_handler_count: pointer_at(se_handler_count).unwrap_or(0),
            guard_cf_check_rva: pointer_at(guard_check)
                .filter(|value| *value != 0)
                .and_then(to_rva),
            guard_cf_table_rva: pointer_at(guard_table)
                .filter(|value| *value != 0)
                .and_then(to_rva),
            guard_cf_function_count: pointer_at(guard_count).unwrap_or(0),
            guard_flags: decode_guard_flags(u32_at(guard_flags).unwrap_or(0)),
        })
    }
}

/// Decode the `IMAGE_GUARD_*` bits into readable names.
fn decode_guard_flags(value: u32) -> Vec<&'static str> {
    const FLAGS: &[(u32, &str)] = &[
        (0x0000_0100, "CF_INSTRUMENTED"),
        (0x0000_0200, "CFW_INSTRUMENTED"),
        (0x0000_0400, "CF_FUNCTION_TABLE_PRESENT"),
        (0x0000_0800, "SECURITY_COOKIE_UNUSED"),
        (0x0000_1000, "PROTECT_DELAYLOAD_IAT"),
        (0x0000_2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"),
        (0x0000_4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
        (0x0000_8000, "CF_ENABLE_EXPORT_SUPPRESSION"),
        (0x0001_0000, "CF_LONGJUMP_TABLE_PRESENT"),
        (0x0002_0000, "RF_INSTRUMENTED"),
        (0x0004_0000, "RF_ENABLE"),
        (0x0008_0000, "RF_STRICT"),
        (0x0010_0000, "RETPOLINE_PRESENT"),
        (0x0020_0000, "EH_CONTINUATION_TABLE_PRESENT"),
        (0x0040_0000, "XFG_ENABLED"),
        (0x0080_0000, "CASTGUARD_PRESENT"),
        (0x0100_0000, "MEMCPY_PRESENT"),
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
    fn decodes_guard_flags() {
        let flags = decode_guard_flags(0x0000_0500);
        assert!(flags.contains(&"CF_INSTRUMENTED"));
        assert!(flags.contains(&"CF_FUNCTION_TABLE_PRESENT"));
        assert!(!flags.contains(&"RF_ENABLE"));
        assert!(decode_guard_flags(0).is_empty());
    }
}
