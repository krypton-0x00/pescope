//! DOS, COFF and optional header parsing.
//!
//! Field offsets follow the official PE/COFF specification. Only data we
//! actually report is stored; raw bytes stay in [`crate::pe::Pe::data`].

use serde::Serialize;

use crate::error::{PeError, Result};

use super::reader::Reader;

pub const IMAGE_FILE_DLL: u16 = 0x2000;
pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

pub const MAGIC_PE32: u16 = 0x010b;
pub const MAGIC_PE32_PLUS: u16 = 0x020b;

pub const DIRECTORY_NAMES: [&str; 16] = [
    "EXPORT",
    "IMPORT",
    "RESOURCE",
    "EXCEPTION",
    "SECURITY",
    "BASERELOC",
    "DEBUG",
    "ARCHITECTURE",
    "GLOBALPTR",
    "TLS",
    "LOAD_CONFIG",
    "BOUND_IMPORT",
    "IAT",
    "DELAY_IMPORT",
    "CLR_RUNTIME",
    "RESERVED",
];

#[derive(Debug, Clone, Serialize)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct DosHeader {
    pub e_magic: u16,
    pub e_lfanew: u32,
}

impl DosHeader {
    pub fn parse(reader: &Reader<'_>) -> Result<Self> {
        let e_magic = reader.u16(0)?;
        if e_magic != 0x5a4d { //MZ bytes 4D 5A :)
            return Err(PeError::parse("missing MZ signature; not a PE file"));
        }
        let e_lfanew = reader.u32(0x3c)?; //the e_lfanew field is stored at offset 0x3C
        // is the pointer pointing inside the std dos header area?. i.e invalid.
        if e_lfanew < 0x40 {
            return Err(PeError::parse(
                "invalid DOS header: e_lfanew points into the header",
            ));
        }
        Ok(Self { e_magic, e_lfanew })
    }
}

#[derive(Debug, Clone)]
pub struct CoffHeader {
    pub machine: u16,
    pub number_of_sections: u16,
    pub timestamp: u32,
    pub size_of_optional_header: u16,
    pub characteristics: u16,
}

impl CoffHeader {
    pub fn parse(reader: &Reader<'_>, offset: usize) -> Result<Self> {
        Ok(Self {
            machine: reader.u16(offset)?,
            number_of_sections: reader.u16(offset + 2)?,
            timestamp: reader.u32(offset + 4)?,
            size_of_optional_header: reader.u16(offset + 16)?,
            characteristics: reader.u16(offset + 18)?,
        })
    }
}

#[derive(Debug, Clone)]
pub struct OptionalHeader {
    pub magic: u16,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub major_os_version: u16,
    pub minor_os_version: u16,
    pub major_subsystem_version: u16,
    pub minor_subsystem_version: u16,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: Vec<DataDirectory>,
}

impl OptionalHeader {
    pub fn parse(reader: &Reader<'_>, offset: usize, size: u16) -> Result<Self> {
        let magic = reader.u16(offset)?;
        let is_64 = match magic {
            MAGIC_PE32 => false,
            MAGIC_PE32_PLUS => true,
            other => {
                return Err(PeError::parse(format!(
                    "unsupported optional header magic {other:#06x}"
                )))
            }
        };

        // The fixed part is 96 bytes for PE32 and 112 bytes for PE32+.
        let minimum_size = if is_64 { 112 } else { 96 };
        if (size as usize) < minimum_size {
            return Err(PeError::parse(format!(
                "optional header is {size} bytes, expected at least {minimum_size}"
            )));
        }

        let (image_base, directory_offset, directory_count_offset) = if is_64 {
            (reader.u64(offset + 24)?, 112, 108)
        } else {
            (u64::from(reader.u32(offset + 28)?), 96, 92)
        };

        let number_of_rva_and_sizes = reader.u32(offset + directory_count_offset)?;

        // Never trust the count from the file: clamp to the 16 defined
        // directories, to the space the header claims, and to the file.
        let max_by_header = (size as usize).saturating_sub(directory_offset) / 8;
        let count = (number_of_rva_and_sizes as usize)
            .min(16)
            .min(max_by_header);
        let mut data_directories = Vec::with_capacity(count);
        for index in 0..count {
            let entry = offset + directory_offset + index * 8;
            data_directories.push(DataDirectory {
                virtual_address: reader.u32(entry)?,
                size: reader.u32(entry + 4)?,
            });
        }

        Ok(Self {
            magic,
            major_linker_version: reader.u8(offset + 2)?,
            minor_linker_version: reader.u8(offset + 3)?,
            address_of_entry_point: reader.u32(offset + 16)?,
            image_base,
            section_alignment: reader.u32(offset + 32)?,
            file_alignment: reader.u32(offset + 36)?,
            major_os_version: reader.u16(offset + 40)?,
            minor_os_version: reader.u16(offset + 42)?,
            major_subsystem_version: reader.u16(offset + 48)?,
            minor_subsystem_version: reader.u16(offset + 50)?,
            size_of_image: reader.u32(offset + 56)?,
            size_of_headers: reader.u32(offset + 60)?,
            checksum: reader.u32(offset + 64)?,
            subsystem: reader.u16(offset + 68)?,
            dll_characteristics: reader.u16(offset + 70)?,
            number_of_rva_and_sizes,
            data_directories,
        })
    }

    pub fn is_64(&self) -> bool {
        self.magic == MAGIC_PE32_PLUS
    }
}

pub fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".into(),
        0x8664 => "x86-64".into(),
        0x01c0 => "ARM".into(),
        0x01c4 => "ARMv7".into(),
        0xaa64 => "ARM64".into(),
        0x0200 => "Itanium".into(),
        0x5032 => "RISC-V 32".into(),
        0x5064 => "RISC-V 64".into(),
        other => format!("unknown ({other:#06x})"),
    }
}

pub fn subsystem_name(subsystem: u16) -> String {
    match subsystem {
        1 => "NATIVE".into(),
        2 => "WINDOWS_GUI".into(),
        3 => "WINDOWS_CUI".into(),
        5 => "OS2_CUI".into(),
        7 => "POSIX_CUI".into(),
        9 => "WINDOWS_CE_GUI".into(),
        10 => "EFI_APPLICATION".into(),
        11 => "EFI_BOOT_SERVICE_DRIVER".into(),
        12 => "EFI_RUNTIME_DRIVER".into(),
        13 => "EFI_ROM".into(),
        14 => "XBOX".into(),
        16 => "WINDOWS_BOOT_APPLICATION".into(),
        other => format!("unknown ({other})"),
    }
}

pub fn file_characteristics_flags(value: u16) -> Vec<&'static str> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0001, "RELOCS_STRIPPED"),
        (0x0002, "EXECUTABLE_IMAGE"),
        (0x0020, "LARGE_ADDRESS_AWARE"),
        (0x0100, "32BIT_MACHINE"),
        (0x0200, "DEBUG_STRIPPED"),
        (0x1000, "SYSTEM"),
        (0x2000, "DLL"),
        (0x4000, "UP_SYSTEM_ONLY"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}

pub fn dll_characteristics_flags(value: u16) -> Vec<&'static str> {
    const FLAGS: &[(u16, &str)] = &[
        (0x0020, "HIGH_ENTROPY_VA"),
        (0x0040, "DYNAMIC_BASE"),
        (0x0080, "FORCE_INTEGRITY"),
        (0x0100, "NX_COMPAT"),
        (0x0200, "NO_ISOLATION"),
        (0x0400, "NO_SEH"),
        (0x0800, "NO_BIND"),
        (0x1000, "APPCONTAINER"),
        (0x2000, "WDM_DRIVER"),
        (0x4000, "GUARD_CF"),
        (0x8000, "TERMINAL_SERVER_AWARE"),
    ];
    FLAGS
        .iter()
        .filter(|(bit, _)| value & bit != 0)
        .map(|(_, name)| *name)
        .collect()
}
