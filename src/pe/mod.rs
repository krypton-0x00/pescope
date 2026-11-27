//! Portable Executable parsing.
//!
//! The entry point is [`Pe::parse`]. It reads the DOS header, the NT
//! headers (COFF + optional header), the data directories and the section
//! table, then exposes helpers for translating RVAs to file offsets.
//!
//! Each directory gets its own small parser module. To support a new
//! directory, add a module here and a method on [`Pe`] that calls it; the
//! report layer will pick it up.

pub mod certificate;
pub mod debug;
pub mod dotnet;
pub mod exports;
pub mod headers;
pub mod imports;
pub mod load_config;
pub mod overlay;
pub mod reader;
pub mod resources;
pub mod rich;
pub mod sections;
pub mod tls;

use crate::error::{PeError, Result};

use headers::{CoffHeader, DosHeader, OptionalHeader};
use reader::Reader;
use sections::Section;

pub struct Pe<'a> {
    pub data: &'a [u8],
    pub reader: Reader<'a>,
    pub dos: DosHeader,
    pub coff: CoffHeader,
    pub optional: OptionalHeader,
    pub sections: Vec<Section>,
}

impl<'a> Pe<'a> {
    /// Parse the headers and section table of a PE image.
    pub fn parse(data: &'a [u8]) -> Result<Self> {
        let reader = Reader::new(data);
        let dos = DosHeader::parse(&reader)?;

        let nt_offset = dos.e_lfanew as usize;
        let signature = reader.u32(nt_offset).map_err(|_| {
            PeError::parse(format!("e_lfanew ({nt_offset:#x}) points outside the file"))
        })?;
        if signature != 0x0000_4550 {
            return Err(PeError::parse("missing PE signature"));
        }

        let coff = CoffHeader::parse(&reader, nt_offset + 4)?;
        let optional_offset = nt_offset + 24;
        let optional =
            OptionalHeader::parse(&reader, optional_offset, coff.size_of_optional_header)?;

        // The section table starts after the optional header. Using the
        // declared size keeps this correct for unusual (larger) headers.
        let section_table_offset = optional_offset + coff.size_of_optional_header as usize;
        let sections = sections::parse_all(&reader, section_table_offset, coff.number_of_sections)?;

        Ok(Self {
            data,
            reader,
            dos,
            coff,
            optional,
            sections,
        })
    }

    pub fn is_64(&self) -> bool {
        self.optional.is_64()
    }

    pub fn pointer_size(&self) -> usize {
        if self.is_64() {
            8
        } else {
            4
        }
    }

    pub fn is_dll(&self) -> bool {
        self.coff.characteristics & headers::IMAGE_FILE_DLL != 0
    }

    /// A non-empty data directory, if the file declares one.
    pub fn directory(&self, index: usize) -> Option<&headers::DataDirectory> {
        let directory = self.optional.data_directories.get(index)?;
        if directory.virtual_address == 0 || directory.size == 0 {
            None
        } else {
            Some(directory)
        }
    }

    /// Translate an RVA to an offset in the file.
    ///
    /// Bytes inside the headers map one-to-one; bytes inside a section are
    /// shifted by that section's raw pointer. RVAs that only exist in
    /// memory (the zero-filled tail of a section) return `None`.
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva == 0 {
            return None;
        }
        if rva < self.optional.size_of_headers {
            let offset = rva as usize;
            return (offset < self.data.len()).then_some(offset);
        }
        for section in &self.sections {
            let start = section.virtual_address;
            let span = section.memory_size().min(u64::from(u32::MAX)) as u32;
            let end = start.saturating_add(span);
            if rva >= start && rva < end {
                let delta = rva - start;
                if delta >= section.raw_size {
                    return None; // lives only in the zero-filled virtual tail
                }
                let offset = section.raw_pointer as usize + delta as usize;
                return (offset < self.data.len()).then_some(offset);
            }
        }
        None
    }

    /// Read `size` bytes starting at `rva`.
    pub fn rva_slice(&self, rva: u32, size: usize) -> Result<&'a [u8]> {
        let offset = self.rva_to_offset(rva).ok_or(PeError::RvaNotMapped(rva))?;
        self.reader.bytes(offset, size)
    }

    /// Read a NUL-terminated string starting at `rva`.
    pub fn rva_cstring(&self, rva: u32, max_len: usize) -> Option<String> {
        let offset = self.rva_to_offset(rva)?;
        self.reader.cstring(offset, max_len)
    }

    /// Read an integer whose width depends on the image bitness.
    pub fn read_pointer(&self, offset: usize) -> Result<u64> {
        if self.is_64() {
            self.reader.u64(offset)
        } else {
            self.reader.u32(offset).map(u64::from)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal but valid PE32 image with one section, one import
    /// library (one name + one ordinal) and one export (one name + one
    /// forwarder). Keeping it in the test module means no binary blob has
    /// to be checked in.
    pub(crate) fn test_image() -> Vec<u8> {
        let mut image = vec![0u8; 0x600];

        fn put16(image: &mut [u8], offset: usize, value: u16) {
            image[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
        }
        fn put32(image: &mut [u8], offset: usize, value: u32) {
            image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }

        // DOS header.
        put16(&mut image, 0x00, 0x5a4d);
        put32(&mut image, 0x3c, 0x80);

        // NT signature + COFF header.
        put32(&mut image, 0x80, 0x0000_4550);
        put16(&mut image, 0x84, headers::IMAGE_FILE_MACHINE_I386);
        put16(&mut image, 0x86, 1); // one section
        put32(&mut image, 0x88, 1_700_000_000);
        put16(&mut image, 0x94, 0x00e0); // optional header size
        put16(&mut image, 0x96, 0x0102); // EXECUTABLE_IMAGE | 32BIT_MACHINE

        // Optional header (PE32).
        let opt = 0x98;
        put16(&mut image, opt, headers::MAGIC_PE32);
        image[opt + 2] = 14; // linker version
        put32(&mut image, opt + 16, 0x1000); // entry point
        put32(&mut image, opt + 28, 0x0040_0000); // image base
        put32(&mut image, opt + 32, 0x1000); // section alignment
        put32(&mut image, opt + 36, 0x200); // file alignment
        put16(&mut image, opt + 40, 6); // OS version
        put16(&mut image, opt + 48, 6); // subsystem version
        put32(&mut image, opt + 56, 0x2000); // size of image
        put32(&mut image, opt + 60, 0x200); // size of headers
        put16(&mut image, opt + 68, 3); // console subsystem
        put32(&mut image, opt + 92, 16); // number of data directories

        // Directories: import at RVA 0x1100, export at RVA 0x1280.
        put32(&mut image, opt + 96, 0x1280);
        put32(&mut image, opt + 100, 0x60);
        put32(&mut image, opt + 96 + 8, 0x1100);
        put32(&mut image, opt + 96 + 12, 0x40);

        // Section header at 0x178: .text, RVA 0x1000, raw 0x200.
        let sec = 0x178;
        image[sec..sec + 5].copy_from_slice(b".text");
        put32(&mut image, sec + 8, 0x400); // virtual size
        put32(&mut image, sec + 12, 0x1000); // virtual address
        put32(&mut image, sec + 16, 0x400); // raw size
        put32(&mut image, sec + 20, 0x200); // raw pointer
        put32(&mut image, sec + 36, 0x6000_0020); // code | execute | read

        // Import descriptor at file offset 0x300 (RVA 0x1100).
        put32(&mut image, 0x300, 0x1140); // OriginalFirstThunk
        put32(&mut image, 0x30c, 0x1180); // Name
        put32(&mut image, 0x310, 0x1160); // FirstThunk

        // Thunks: ExitProcess by name, then ordinal 5, then terminator.
        put32(&mut image, 0x340, 0x11a0);
        put32(&mut image, 0x344, 0x8000_0005);
        put32(&mut image, 0x348, 0); // zero terminator
        put32(&mut image, 0x360, 0x11a0);
        put32(&mut image, 0x364, 0x8000_0005);
        put32(&mut image, 0x368, 0);

        image[0x380..0x38d].copy_from_slice(b"kernel32.dll\0");

        // Hint/name entry: 2-byte hint followed by the name.
        put16(&mut image, 0x3a0, 0);
        image[0x3a2..0x3ae].copy_from_slice(b"ExitProcess\0");

        // Export directory at RVA 0x1280 (file offset 0x480).
        put32(&mut image, 0x480 + 12, 0x1330); // dll name
        put32(&mut image, 0x480 + 16, 1); // ordinal base
        put32(&mut image, 0x480 + 20, 2); // number of functions
        put32(&mut image, 0x480 + 24, 1); // number of names
        put32(&mut image, 0x480 + 28, 0x1300); // address of functions
        put32(&mut image, 0x480 + 32, 0x1310); // address of names
        put32(&mut image, 0x480 + 36, 0x1318); // address of name ordinals

        put32(&mut image, 0x500, 0x1000); // export 0 -> code
        put32(&mut image, 0x504, 0x12c0); // export 1 -> forwarder string
        put32(&mut image, 0x510, 0x1320); // name RVA "Run"
        put16(&mut image, 0x518, 0); // name ordinal 0
        image[0x520..0x524].copy_from_slice(b"Run\0");
        image[0x530..0x539].copy_from_slice(b"test.dll\0");
        image[0x4c0..0x4cb].copy_from_slice(b"other.Func\0");

        // A couple of strings the extractor should find.
        image[0x560..0x574].copy_from_slice(b"http://example.test\0");

        image
    }

    #[test]
    fn parses_headers_and_sections() {
        let data = test_image();
        let pe = Pe::parse(&data).unwrap();
        assert!(!pe.is_64());
        assert!(!pe.is_dll());
        assert_eq!(pe.coff.machine, headers::IMAGE_FILE_MACHINE_I386);
        assert_eq!(pe.optional.address_of_entry_point, 0x1000);
        assert_eq!(pe.sections.len(), 1);
        assert_eq!(pe.sections[0].name, ".text");
        assert_eq!(pe.rva_to_offset(0x1000), Some(0x200));
        assert_eq!(pe.rva_to_offset(0x2000), None);
        assert_eq!(pe.rva_cstring(0x1180, 64).unwrap(), "kernel32.dll");
    }

    #[test]
    fn parses_imports_and_exports() {
        let data = test_image();
        let pe = Pe::parse(&data).unwrap();

        let imports = pe.imports().unwrap();
        assert_eq!(imports.len(), 1);
        assert_eq!(imports[0].name, "kernel32.dll");
        assert_eq!(imports[0].functions.len(), 2);
        assert_eq!(imports[0].functions[0].name.as_deref(), Some("ExitProcess"));
        assert_eq!(imports[0].functions[1].ordinal, Some(5));

        let exports = pe.exports().unwrap().expect("export table");
        assert_eq!(exports.dll_name.as_deref(), Some("test.dll"));
        assert_eq!(exports.functions.len(), 2);
        assert_eq!(exports.functions[0].name.as_deref(), Some("Run"));
        assert_eq!(exports.functions[0].ordinal, 1);
        assert_eq!(
            exports.functions[1].forwarder.as_deref(),
            Some("other.Func")
        );
    }

    #[test]
    fn builds_a_complete_report() {
        let data = test_image();
        let report = crate::Report::build(
            std::path::Path::new("test.exe"),
            &data,
            &crate::ReportOptions::default(),
        )
        .unwrap();

        assert_eq!(report.imports.len(), 1);
        assert!(report.hashes.imphash.is_some());
        assert!(report.exports.is_some());
        assert!(report
            .strings
            .ascii
            .iter()
            .any(|found| found.value == "http://example.test"));
        assert_eq!(
            report.max_severity(),
            Some(crate::analysis::indicators::Severity::Low)
        );

        let json = report.to_json().unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["headers"]["machine"], "x86");
        assert_eq!(value["exports"]["dll_name"], "test.dll");
        assert_eq!(value["tool"]["name"], "pescope");
    }

    #[test]
    fn rejects_non_pe_data() {
        assert!(Pe::parse(b"hello world").is_err());
        assert!(Pe::parse(&[]).is_err());
    }

    /// Malware is often truncated or corrupted on purpose. No input may
    /// panic, and every truncation must produce either a report or an
    /// error value.
    #[test]
    fn survives_truncation_and_header_mutation() {
        use crate::{Report, ReportOptions};

        let image = test_image();
        let options = ReportOptions {
            extract_strings: false,
            ..ReportOptions::default()
        };

        for length in 0..image.len() {
            let _ = Report::build(
                std::path::Path::new("truncated.exe"),
                &image[..length],
                &options,
            );
        }

        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..200 {
            let mut mutated = image.clone();
            for _ in 0..8 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let index = ((state >> 33) as usize) % 0x200;
                mutated[index] ^= 1 << ((state >> 20) % 8);
            }
            let _ = Report::build(std::path::Path::new("mutated.exe"), &mutated, &options);
        }
    }
}
