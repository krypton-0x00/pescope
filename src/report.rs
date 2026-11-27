//! The serializable report.
//!
//! [`Report::build`] is the one-call entry point used by the CLI:
//!
//! ```no_run
//! use std::path::Path;
//! use pescope::{Report, ReportOptions};
//!
//! let data = std::fs::read("sample.exe")?;
//! let report = Report::build(Path::new("sample.exe"), &data, &ReportOptions::default())?;
//! println!("{}", report.to_json()?);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! Field names are part of the output contract, so downstream tools can
//! rely on them. Adding fields is backwards compatible; renaming is not.

use std::path::Path;

use serde::Serialize;

use crate::analysis::indicators::{self, Indicator, Severity};
use crate::analysis::strings::{self, StringsReport};
use crate::error::Result;
use crate::hash::{self, Hashes};
use crate::pe::certificate::{self, SignatureInfo};
use crate::pe::debug::DebugEntry;
use crate::pe::dotnet::{self, DotNetInfo};
use crate::pe::exports::ExportTable;
use crate::pe::headers::{self, DIRECTORY_NAMES};
use crate::pe::imports::ImportLibrary;
use crate::pe::load_config::LoadConfig;
use crate::pe::overlay::{self, Overlay};
use crate::pe::resources::ResourceEntry;
use crate::pe::rich::{self, RichHeader};
use crate::pe::sections::Section;
use crate::pe::tls::TlsCallback;
use crate::pe::Pe;
use crate::util::format_unix_timestamp;

#[derive(Debug, Clone)]
pub struct ReportOptions {
    pub extract_strings: bool,
    pub min_string_len: usize,
    pub max_strings: usize,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            extract_strings: true,
            min_string_len: 5,
            max_strings: 20_000,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    pub path: String,
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DirectoryInfo {
    pub name: &'static str,
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct Headers {
    pub format: &'static str,
    pub kind: &'static str,
    pub machine: String,
    pub machine_id: u16,
    pub subsystem: String,
    pub subsystem_id: u16,
    pub timestamp: u32,
    pub timestamp_utc: Option<String>,
    pub entry_point_rva: u32,
    /// Name of the section containing the entry point, if any.
    pub entry_point_section: Option<String>,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub checksum: u32,
    pub linker_version: String,
    pub os_version: String,
    pub subsystem_version: String,
    pub characteristics: Vec<&'static str>,
    pub dll_characteristics: Vec<&'static str>,
    pub dotnet: bool,
    /// Only directories that are actually present are listed.
    pub data_directories: Vec<DirectoryInfo>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: ToolInfo,
    pub file: FileInfo,
    pub hashes: Hashes,
    pub headers: Headers,
    pub sections: Vec<Section>,
    pub imports: Vec<ImportLibrary>,
    pub delay_imports: Vec<ImportLibrary>,
    pub exports: Option<ExportTable>,
    pub resources: Vec<ResourceEntry>,
    pub tls_callbacks: Vec<TlsCallback>,
    pub debug: Vec<DebugEntry>,
    pub load_config: Option<LoadConfig>,
    pub rich_header: Option<RichHeader>,
    pub overlay: Option<Overlay>,
    pub signature: SignatureInfo,
    pub dotnet: Option<DotNetInfo>,
    pub strings: StringsReport,
    pub indicators: Vec<Indicator>,
    /// Non-fatal problems encountered while parsing individual directories.
    pub warnings: Vec<String>,
}

impl Report {
    pub fn build(path: &Path, data: &[u8], options: &ReportOptions) -> Result<Self> {
        let pe = Pe::parse(data)?;
        let mut warnings = Vec::new();

        for section in &pe.sections {
            let end = u64::from(section.raw_pointer) + u64::from(section.raw_size);
            if end > data.len() as u64 {
                warnings.push(format!(
                    "section {} raw data extends past end of file ({} > {} bytes)",
                    section.name,
                    end,
                    data.len()
                ));
            }
        }

        let imports = capture(&mut warnings, "imports", pe.imports()).unwrap_or_default();
        let delay_imports =
            capture(&mut warnings, "delay imports", pe.delay_imports()).unwrap_or_default();
        let exports = capture(&mut warnings, "exports", pe.exports()).flatten();
        let resources = capture(&mut warnings, "resources", pe.resources()).unwrap_or_default();
        let tls_callbacks = capture(&mut warnings, "TLS", pe.tls_callbacks()).unwrap_or_default();
        let debug =
            capture(&mut warnings, "debug directory", pe.debug_entries()).unwrap_or_default();
        let load_config = pe.load_config();

        let rich_header = rich::parse(data, pe.dos.e_lfanew as usize);
        let overlay = overlay::parse(&pe);
        let signature = certificate::parse(&pe);
        let dotnet = dotnet::parse(&pe);

        let mut hashes = hash::file_hashes(data);
        hashes.imphash = hash::imphash(&imports);
        hashes.rich_header_md5 = rich_header.as_ref().map(|rich| rich.md5.clone());

        let headers = build_headers(&pe, dotnet.is_some());
        let sections = pe.sections.clone();

        let strings = if options.extract_strings {
            strings::analyze(data, options.min_string_len, options.max_strings)
        } else {
            StringsReport {
                enabled: false,
                ..StringsReport::default()
            }
        };

        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.display().to_string());

        let mut report = Self {
            tool: ToolInfo {
                name: "pescope",
                version: env!("CARGO_PKG_VERSION"),
            },
            file: FileInfo {
                path: path.display().to_string(),
                name,
                size: data.len() as u64,
            },
            hashes,
            headers,
            sections,
            imports,
            delay_imports,
            exports,
            resources,
            tls_callbacks,
            debug,
            load_config,
            rich_header,
            overlay,
            signature,
            dotnet,
            strings,
            indicators: Vec::new(),
            warnings,
        };
        report.indicators = indicators::evaluate(&report);
        Ok(report)
    }

    /// Highest severity across all indicators, if there are any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.indicators
            .iter()
            .map(|indicator| indicator.severity)
            .max()
    }

    /// Pretty-printed JSON with a trailing newline.
    pub fn to_json(&self) -> serde_json::Result<String> {
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        Ok(json)
    }
}

fn build_headers(pe: &Pe<'_>, is_dotnet: bool) -> Headers {
    let optional = &pe.optional;
    let entry_point = optional.address_of_entry_point;
    let entry_point_section = pe
        .sections
        .iter()
        .find(|section| {
            let start = u64::from(section.virtual_address);
            let end = start.saturating_add(section.memory_size());
            u64::from(entry_point) >= start && u64::from(entry_point) < end
        })
        .map(|section| section.name.clone())
        .filter(|name| !name.is_empty());

    Headers {
        format: if pe.is_64() { "PE32+" } else { "PE32" },
        kind: if pe.is_dll() { "DLL" } else { "EXE" },
        machine: headers::machine_name(pe.coff.machine),
        machine_id: pe.coff.machine,
        subsystem: headers::subsystem_name(optional.subsystem),
        subsystem_id: optional.subsystem,
        timestamp: pe.coff.timestamp,
        timestamp_utc: (pe.coff.timestamp != 0).then(|| format_unix_timestamp(pe.coff.timestamp)),
        entry_point_rva: entry_point,
        entry_point_section,
        image_base: optional.image_base,
        section_alignment: optional.section_alignment,
        file_alignment: optional.file_alignment,
        size_of_image: optional.size_of_image,
        size_of_headers: optional.size_of_headers,
        checksum: optional.checksum,
        linker_version: format!(
            "{}.{}",
            optional.major_linker_version, optional.minor_linker_version
        ),
        os_version: format!(
            "{}.{}",
            optional.major_os_version, optional.minor_os_version
        ),
        subsystem_version: format!(
            "{}.{}",
            optional.major_subsystem_version, optional.minor_subsystem_version
        ),
        characteristics: headers::file_characteristics_flags(pe.coff.characteristics),
        dll_characteristics: headers::dll_characteristics_flags(optional.dll_characteristics),
        dotnet: is_dotnet,
        data_directories: optional
            .data_directories
            .iter()
            .enumerate()
            .filter(|(_, directory)| directory.virtual_address != 0)
            .map(|(index, directory)| DirectoryInfo {
                name: DIRECTORY_NAMES.get(index).copied().unwrap_or("UNKNOWN"),
                virtual_address: directory.virtual_address,
                size: directory.size,
            })
            .collect(),
    }
}

/// Turn a failed directory parse into a warning instead of aborting the
/// whole report. Malware frequently has corrupted directories, and the
/// remaining data is still worth showing.
fn capture<T>(warnings: &mut Vec<String>, label: &str, result: Result<T>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(err) => {
            warnings.push(format!("{label}: {err}"));
            None
        }
    }
}
