//! Human-readable text rendering of a [`Report`].
//!
//! JSON is the machine interface; this module is for the terminal.

use std::fmt::Write as _;

use crate::analysis::indicators::Severity;
use crate::report::Report;
use crate::util::truncate;

const RULE: &str = "------------------------------------------------------------";
const MAX_IMPORT_NAMES: usize = 12;
const MAX_LISTED_RESOURCES: usize = 10;
const MAX_LISTED_STRINGS: usize = 15;

pub fn to_text(report: &Report) -> String {
    let mut out = String::new();

    let _ = writeln!(
        out,
        "pescope {}  |  {}",
        report.tool.version, report.file.path
    );
    let _ = writeln!(out, "{RULE}");

    let _ = writeln!(
        out,
        "File        {} ({})",
        report.file.name,
        human_size(report.file.size)
    );
    let _ = writeln!(
        out,
        "Type        {} {}  {}  {}",
        report.headers.format,
        report.headers.kind,
        report.headers.machine,
        report.headers.subsystem
    );
    let _ = writeln!(
        out,
        "Compiled    {}",
        report
            .headers
            .timestamp_utc
            .clone()
            .unwrap_or_else(|| "not set".to_string())
    );
    let _ = writeln!(
        out,
        "Entry       0x{:08x}{}",
        report.headers.entry_point_rva,
        match &report.headers.entry_point_section {
            Some(section) => format!("  ({})", section_label(section)),
            None => String::new(),
        }
    );
    let _ = writeln!(
        out,
        "Image       base 0x{:x}, {} sections, linker {}",
        report.headers.image_base,
        report.sections.len(),
        report.headers.linker_version
    );
    if let Some(dotnet) = &report.dotnet {
        let _ = writeln!(
            out,
            ".NET        {}  entry token 0x{:x}  [{}]",
            dotnet.runtime_version,
            dotnet.entry_point_token,
            dotnet.flags.join(", ")
        );
    }

    write_hashes(report, &mut out);
    write_sections(report, &mut out);
    write_imports(report, &mut out);
    write_exports(report, &mut out);
    write_resources(report, &mut out);
    write_debug(report, &mut out);
    write_load_config(report, &mut out);
    write_signature(report, &mut out);
    write_strings(report, &mut out);
    write_indicators(report, &mut out);
    write_warnings(report, &mut out);

    out
}

fn write_hashes(report: &Report, out: &mut String) {
    let _ = writeln!(out, "\nHashes");
    let _ = writeln!(out, "  md5       {}", report.hashes.md5);
    let _ = writeln!(out, "  sha1      {}", report.hashes.sha1);
    let _ = writeln!(out, "  sha256    {}", report.hashes.sha256);
    let _ = writeln!(
        out,
        "  imphash   {}",
        report.hashes.imphash.as_deref().unwrap_or("-")
    );
    let _ = writeln!(
        out,
        "  rich md5  {}",
        report.hashes.rich_header_md5.as_deref().unwrap_or("-")
    );
}

fn write_sections(report: &Report, out: &mut String) {
    let _ = writeln!(out, "\nSections ({})", report.sections.len());
    let _ = writeln!(
        out,
        "  {:<10} {:>10} {:>9} {:>9} {:>7}  FLAGS",
        "NAME", "VA", "VSIZE", "RAW", "ENTROPY"
    );
    for section in &report.sections {
        let _ = writeln!(
            out,
            "  {:<10} {:>10} {:>9} {:>9} {:>7.2}  {}",
            section_label(&section.name),
            format!("0x{:x}", section.virtual_address),
            format!("0x{:x}", section.virtual_size),
            format!("0x{:x}", section.raw_size),
            section.entropy,
            section.flags.join("|")
        );
    }

    if let Some(overlay) = &report.overlay {
        let _ = writeln!(
            out,
            "  overlay: {} at 0x{:x}, entropy {:.2}",
            human_size(overlay.size),
            overlay.offset,
            overlay.entropy
        );
    }
    if !report.tls_callbacks.is_empty() {
        let callbacks: Vec<String> = report
            .tls_callbacks
            .iter()
            .map(|callback| format!("0x{:x}", callback.virtual_address))
            .collect();
        let _ = writeln!(out, "  TLS callbacks: {}", callbacks.join(", "));
    }
}

fn write_imports(report: &Report, out: &mut String) {
    let total_functions: usize = report
        .imports
        .iter()
        .map(|library| library.functions.len())
        .sum();
    let _ = writeln!(
        out,
        "\nImports ({} libraries, {} functions)",
        report.imports.len(),
        total_functions
    );
    if report.imports.is_empty() {
        let _ = writeln!(out, "  none");
    }
    for library in &report.imports {
        let _ = writeln!(out, "  {} ({})", library.name, library.functions.len());
        let names: Vec<String> = library
            .functions
            .iter()
            .take(MAX_IMPORT_NAMES)
            .map(|function| match (&function.name, function.ordinal) {
                (Some(name), _) => name.clone(),
                (None, Some(ordinal)) => format!("#{ordinal}"),
                (None, None) => "?".to_string(),
            })
            .collect();
        let mut line = format!("    {}", names.join(", "));
        if library.functions.len() > MAX_IMPORT_NAMES {
            let _ = write!(
                line,
                "  (+{} more)",
                library.functions.len() - MAX_IMPORT_NAMES
            );
        }
        let _ = writeln!(out, "{line}");
    }

    if !report.delay_imports.is_empty() {
        let _ = writeln!(
            out,
            "\nDelay-loaded imports ({})",
            report.delay_imports.len()
        );
        for library in &report.delay_imports {
            let _ = writeln!(out, "  {} ({})", library.name, library.functions.len());
        }
    }
}

fn write_exports(report: &Report, out: &mut String) {
    let Some(exports) = &report.exports else {
        return;
    };
    let _ = writeln!(
        out,
        "\nExports ({}, {} functions)",
        exports.dll_name.as_deref().unwrap_or("unnamed"),
        exports.functions.len()
    );
    for function in exports.functions.iter().take(40) {
        let name = function.name.as_deref().unwrap_or("<unnamed>");
        match &function.forwarder {
            Some(target) => {
                let _ = writeln!(out, "  {name} @{} -> {target}", function.ordinal);
            }
            None => {
                let _ = writeln!(
                    out,
                    "  {name} @{} rva 0x{:x}",
                    function.ordinal, function.rva
                );
            }
        }
    }
    if exports.functions.len() > 40 {
        let _ = writeln!(out, "  ... ({} more)", exports.functions.len() - 40);
    }
}

fn write_resources(report: &Report, out: &mut String) {
    let _ = writeln!(out, "\nResources ({})", report.resources.len());
    if report.resources.is_empty() {
        let _ = writeln!(out, "  none");
    }
    for entry in report.resources.iter().take(MAX_LISTED_RESOURCES) {
        let _ = writeln!(
            out,
            "  {:<40} {:>9}  entropy {:.2}",
            entry.path,
            human_size(u64::from(entry.size)),
            entry.entropy
        );
    }
    if report.resources.len() > MAX_LISTED_RESOURCES {
        let _ = writeln!(
            out,
            "  ... ({} more)",
            report.resources.len() - MAX_LISTED_RESOURCES
        );
    }
}

fn write_debug(report: &Report, out: &mut String) {
    let pdbs: Vec<&str> = report
        .debug
        .iter()
        .filter_map(|entry| entry.pdb.as_ref().map(|pdb| pdb.path.as_str()))
        .collect();
    if pdbs.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nDebug / PDB");
    for path in pdbs {
        let _ = writeln!(out, "  {path}");
    }
}

fn write_load_config(report: &Report, out: &mut String) {
    let Some(config) = &report.load_config else {
        return;
    };
    let _ = writeln!(out, "\nLoad config");
    if let Some(cookie) = config.security_cookie_rva {
        let _ = writeln!(out, "  security cookie    RVA {cookie:#x}");
    }
    if let Some(table) = config.se_handler_table_rva {
        let _ = writeln!(
            out,
            "  SafeSEH            {} handler(s) at RVA {table:#x}",
            config.se_handler_count
        );
    }
    if config.guard_cf_check_rva.is_some()
        || config.guard_cf_function_count > 0
        || !config.guard_flags.is_empty()
    {
        let _ = writeln!(
            out,
            "  Control Flow Guard {} function(s){}",
            config.guard_cf_function_count,
            if config.guard_flags.is_empty() {
                String::new()
            } else {
                format!("  [{}]", config.guard_flags.join(", "))
            }
        );
    }
}

fn write_signature(report: &Report, out: &mut String) {
    let _ = writeln!(out, "\nSignature");
    if !report.signature.present {
        let _ = writeln!(out, "  none");
        return;
    }
    let _ = writeln!(
        out,
        "  {} certificate(s) (not validated)",
        report.signature.certificates.len()
    );
    for certificate in &report.signature.certificates {
        let _ = writeln!(
            out,
            "  type {} rev {}  sha256 {}",
            certificate.certificate_type,
            certificate.revision,
            &certificate.sha256[..16.min(certificate.sha256.len())]
        );
    }
}

fn write_strings(report: &Report, out: &mut String) {
    if !report.strings.enabled {
        let _ = writeln!(out, "\nStrings\n  disabled");
        return;
    }
    let _ = writeln!(
        out,
        "\nStrings ({} ascii, {} utf-16, {} interesting)",
        report.strings.ascii.len(),
        report.strings.utf16.len(),
        report.strings.interesting.len()
    );
    for found in report.strings.interesting.iter().take(MAX_LISTED_STRINGS) {
        let _ = writeln!(
            out,
            "  [{:<22}] {}",
            found.tags.join(","),
            truncate(&found.value, 100)
        );
    }
    if report.strings.interesting.len() > MAX_LISTED_STRINGS {
        let _ = writeln!(
            out,
            "  ... ({} more; see JSON for the full list)",
            report.strings.interesting.len() - MAX_LISTED_STRINGS
        );
    }
}

fn write_indicators(report: &Report, out: &mut String) {
    let count = |severity: Severity| {
        report
            .indicators
            .iter()
            .filter(|indicator| indicator.severity == severity)
            .count()
    };
    let _ = writeln!(
        out,
        "\nIndicators ({} high, {} medium, {} low, {} info)",
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low),
        count(Severity::Info)
    );

    if report.indicators.is_empty() {
        let _ = writeln!(out, "  none raised");
        return;
    }
    for indicator in &report.indicators {
        let _ = writeln!(
            out,
            "  [{:<6}] {}  ({})",
            indicator.severity.label(),
            indicator.title,
            indicator.id
        );
        let _ = writeln!(out, "           {}", truncate(&indicator.detail, 160));
    }
}

fn write_warnings(report: &Report, out: &mut String) {
    if report.warnings.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nWarnings");
    for warning in &report.warnings {
        let _ = writeln!(out, "  {warning}");
    }
}

fn section_label(name: &str) -> &str {
    if name.is_empty() {
        "<unnamed>"
    } else {
        name
    }
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(2048), "2.0 KiB");
        assert_eq!(human_size(3 * 1024 * 1024), "3.0 MiB");
    }
}
