//! Indicator-of-compromise style heuristics.
//!
//! Rules run on the finished [`Report`], not on raw bytes. That keeps them
//! easy to read and easy to extend: add a function to [`evaluate`], or add
//! an entry to [`API_GROUPS`], and the new indicator automatically appears
//! in both the JSON and the text report.
//!
//! These are triage hints, not verdicts. Every rule explains itself in the
//! `detail` field so an analyst can judge it.

use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::pe::imports::ImportLibrary;
use crate::report::Report;
use crate::util::truncate;

/// Section names used by well-known packers/protectors.
const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", "upx!", ".aspack", ".adata", ".nsp0", ".nsp1", ".nsp2", ".petite",
    ".themida", ".vmp0", ".vmp1", ".enigma1", ".enigma2", ".mpress1", ".mpress2", "pec1", "pec2",
    ".packed", ".boom", ".ccg", ".gentee", ".svkp", ".winlice",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Indicator {
    pub id: &'static str,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// A group of related imports whose co-occurrence is meaningful.
struct ApiGroup {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    /// How many APIs from `apis` must be present to raise the indicator.
    min_hits: usize,
    apis: &'static [&'static str],
}

const API_GROUPS: &[ApiGroup] = &[
    ApiGroup {
        id: "process_injection_apis",
        severity: Severity::High,
        title: "Process injection API pattern",
        min_hits: 2,
        apis: &[
            "VirtualAllocEx",
            "WriteProcessMemory",
            "CreateRemoteThread",
            "NtUnmapViewOfSection",
            "QueueUserAPC",
            "SetThreadContext",
            "RtlCreateUserThread",
            "NtCreateThreadEx",
        ],
    },
    ApiGroup {
        id: "anti_debug_apis",
        severity: Severity::Medium,
        title: "Anti-debugging API pattern",
        min_hits: 2,
        apis: &[
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "NtSetInformationThread",
            "OutputDebugStringA",
            "OutputDebugStringW",
            "QueryPerformanceCounter",
            "GetTickCount",
        ],
    },
    ApiGroup {
        id: "keylogging_apis",
        severity: Severity::High,
        title: "Keystroke capture APIs",
        min_hits: 1,
        apis: &[
            "SetWindowsHookExA",
            "SetWindowsHookExW",
            "GetAsyncKeyState",
            "GetKeyState",
            "RegisterHotKey",
        ],
    },
    ApiGroup {
        id: "credential_access_apis",
        severity: Severity::High,
        title: "Credential access APIs",
        min_hits: 1,
        apis: &[
            "MiniDumpWriteDump",
            "LsaOpenPolicy",
            "CredEnumerateA",
            "CredEnumerateW",
            "CryptUnprotectData",
            "SamQueryInformationUser",
        ],
    },
    ApiGroup {
        id: "networking_apis",
        severity: Severity::Low,
        title: "Network communication APIs",
        min_hits: 2,
        apis: &[
            "InternetOpenA",
            "InternetOpenW",
            "InternetOpenUrlA",
            "InternetOpenUrlW",
            "HttpOpenRequestA",
            "HttpOpenRequestW",
            "WinHttpOpen",
            "WinHttpConnect",
            "URLDownloadToFileA",
            "URLDownloadToFileW",
            "WSAStartup",
            "socket",
            "connect",
            "send",
            "recv",
        ],
    },
    ApiGroup {
        id: "persistence_apis",
        severity: Severity::Medium,
        title: "Persistence-related APIs",
        min_hits: 2,
        apis: &[
            "RegCreateKeyExA",
            "RegCreateKeyExW",
            "RegSetValueExA",
            "RegSetValueExW",
            "CreateServiceA",
            "CreateServiceW",
            "StartServiceA",
            "StartServiceW",
            "ChangeServiceConfigA",
        ],
    },
    ApiGroup {
        id: "privilege_apis",
        severity: Severity::Medium,
        title: "Token and privilege manipulation",
        min_hits: 2,
        apis: &[
            "OpenProcessToken",
            "LookupPrivilegeValueA",
            "LookupPrivilegeValueW",
            "AdjustTokenPrivileges",
            "ImpersonateLoggedOnUser",
        ],
    },
    ApiGroup {
        id: "crypto_apis",
        severity: Severity::Info,
        title: "Cryptography APIs",
        min_hits: 2,
        apis: &[
            "CryptAcquireContextA",
            "CryptAcquireContextW",
            "CryptGenKey",
            "CryptEncrypt",
            "CryptDecrypt",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "BCryptGenerateSymmetricKey",
        ],
    },
    ApiGroup {
        id: "dynamic_loading_apis",
        severity: Severity::Info,
        title: "Runtime library loading",
        min_hits: 1,
        apis: &[
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
        ],
    },
    ApiGroup {
        id: "execution_apis",
        severity: Severity::Info,
        title: "Child process execution APIs",
        min_hits: 2,
        apis: &[
            "WinExec",
            "ShellExecuteA",
            "ShellExecuteW",
            "CreateProcessA",
            "CreateProcessW",
            "CreateProcessAsUserA",
        ],
    },
];

pub fn evaluate(report: &Report) -> Vec<Indicator> {
    let mut indicators = Vec::new();

    check_sections(report, &mut indicators);
    check_headers(report, &mut indicators);
    check_imports(report, &mut indicators);
    check_strings(report, &mut indicators);
    check_misc(report, &mut indicators);

    // Highest severity first; sort is stable, so rule order is preserved
    // within a severity band.
    indicators.sort_by_key(|indicator| std::cmp::Reverse(indicator.severity));
    indicators
}

fn check_sections(report: &Report, out: &mut Vec<Indicator>) {
    let packed: Vec<&str> = report
        .sections
        .iter()
        .filter(|section| {
            PACKER_SECTION_NAMES
                .iter()
                .any(|name| section.name.eq_ignore_ascii_case(name))
        })
        .map(|section| section_label(&section.name))
        .collect();
    if !packed.is_empty() {
        push(
            out,
            "packer_section_name",
            Severity::High,
            "Known packer/protector section name",
            format!("sections: {}", packed.join(", ")),
        );
    }

    let high_entropy: Vec<String> = report
        .sections
        .iter()
        .filter(|section| section.raw_size >= 512 && section.entropy >= 7.2)
        .map(|section| format!("{} ({:.2})", section_label(&section.name), section.entropy))
        .collect();
    if !high_entropy.is_empty() {
        push(
            out,
            "high_entropy_sections",
            Severity::Medium,
            "High-entropy section data",
            format!(
                "compressed or encrypted content possible: {}",
                high_entropy.join(", ")
            ),
        );
    }

    let writable_executable: Vec<&str> = report
        .sections
        .iter()
        .filter(|section| section.has_flag("MEM_WRITE") && section.has_flag("MEM_EXECUTE"))
        .map(|section| section_label(&section.name))
        .collect();
    if !writable_executable.is_empty() {
        push(
            out,
            "writable_executable_sections",
            Severity::High,
            "Section is writable and executable",
            format!("sections: {}", writable_executable.join(", ")),
        );
    }

    let entry_point = report.headers.entry_point_rva;
    if entry_point != 0 && !report.sections.is_empty() {
        let inside_section = report.sections.iter().any(|section| {
            let start = u64::from(section.virtual_address);
            let end = start.saturating_add(section.memory_size());
            u64::from(entry_point) >= start && u64::from(entry_point) < end
        });
        if !inside_section {
            push(
                out,
                "entry_point_outside_sections",
                Severity::High,
                "Entry point is not inside any section",
                format!("entry point RVA {entry_point:#x}"),
            );
        }
    }
}

fn check_headers(report: &Report, out: &mut Vec<Indicator>) {
    let timestamp = report.headers.timestamp;
    if timestamp == 0 {
        push(
            out,
            "zero_timestamp",
            Severity::Low,
            "Compile timestamp is zero",
            "the PE timestamp was erased or never set",
        );
    } else {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if u64::from(timestamp) > now.saturating_add(86_400) {
            push(
                out,
                "future_timestamp",
                Severity::Medium,
                "Compile timestamp is in the future",
                format!(
                    "timestamp {} is later than today; commonly faked",
                    report
                        .headers
                        .timestamp_utc
                        .clone()
                        .unwrap_or_else(|| timestamp.to_string())
                ),
            );
        } else if timestamp < 788_918_400 {
            push(
                out,
                "implausible_timestamp",
                Severity::Low,
                "Compile timestamp predates Windows 95",
                format!("timestamp {timestamp}"),
            );
        }
    }

    let mut missing = Vec::new();
    if !report.headers.dll_characteristics.contains(&"DYNAMIC_BASE") {
        missing.push("ASLR (DYNAMIC_BASE)");
    }
    if !report.headers.dll_characteristics.contains(&"NX_COMPAT") {
        missing.push("DEP (NX_COMPAT)");
    }
    if !missing.is_empty() {
        push(
            out,
            "weak_mitigations",
            Severity::Low,
            "Exploit mitigations are disabled",
            format!("missing: {}", missing.join(", ")),
        );
    }
}

fn check_imports(report: &Report, out: &mut Vec<Indicator>) {
    let index = ImportIndex::new(&report.imports);

    if report.imports.is_empty() && report.delay_imports.is_empty() {
        push(
            out,
            "no_imports",
            Severity::Medium,
            "No imports",
            "packed binaries and shellcode loaders often resolve APIs dynamically",
        );
    }

    for group in API_GROUPS {
        let hits = index.matches(group.apis);
        if hits.len() >= group.min_hits {
            push(
                out,
                group.id,
                group.severity,
                group.title,
                format!("{} matched: {}", hits.len(), hits.join(", ")),
            );
        }
    }
}

fn check_strings(report: &Report, out: &mut Vec<Indicator>) {
    if !report.strings.enabled {
        return;
    }

    let mut urls = Vec::new();
    let mut ips = Vec::new();
    let mut commands = Vec::new();
    let mut encoded_commands = Vec::new();
    let mut registry_keys = 0usize;

    for found in &report.strings.interesting {
        for tag in &found.tags {
            match *tag {
                "url" => urls.push(found.value.as_str()),
                "ipv4" => ips.push(found.value.as_str()),
                "command" => commands.push(found.value.as_str()),
                "encoded_command" => encoded_commands.push(found.value.as_str()),
                "registry_key" => registry_keys += 1,
                _ => {}
            }
        }
    }

    if !urls.is_empty() || !ips.is_empty() {
        push(
            out,
            "network_strings",
            Severity::Low,
            "Network indicators in strings",
            format!(
                "{} URL(s), {} IPv4 address(es); first: {}",
                urls.len(),
                ips.len(),
                summarize(urls.iter().chain(ips.iter()).copied())
            ),
        );
    }

    if !commands.is_empty() {
        push(
            out,
            "command_strings",
            Severity::Low,
            "Command execution strings",
            format!(
                "{} command line(s); first: {}",
                commands.len(),
                summarize(commands.iter().copied())
            ),
        );
    }

    if !encoded_commands.is_empty() {
        push(
            out,
            "encoded_command",
            Severity::High,
            "Encoded command line",
            format!(
                "{} match(es); first: {}",
                encoded_commands.len(),
                summarize(encoded_commands.iter().copied())
            ),
        );
    }

    if registry_keys > 0 {
        push(
            out,
            "registry_strings",
            Severity::Low,
            "Registry paths in strings",
            format!("{registry_keys} registry key/prefix string(s)"),
        );
    }
}

fn check_misc(report: &Report, out: &mut Vec<Indicator>) {
    if !report.tls_callbacks.is_empty() {
        push(
            out,
            "tls_callbacks",
            Severity::Medium,
            "TLS callbacks present",
            format!(
                "{} callback(s) run before the entry point",
                report.tls_callbacks.len()
            ),
        );
    }

    if let Some(overlay) = &report.overlay {
        push(
            out,
            "overlay_data",
            Severity::Low,
            "Data appended after the last section",
            format!(
                "{} bytes at offset {:#x}, entropy {:.2}",
                overlay.size, overlay.offset, overlay.entropy
            ),
        );
    }

    if !report.signature.present {
        push(
            out,
            "unsigned",
            Severity::Info,
            "No Authenticode signature",
            "the certificate table is empty or missing (signature is not verified by pescope)",
        );
    }

    if let Some(dotnet) = &report.dotnet {
        push(
            out,
            "dotnet_assembly",
            Severity::Info,
            "Managed .NET assembly",
            format!(
                "CLR {} metadata, entry point token {:#x}",
                dotnet.runtime_version, dotnet.entry_point_token
            ),
        );
    }

    if let Some(config) = &report.load_config {
        if config
            .guard_flags
            .iter()
            .any(|flag| flag.starts_with("CF_"))
        {
            push(
                out,
                "control_flow_guard",
                Severity::Info,
                "Control Flow Guard metadata present",
                format!(
                    "{} guarded function(s) [{}]",
                    config.guard_cf_function_count,
                    config.guard_flags.join(", ")
                ),
            );
        }
    }
}

/// Fast lookup of imported API names, case-insensitive.
struct ImportIndex {
    names: HashSet<String>,
}

impl ImportIndex {
    fn new(libraries: &[ImportLibrary]) -> Self {
        let mut names = HashSet::new();
        for library in libraries {
            for function in &library.functions {
                if let Some(name) = &function.name {
                    names.insert(name.to_ascii_lowercase());
                }
            }
        }
        Self { names }
    }

    fn matches<'b>(&self, candidates: &'b [&'b str]) -> Vec<&'b str> {
        candidates
            .iter()
            .copied()
            .filter(|candidate| self.names.contains(&candidate.to_ascii_lowercase()))
            .collect()
    }
}

fn push(
    out: &mut Vec<Indicator>,
    id: &'static str,
    severity: Severity,
    title: impl Into<String>,
    detail: impl Into<String>,
) {
    out.push(Indicator {
        id,
        severity,
        title: title.into(),
        detail: detail.into(),
    });
}

fn section_label(name: &str) -> &str {
    if name.is_empty() {
        "<unnamed>"
    } else {
        name
    }
}

fn summarize<'a>(values: impl Iterator<Item = &'a str>) -> String {
    let mut out = Vec::new();
    for value in values.take(3) {
        out.push(truncate(value, 120));
    }
    if out.is_empty() {
        "none".to_string()
    } else {
        out.join(" | ")
    }
}
