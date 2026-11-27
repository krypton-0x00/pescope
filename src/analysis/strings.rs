//! String extraction and lightweight classification.
//!
//! Extracted strings are deduplicated and counted, which keeps reports
//! small on binaries full of repeated error messages. The classifier then
//! tags strings an analyst usually pivots on: URLs, IPs, registry keys,
//! dropped file paths and command lines.

use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::util::truncate;

const MIN_CLASSIFY_LENGTH: usize = 4;
const MAX_VALUE_LENGTH: usize = 300;

#[derive(Debug, Clone, Serialize)]
pub struct ExtractedString {
    pub offset: u64,
    pub value: String,
    /// How often this exact string appears in the file.
    pub occurrences: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct InterestingString {
    pub offset: u64,
    pub value: String,
    pub tags: Vec<&'static str>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct StringsReport {
    /// False when extraction was disabled on the command line.
    pub enabled: bool,
    pub ascii: Vec<ExtractedString>,
    pub utf16: Vec<ExtractedString>,
    pub interesting: Vec<InterestingString>,
}

/// Extract ASCII and UTF-16LE strings and classify the interesting ones.
pub fn analyze(data: &[u8], min_len: usize, max_strings: usize) -> StringsReport {
    let mut ascii = Collector::new(max_strings);
    scan_ascii(data, min_len, &mut ascii);
    let mut utf16 = Collector::new(max_strings);
    scan_utf16(data, min_len, &mut utf16);

    let mut interesting = Vec::new();
    let mut seen = HashSet::new();
    for found in ascii.items.iter().chain(utf16.items.iter()) {
        if found.value.len() < MIN_CLASSIFY_LENGTH || !seen.insert(found.value.as_str()) {
            continue;
        }
        let tags = classify(&found.value);
        if !tags.is_empty() {
            interesting.push(InterestingString {
                offset: found.offset,
                value: truncate(&found.value, MAX_VALUE_LENGTH),
                tags,
            });
        }
    }

    StringsReport {
        enabled: true,
        ascii: ascii.items,
        utf16: utf16.items,
        interesting,
    }
}

struct Collector {
    items: Vec<ExtractedString>,
    index: HashMap<String, usize>,
    max: usize,
}

impl Collector {
    fn new(max: usize) -> Self {
        Self {
            items: Vec::new(),
            index: HashMap::new(),
            max,
        }
    }

    fn push(&mut self, offset: usize, value: String) {
        if let Some(&existing) = self.index.get(&value) {
            self.items[existing].occurrences += 1;
            return;
        }
        if self.items.len() >= self.max {
            return;
        }
        self.index.insert(value.clone(), self.items.len());
        self.items.push(ExtractedString {
            offset: offset as u64,
            value,
            occurrences: 1,
        });
    }
}

fn scan_ascii(data: &[u8], min_len: usize, collector: &mut Collector) {
    let mut index = 0;
    while index < data.len() {
        if !is_printable(data[index]) {
            index += 1;
            continue;
        }
        let start = index;
        while index < data.len() && is_printable(data[index]) {
            index += 1;
        }
        if index - start >= min_len {
            let value = String::from_utf8_lossy(&data[start..index]).to_string();
            collector.push(start, value);
        }
    }
}

/// UTF-16LE runs of ASCII characters, i.e. printable bytes followed by a
/// zero byte. Scanning every byte offset catches unaligned strings.
fn scan_utf16(data: &[u8], min_len: usize, collector: &mut Collector) {
    let mut index = 0;
    while index + 1 < data.len() {
        if !(is_printable(data[index]) && data[index + 1] == 0) {
            index += 1;
            continue;
        }
        let start = index;
        let mut value = String::new();
        while index + 1 < data.len() && is_printable(data[index]) && data[index + 1] == 0 {
            value.push(data[index] as char);
            index += 2;
        }
        if value.len() >= min_len {
            collector.push(start, value);
        }
    }
}

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// Return every classification tag that applies to `value`.
///
/// To teach the tool a new pattern, add one branch here; it will show up
/// in `strings.interesting` and can then be used by an indicator rule.
pub fn classify(value: &str) -> Vec<&'static str> {
    let mut tags = Vec::new();
    let lower = value.to_ascii_lowercase();

    if ["http://", "https://", "ftp://", "ws://", "wss://"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        tags.push("url");
    }
    if is_ipv4(value) {
        tags.push("ipv4");
    }
    if is_email(&lower) {
        tags.push("email");
    }
    if is_registry_key(&lower) {
        tags.push("registry_key");
    }
    if is_file_path(&lower) {
        tags.push("file_path");
    }
    if is_command(&lower) {
        tags.push("command");
    }
    if lower.contains("-encodedcommand") || lower.contains("-enc ") || lower.contains("-enc\"") {
        tags.push("encoded_command");
    }
    if is_base64_like(value) {
        tags.push("base64_like");
    }

    tags
}

fn is_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            !part.is_empty()
                && part.len() <= 3
                && part.bytes().all(|byte| byte.is_ascii_digit())
                && part.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
        })
}

fn is_email(lower: &str) -> bool {
    if lower.len() > 320 || lower.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((user, domain)) = lower.split_once('@') else {
        return false;
    };
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._%+-".contains(c))
    {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
        && labels
            .last()
            .map(|tld| tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic()))
            .unwrap_or(false)
}

fn is_registry_key(lower: &str) -> bool {
    lower.starts_with("hkey_")
        || lower.starts_with("hklm\\")
        || lower.starts_with("hkcu\\")
        || lower.starts_with("hkcr\\")
        || lower.starts_with("hku\\")
        || lower.starts_with("\\registry\\")
        || lower.starts_with("software\\microsoft")
}

fn is_file_path(lower: &str) -> bool {
    const EXTENSIONS: &[&str] = &[
        ".exe", ".dll", ".sys", ".scr", ".cpl", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js",
        ".jse", ".hta", ".lnk", ".jar", ".iso", ".img", ".doc", ".docm", ".xls", ".xlsm", ".pdf",
    ];
    if !lower.contains('\\') && !lower.contains('/') {
        return false;
    }
    if lower.starts_with("c:\\")
        || lower.starts_with("\\\\")
        || lower.starts_with("%appdata%")
        || lower.starts_with("%temp%")
        || lower.starts_with("%programdata%")
    {
        return true;
    }
    EXTENSIONS
        .iter()
        .any(|extension| lower.ends_with(extension))
}

fn is_command(lower: &str) -> bool {
    const MARKERS: &[&str] = &[
        "powershell",
        "cmd.exe",
        "wscript",
        "cscript",
        "mshta",
        "rundll32",
        "regsvr32",
        "certutil",
        "bitsadmin",
        "schtasks",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

fn is_base64_like(value: &str) -> bool {
    value.len() >= 40
        && value.len() % 4 == 0
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        && value.bytes().any(|byte| matches!(byte, b'+' | b'/' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_analyst_pivots() {
        assert!(classify("http://evil.test/gate.php").contains(&"url"));
        assert!(classify("185.220.101.5").contains(&"ipv4"));
        assert!(classify("analyst@example.com").contains(&"email"));
        assert!(
            classify("HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
                .contains(&"registry_key")
        );
        assert!(classify("C:\\Users\\Public\\payload.exe").contains(&"file_path"));
        assert!(classify("powershell -enc SQBFAFgA").contains(&"command"));
        assert!(classify("powershell -enc SQBFAFgA").contains(&"encoded_command"));
        assert!(classify("powershell.exe").contains(&"command"));
        assert!(classify("not a pivot").is_empty());
        assert!(!classify("IM@AJACDCIDI____.,++>________").contains(&"email"));
    }

    #[test]
    fn rejects_fake_ipv4() {
        assert!(!is_ipv4("999.1.1.1"));
        assert!(!is_ipv4("1.2.3"));
        assert!(!is_ipv4("version 1.2.3.4"));
    }

    #[test]
    fn extracts_and_deduplicates() {
        let data = b"\x00hello\x00hello\x00\xff\xfeh\x00e\x00y\x00\x00\x00http://x.test\x00";
        let report = analyze(data, 3, 100);
        let hello = report
            .ascii
            .iter()
            .find(|item| item.value == "hello")
            .expect("hello");
        assert_eq!(hello.occurrences, 2);
        assert!(report.utf16.iter().any(|item| item.value == "hey"));
        assert!(report
            .interesting
            .iter()
            .any(|item| item.value == "http://x.test"));
        assert!(report.enabled);
    }

    #[test]
    fn honours_max_strings() {
        let data = b"\x00aaa\x00bbb\x00ccc\x00";
        let report = analyze(data, 3, 2);
        assert_eq!(report.ascii.len(), 2);
    }
}
