# pescope

**Static triage for Windows PE files** (`.exe`, `.dll`, `.sys`) with a clean,
JSON-first output that feeds other tools.

`pescope` never executes the sample: it reads the file, parses every PE
structure it understands, extracts strings, and scores a set of analyst
heuristics. It runs the same on Windows and Linux.

The code is intentionally small and modular: one file per PE structure, a
bounds-checked reader, and a rules engine you can extend in a few lines.

```
pescope 0.1.0  |  samples/nc.exe
------------------------------------------------------------
File        nc.exe (27.5 KiB)
Type        PE32 EXE  x86  WINDOWS_CUI
Compiled    1998-01-03 19:17:13 UTC
Entry       0x00014810
Image       base 0x400000, 3 sections, linker 5.0

Hashes
  md5       96ffbb3eb8bd80a57e50c729a758d747
  sha1      5e08388fe9079c0d0c1da4b89885f5d9eeed1f52
  sha256    e355a8decae502578e5bb649b4336b89b13c5daa07b2b23c6737989ecc0fa851
  imphash   0b6808317a67933fa4c676267e4faf5b
  rich md5  -

Sections (3)
  NAME               VA     VSIZE       RAW ENTROPY  FLAGS
  <unnamed>      0x1000    0xd000       0x0    0.00  CNT_UNINITIALIZED_DATA|MEM_EXECUTE|MEM_READ|MEM_WRITE
  ...
```

## Features

| Area | Details |
| --- | --- |
| Headers | PE32 / PE32+, machine, subsystem, EXE/DLL, linker + OS versions, checksum, image base, entry point and its section, all 16 data directories |
| File hashes | MD5, SHA-1, SHA-256, pefile-compatible **imphash**, **Rich header MD5** |
| Sections | RVA, virtual/raw sizes, entropy, decoded characteristics, per-section MD5 + SHA-256 |
| Imports | By name and by ordinal, one entry per library, plus **delay-load imports** |
| Exports | Ordinal base, names, RVAs, **forwarders** |
| Resources | Full type/name/language tree flattened to readable paths (`ICON/1/1033`) with size and entropy |
| Debug | CodeView **PDB path, GUID and age** (great for clustering builders) |
| Rich header | Decoded product/build IDs and usage counts |
| TLS | Callback list (code that runs before the entry point) |
| Load config | Security cookie RVA, SafeSEH handler table, Control Flow Guard flags and guarded function count |
| Overlay | Appended data after the last section, with size, entropy and MD5 |
| Signature | Authenticode certificate table presence and certificate SHA-256 (presence only, *not* trust validation) |
| .NET | CLR header: runtime version, flags, entry-point token |
| Strings | ASCII + UTF-16LE, deduplicated with occurrence counts, plus classified **interesting strings** (URLs, IPv4, emails, registry keys, file paths, command lines, encoded commands, base64-like blobs) |
| Indicators | 20+ severity-ranked heuristics: packer section names, W+X sections, high entropy, entry point outside sections, missing imports, TLS callbacks, timestamp anomalies, weak mitigations, process-injection / anti-debug / keylogging / credential-access API patterns, unsigned file, .NET, network/registry strings |
| Output | Pretty terminal report and stable JSON (stdout or `-o file.json`) |
| Automation | `--fail-on <low\|medium\|high>` exits with code 2, for CI and bulk triage loops |

## Build

```bash
cd pescope
cargo build --release
./target/release/pescope --help
```

A recent stable Rust toolchain (edition 2021) is enough. The only
dependencies are `clap`, `serde`/`serde_json`, and the hash crates
(`md-5`, `sha1`, `sha2`).

### Windows

Build natively with the MSVC toolchain (`cargo build --release`).

### Cross-compile from Linux

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install mingw-w64           # Debian/Ubuntu
cargo build --release --target x86_64-pc-windows-gnu
# -> target/x86_64-pc-windows-gnu/release/pescope.exe
```

## Usage

```bash
# Terminal report
pescope suspicious.exe

# JSON report for other tools
pescope suspicious.exe --format json -o suspicious.json

# Skip strings on very large files
pescope huge.dll --no-strings

# Raise the minimum string length / cap the number of strings
pescope sample.exe --min-string-len 8 --max-strings 5000

# Gate a pipeline on findings
pescope sample.exe --fail-on high || echo "high-severity indicators found"
```

All output goes to stdout unless `-o/--output` is set. Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | Report produced (even if indicators were raised) |
| `1` | I/O error, not a PE, or an unrecoverable parse error |
| `2` | `--fail-on` threshold reached |

### Querying the JSON

```bash
# high-severity findings only
jq '.indicators[] | select(.severity == "high")' report.json

# suspicious imported APIs, flattened
jq -r '.imports[] | .name as $lib | .functions[] | "\($lib)!\(.name // ("#" + (.ordinal|tostring)))"' report.json

# files with overlays and their hash
jq -r '. | select(.overlay) | "\(.hashes.sha256) \(.overlay.size)"' *.json
```

Note: addresses and sizes are numbers (not hex strings) in JSON; the text
report prints them as hex. File offsets in strings/resource/overlay entries
are byte offsets into the file.

## JSON shape

Trimmed example; the field names are stable and intended as an interface.

```json
{
  "tool": { "name": "pescope", "version": "0.1.0" },
  "file": { "path": "samples/nc.exe", "name": "nc.exe", "size": 28160 },
  "hashes": {
    "md5": "...", "sha1": "...", "sha256": "...",
    "imphash": "...", "rich_header_md5": null
  },
  "headers": {
    "format": "PE32", "kind": "EXE", "machine": "x86", "machine_id": 332,
    "subsystem": "WINDOWS_CUI", "subsystem_id": 3,
    "timestamp": 883804633, "timestamp_utc": "1998-01-03 19:17:13 UTC",
    "entry_point_rva": 83984, "entry_point_section": null,
    "image_base": 4194304, "section_alignment": 4096, "file_alignment": 512,
    "size_of_image": 90112, "checksum": 0, "linker_version": "5.0",
    "os_version": "4.0", "subsystem_version": "4.0",
    "characteristics": ["EXECUTABLE_IMAGE", "32BIT_MACHINE"],
    "dll_characteristics": [],
    "dotnet": false,
    "data_directories": [{ "name": "IMPORT", "virtual_address": 86016, "size": 40 }]
  },
  "sections": [{
    "name": ".text", "virtual_address": 4096, "virtual_size": 53248,
    "raw_pointer": 512, "raw_size": 27136, "entropy": 6.12,
    "md5": "...", "sha256": "...",
    "characteristics": 1610612768,
    "flags": ["CNT_INITIALIZED_DATA", "MEM_EXECUTE", "MEM_READ", "MEM_WRITE"]
  }],
  "imports": [{
    "name": "KERNEL32.DLL",
    "functions": [
      { "name": "LoadLibraryA", "ordinal": null },
      { "name": null, "ordinal": 19 }
    ]
  }],
  "delay_imports": [],
  "exports": { "dll_name": "test.dll", "ordinal_base": 1, "functions": [
    { "name": "Run", "ordinal": 1, "rva": 4096, "forwarder": null }
  ]},
  "resources": [{ "path": "ICON/1/1033", "rva": 155648, "size": 744, "entropy": 4.41 }],
  "tls_callbacks": [{ "virtual_address": 4198400, "rva": 4096 }],
  "debug": [{ "type_id": 2, "debug_type": "CODEVIEW", "size": 107,
              "timestamp": 1625709253,
              "pdb": { "guid": "AE621F31-...", "age": 1, "path": "C:\\build\\x.pdb" } }],
  "load_config": { "size": 148, "security_cookie_rva": 448488,
                   "se_handler_table_rva": null, "se_handler_count": 0,
                   "guard_cf_check_rva": 365328, "guard_cf_table_rva": null,
                   "guard_cf_function_count": 0,
                   "guard_flags": ["CF_INSTRUMENTED"] },
  "rich_header": { "md5": "...", "entries": [
    { "comp_id": 17104896, "product_id": 261, "build_id": 29806, "count": 3 }
  ]},
  "overlay": { "offset": 28160, "size": 42, "entropy": 4.21, "md5": "..." },
  "signature": { "present": false, "certificates": [] },
  "dotnet": null,
  "strings": {
    "enabled": true,
    "ascii": [{ "offset": 4096, "value": "kernel32.dll", "occurrences": 2 }],
    "utf16": [],
    "interesting": [{ "offset": 8192, "value": "http://example.test/gate.php", "tags": ["url"] }]
  },
  "indicators": [{
    "id": "writable_executable_sections", "severity": "high",
    "title": "Section is writable and executable", "detail": "sections: .text"
  }],
  "warnings": []
}
```

## Architecture

```
src/
  main.rs              CLI only (argument parsing, exit codes)
  lib.rs               public API and module map
  error.rs             PeError (no panics, readable messages)
  util.rs              hex, Shannon entropy, timestamp formatting, truncation
  hash.rs              MD5/SHA-1/SHA-256, imphash
  report.rs            Report struct + one-call assembler
  output.rs            human-readable renderer
  pe/
    mod.rs             Pe::parse, RVA -> offset mapping
    reader.rs          bounds-checked little-endian reader
    headers.rs         DOS/COFF/optional headers + flag decoding
    sections.rs        section table + entropy/hashes
    imports.rs         imports and delay imports
    exports.rs         exports and forwarders
    resources.rs       resource tree -> flat paths
    tls.rs             TLS callbacks
    load_config.rs     security cookie, SafeSEH, Control Flow Guard
    debug.rs           debug directory + CodeView PDB info
    rich.rs            Rich header decoding
    overlay.rs         appended data
    certificate.rs     Authenticode certificate table
    dotnet.rs          CLR header
  analysis/
    strings.rs         ASCII/UTF-16 extraction + classification
    indicators.rs      heuristic rules
```

Data flow:

```
file bytes
   |
   v
pe::Pe::parse          headers + sections + RVA mapping
   |
   +--> imports / exports / resources / tls / debug / rich / overlay / certificate / dotnet
   |
   v
analysis::strings      extracted + classified strings
   |
   v
Report::build          assembles the serializable report
   |
   v
analysis::indicators   rules run on the finished report
   |
   +--> output::to_text  (terminal)
   +--> Report::to_json  (other tools)
```

Directory parsers never abort the report: a corrupted directory becomes an
entry in `warnings` and the rest of the analysis still runs.

## Extending

### Add an indicator rule

API-pattern rules are data, not code. Add to `API_GROUPS` in
`src/analysis/indicators.rs`:

```rust
ApiGroup {
    id: "ransomware_apis",
    severity: Severity::High,
    title: "File encryption API pattern",
    min_hits: 2,
    apis: &["CryptEncrypt", "FindFirstFileW", "DeleteFileW", "MoveFileExW"],
},
```

For structural checks, add a function and call it from `evaluate`:

```rust
fn check_overlay_entropy(report: &Report, out: &mut Vec<Indicator>) {
    if let Some(overlay) = &report.overlay {
        if overlay.size > 1_000_000 && overlay.entropy > 7.5 {
            push(out, "encrypted_overlay", Severity::High,
                 "Large high-entropy overlay",
                 format!("{} bytes, entropy {:.2}", overlay.size, overlay.entropy));
        }
    }
}
```

### Add a string pattern

Extend `classify()` in `src/analysis/strings.rs` with one branch. The new
tag shows up in `strings.interesting` immediately, and you can reference it
in an indicator by matching `found.tags`.

### Add a PE structure

1. Create `src/pe/my_directory.rs` with a `#[derive(Serialize)]` result type
   and a parser that only uses `pe.rva_slice` / `pe.reader`.
2. Add `impl Pe<'_> { pub fn my_directory(&self) -> Result<MyType> }`.
3. Add a field to `Report` in `src/report.rs` and fill it in `build` with
   `capture(&mut warnings, "my directory", pe.my_directory())`.
4. Render it in `src/output.rs` if it deserves a text section.

`Pe::rva_slice` and `Reader::bytes` are the only sanctioned ways to read
bytes; they prevent out-of-bounds access and keep malformed samples safe.

## Design notes

- **Never executes anything, never talks to the network.** Read-only analysis.
- **No panics on hostile input.** Every read is bounds-checked; loops over
  thunks, resources and descriptors are capped; section data is clamped to
  the real file size. The test suite includes truncated and bit-flipped PEs.
- **Graceful degradation.** Corrupt directories produce warnings, not a
  failed report.
- **Stable JSON contract.** Fields may be added, but existing names/types
  are meant to stay. Downstream tools can rely on them.
- **Small dependency surface**, so the tool is easy to audit and build
  offline.
- **Strings are capped** (`--max-strings`, default 20 000 per encoding) to
  keep reports manageable; occurrence counts preserve repetition signals.

## Limitations and ideas for later

- Authenticode is detected, not cryptographically verified (needs PKCS#7 +
  X.509 + trust store, or a dedicated crate).
- .NET metadata tables and IL are not parsed yet; only the CLR header is
  reported.
- Version-info resource fields (ProductName, OriginalFilename, CompanyName)
  are not decoded yet — a natural next module.
- No disassembly, YARA scanning, or sandbox integration yet.
- String classification is pattern-based and deliberately simple.

Good next features: YARA rule matching, version-info parsing, resource
hashing/carving, normalized import names (strip `A`/`W` suffixes), PE
timestamp clustering, and an `--output-dir` bulk mode.

## Tests

```bash
cargo test        # unit tests + an end-to-end synthetic PE
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

The synthetic PE in `src/pe/mod.rs` exercises headers, sections, imports
(by name and ordinal), exports (including a forwarder) and JSON building, so
the parser can be tested without checking in a malware sample.

## Legal / safety

`pescope` is a defensive analysis tool. Use it only on samples you are
authorized to inspect. It only reads the file; it does not run, unpack, or
execute the binary, and it makes no network requests. Treat extracted
strings and metadata as untrusted input — they are attacker-controlled.

## License

MIT. See `LICENSE`.
