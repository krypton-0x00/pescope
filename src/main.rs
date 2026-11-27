use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use pescope::analysis::indicators::Severity;
use pescope::output;
use pescope::{PeError, Report, ReportOptions};

#[derive(Debug, Parser)]
#[command(
    name = "pescope",
    version,
    about = "Static triage for Windows PE files (EXE, DLL, SYS)",
    after_help = "EXAMPLES:\n  \
        pescope sample.exe\n  \
        pescope sample.exe --format json -o report.json\n  \
        pescope sample.exe --min-string-len 6 --fail-on high"
)]
struct Cli {
    #[arg(value_name = "FILE")]
    file: PathBuf,

    #[arg(short, long, value_enum, default_value_t = Format::Text)]
    format: Format,

    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,

    /// Skip ASCII/UTF-16 string extraction
    #[arg(long)]
    no_strings: bool,

    /// Minimum number of characters for an extracted string
    #[arg(long, value_name = "N", default_value_t = 5)]
    min_string_len: usize,

    /// Maximum number of unique strings kept per encoding
    #[arg(long, value_name = "N", default_value_t = 20_000)]
    max_strings: usize,

    #[arg(long, value_enum, default_value_t = FailOn::Never)]
    fail_on: FailOn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Text,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    Never,
    Low,
    Medium,
    High,
}

impl FailOn {
    fn threshold(self) -> Option<Severity> {
        match self {
            Self::Never => None,
            Self::Low => Some(Severity::Low),
            Self::Medium => Some(Severity::Medium),
            Self::High => Some(Severity::High),
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("pescope: error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, PeError> {
    let data = std::fs::read(&cli.file)?;
    let options = ReportOptions {
        extract_strings: !cli.no_strings,
        min_string_len: cli.min_string_len.max(2),
        max_strings: cli.max_strings.max(1),
    };
    let report = Report::build(&cli.file, &data, &options)?;

    let rendered = match cli.format {
        Format::Text => output::to_text(&report),
        Format::Json => report
            .to_json()
            .map_err(|err| PeError::parse(format!("could not serialize report: {err}")))?,
    };

    match &cli.output {
        Some(path) => std::fs::write(path, rendered.as_bytes())?,
        None => print!("{rendered}"),
    }

    if let (Some(threshold), Some(observed)) = (cli.fail_on.threshold(), report.max_severity()) {
        if observed >= threshold {
            return Ok(ExitCode::from(2));
        }
    }
    Ok(ExitCode::SUCCESS)
}
