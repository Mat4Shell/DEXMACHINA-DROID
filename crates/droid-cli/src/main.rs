// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Mathias EMON (Mat4Shell)

//! The `droid` command-line tool.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use droid_cli::{MAX_INPUT_SIZE, Options, analyze, too_large};

const LEGAL_NOTICE: &str = "\
DEX MACHINA, by Mat4Shell (https://mat4shell.com)
Source: https://github.com/Mat4Shell/dexmachina-droid
License: AGPL-3.0-or-later, with a commercial license available.";

/// Android application security analyzer.
#[derive(Debug, Parser)]
#[command(name = "droid", version, after_help = LEGAL_NOTICE)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyze an Android package and print its report.
    ///
    /// The package is read in memory, never extracted, and nothing is
    /// written to disk. The report goes to the standard output.
    Analyze {
        /// The package to analyze (APK).
        file: PathBuf,
        /// Format of the report: versioned JSON, or text for a person.
        #[arg(long, value_enum, default_value_t = Format::Text)]
        format: Format,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Json,
    Text,
}

fn read_input(path: &Path) -> io::Result<Result<Vec<u8>, u64>> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    if size > MAX_INPUT_SIZE {
        return Ok(Err(size));
    }
    let mut data = Vec::new();
    file.take(MAX_INPUT_SIZE.saturating_add(1))
        .read_to_end(&mut data)?;
    let read = u64::try_from(data.len()).unwrap_or(u64::MAX);
    if read > MAX_INPUT_SIZE {
        return Ok(Err(read));
    }
    Ok(Ok(data))
}

fn run_analyze(path: &Path, format: Format) -> ExitCode {
    let name = path
        .file_name()
        .map_or_else(|| path.to_string_lossy(), |name| name.to_string_lossy())
        .into_owned();
    let report = match read_input(path) {
        Ok(Ok(data)) => analyze(&name, &data, &Options::default()),
        Ok(Err(size)) => too_large(&name, size),
        Err(error) => {
            eprintln!(
                "droid: cannot read {}: {error}",
                droid_report::text::escape(&path.to_string_lossy())
            );
            return ExitCode::FAILURE;
        }
    };
    let output = match format {
        Format::Json => report.to_json(),
        Format::Text => report.to_text(),
    };
    let mut stdout = io::stdout().lock();
    if stdout
        .write_all(output.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Analyze { file, format }) => run_analyze(&file, format),
        None => ExitCode::SUCCESS,
    }
}
