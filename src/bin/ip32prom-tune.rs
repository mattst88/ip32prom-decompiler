// SPDX-License-Identifier: GPL-3.0-or-later
//! Converts a tune extracted by the decompiler to assembly, and to a WAV file
//!
//! Usage:
//!   ip32prom-tune <name>.txt -o <name>.inc [--wav <name>.wav]

use anyhow::{Context, Result};
use clap::Parser;
use ip32prom_decompiler::sound::Tune;
use std::fs;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ip32prom-tune")]
#[command(about = "Convert a tune to assembly")]
struct Args {
    /// Text file with the notes. Its name is used to name the symbols.
    tune: PathBuf,

    /// Assembly file to write
    #[arg(short, long)]
    output: PathBuf,

    /// WAV file to write, to listen to the tune
    #[arg(short, long)]
    wav: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let name = args
        .tune
        .file_stem()
        .and_then(|name| name.to_str())
        .context("Invalid file name")?;
    let tune = fs::read_to_string(&args.tune)
        .map_err(Into::into)
        .and_then(|text| Tune::from_text(&text))
        .with_context(|| format!("Failed to convert {:?}", args.tune))?;
    if let Some(wav) = &args.wav {
        fs::write(wav, tune.to_wav()).with_context(|| format!("Failed to write {:?}", wav))?;
    }
    fs::write(&args.output, tune.to_assembly(name)?)
        .with_context(|| format!("Failed to write {:?}", args.output))
}
