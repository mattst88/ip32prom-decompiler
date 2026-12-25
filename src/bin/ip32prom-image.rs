// SPDX-License-Identifier: GPL-3.0-or-later
//! Converts an XPM image extracted by the decompiler to assembly
//!
//! Usage:
//!   ip32prom-image --format <icon|rle> <name>.xpm -o <name>.inc

use anyhow::{Context, Result};
use clap::Parser;
use ip32prom_decompiler::image::{ImageFormat, IndexedImage, to_assembly};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "ip32prom-image")]
#[command(about = "Convert an XPM image to assembly")]
struct Args {
    /// How the image is stored in the firmware
    #[arg(short, long, value_enum)]
    format: ImageFormat,

    /// XPM image. Its file name is used to name the symbols.
    image: PathBuf,

    /// Assembly file to write
    #[arg(short, long)]
    output: PathBuf,
}

fn convert(path: &Path, format: ImageFormat) -> Result<String> {
    let name = path
        .file_stem()
        .and_then(|name| name.to_str())
        .context("Invalid file name")?;
    to_assembly(
        &IndexedImage::from_xpm(&fs::read_to_string(path)?)?,
        format,
        name,
    )
}

fn main() -> Result<()> {
    let args = Args::parse();
    let assembly = convert(&args.image, args.format)
        .with_context(|| format!("Failed to convert {:?}", args.image))?;
    fs::write(&args.output, assembly).with_context(|| format!("Failed to write {:?}", args.output))
}
