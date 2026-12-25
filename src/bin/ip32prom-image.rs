// SPDX-License-Identifier: GPL-3.0-or-later
//! Converts an image or font extracted by the decompiler to assembly
//!
//! Usage:
//!   ip32prom-image --format <icon|rle|bitmap|cursor> <name>.xpm -o <name>.inc
//!   ip32prom-image --format font --encodings <codes> <name>.bdf -o <name>.inc

use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use ip32prom_decompiler::image::{Encodings, ImageFormat, to_assembly};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    /// XPM image stored as single-color bitmap layers
    Icon,
    /// XPM image stored as run lengths, with two colors
    Rle,
    /// XPM image stored as an uncompressed bitmap, with one color
    Bitmap,
    /// XPM image stored as a hardware cursor glyph
    Cursor,
    /// BDF font
    Font,
}

#[derive(Parser)]
#[command(name = "ip32prom-image")]
#[command(about = "Convert an XPM image or BDF font to assembly")]
struct Args {
    /// How the image is stored in the firmware
    #[arg(short, long, value_enum)]
    format: Format,

    /// Codes of the characters in the font, like "32-126,161"
    #[arg(short, long, required_if_eq("format", "font"))]
    encodings: Option<Encodings>,

    /// XPM or BDF file. Its name is used to name the symbols.
    image: PathBuf,

    /// Assembly file to write
    #[arg(short, long)]
    output: PathBuf,
}

fn convert(path: &Path, format: &ImageFormat) -> Result<String> {
    let name = path
        .file_stem()
        .and_then(|name| name.to_str())
        .context("Invalid file name")?;
    to_assembly(&fs::read_to_string(path)?, format, name)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let format = match args.format {
        Format::Icon => ImageFormat::Icon,
        Format::Rle => ImageFormat::Rle,
        Format::Bitmap => ImageFormat::Bitmap,
        Format::Cursor => ImageFormat::Cursor,
        Format::Font => ImageFormat::Font(args.encodings.context("No encodings")?),
    };
    let assembly = convert(&args.image, &format)
        .with_context(|| format!("Failed to convert {:?}", args.image))?;
    fs::write(&args.output, assembly).with_context(|| format!("Failed to write {:?}", args.output))
}
