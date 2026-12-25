// SPDX-License-Identifier: GPL-3.0-or-later
//! Images and fonts embedded in the firmware.
//!
//! The decompiler extracts them to XPM and BDF files, and `ip32prom-image`
//! converts those to assembly that the section source includes.

use anyhow::Result;
use std::fmt::{self, Write};

pub mod bitmap;
pub mod cursor;
pub mod font;
pub mod icon;
pub mod rle;
pub mod xpm;

pub use bitmap::Bitmap;
pub use cursor::Cursor;
pub use font::{Encodings, Font};
pub use icon::{ICON_HEADER_SIZE, Icon};
pub use rle::RleImage;
pub use xpm::IndexedImage;

/// How an image or font is stored in the firmware
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageFormat {
    /// Single-color bitmap layers
    Icon,
    /// Run-length encoded, two colors
    Rle,
    /// Uncompressed, single-color
    Bitmap,
    /// Hardware cursor glyph
    Cursor,
    /// Bitmap font with the given characters
    Font(Encodings),
}

impl ImageFormat {
    /// Extension of the files that this format is extracted to
    pub fn extension(&self) -> &'static str {
        match self {
            ImageFormat::Icon | ImageFormat::Rle | ImageFormat::Bitmap | ImageFormat::Cursor => {
                "xpm"
            }
            ImageFormat::Font(_) => "bdf",
        }
    }
}

/// Formats the arguments that select the format in `ip32prom-image`
impl fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            ImageFormat::Icon => f.write_str("--format icon"),
            ImageFormat::Rle => f.write_str("--format rle"),
            ImageFormat::Bitmap => f.write_str("--format bitmap"),
            ImageFormat::Cursor => f.write_str("--format cursor"),
            ImageFormat::Font(encodings) => write!(f, "--format font --encodings {}", encodings),
        }
    }
}

/// Encode the text of an extracted file to compare it with the firmware.
/// Pointers in the data are relative to `base`.
pub fn encode(text: &str, format: &ImageFormat, base: u32) -> Result<Vec<u8>> {
    Ok(match format {
        ImageFormat::Icon => Icon::from_image(&IndexedImage::from_xpm(text)?)?.encode(base),
        ImageFormat::Rle => RleImage::from_image(&IndexedImage::from_xpm(text)?)?.encode(),
        ImageFormat::Bitmap => Bitmap::from_image(&IndexedImage::from_xpm(text)?)?.encode(),
        ImageFormat::Cursor => Cursor::from_image(&IndexedImage::from_xpm(text)?)?.encode(),
        ImageFormat::Font(encodings) => Font::from_bdf(text, encodings)?.encode()?,
    })
}

/// Convert the text of an extracted file to assembly. This defines the symbol
/// `<NAME>_SIZE` (the number of bytes of data), and for images, `<NAME>_WIDTH`
/// and `<NAME>_HEIGHT`.
pub fn to_assembly(text: &str, format: &ImageFormat, name: &str) -> Result<String> {
    let size = encode(text, format, 0)?.len();
    let prefix = name.to_uppercase();

    let mut out = String::new();
    writeln!(
        out,
        "/* Generated from {}.{} by ip32prom-image */",
        name,
        format.extension()
    )?;
    writeln!(out, ".set {}_SIZE, {}", prefix, size)?;

    let mut image = || -> Result<IndexedImage> {
        let image = IndexedImage::from_xpm(text)?;
        writeln!(out, ".set {}_WIDTH, {}", prefix, image.width)?;
        writeln!(out, ".set {}_HEIGHT, {}", prefix, image.height)?;
        Ok(image)
    };
    let data = match format {
        ImageFormat::Icon => Icon::from_image(&image()?)?.to_assembly(name)?,
        ImageFormat::Rle => RleImage::from_image(&image()?)?.to_assembly()?,
        ImageFormat::Bitmap => Bitmap::from_image(&image()?)?.to_assembly()?,
        ImageFormat::Cursor => Cursor::from_image(&image()?)?.to_assembly()?,
        ImageFormat::Font(encodings) => Font::from_bdf(text, encodings)?.to_assembly(name)?,
    };
    out.push_str(&data);
    Ok(out)
}
