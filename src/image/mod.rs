// SPDX-License-Identifier: GPL-3.0-or-later
//! Images embedded in the firmware.
//!
//! The decompiler extracts them to XPM files, and `ip32prom-image` converts
//! those to assembly that the section source includes.

use anyhow::Result;
use clap::ValueEnum;
use std::fmt::{self, Write};

pub mod icon;
pub mod rle;
pub mod xpm;

pub use icon::{ICON_HEADER_SIZE, Icon};
pub use rle::RleImage;
pub use xpm::IndexedImage;

/// How an image is stored in the firmware
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ImageFormat {
    /// Single-color bitmap layers
    Icon,
    /// Run-length encoded, two colors
    Rle,
}

impl fmt::Display for ImageFormat {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            ImageFormat::Icon => "icon",
            ImageFormat::Rle => "rle",
        })
    }
}

/// Encode an image to compare it with the firmware. Addresses in the data are
/// relative to `base`.
pub fn encode(image: &IndexedImage, format: ImageFormat, base: u32) -> Result<Vec<u8>> {
    Ok(match format {
        ImageFormat::Icon => Icon::from_image(image)?.encode(base),
        ImageFormat::Rle => RleImage::from_image(image)?.encode(),
    })
}

/// Convert an image to assembly. This defines the symbols `<NAME>_WIDTH`,
/// `<NAME>_HEIGHT`, and `<NAME>_SIZE` (the number of bytes of data).
pub fn to_assembly(image: &IndexedImage, format: ImageFormat, name: &str) -> Result<String> {
    let size = encode(image, format, 0)?.len();
    let prefix = name.to_uppercase();

    let mut out = String::new();
    writeln!(out, "/* Generated from {}.xpm by ip32prom-image */", name)?;
    writeln!(out, ".set {}_WIDTH, {}", prefix, image.width)?;
    writeln!(out, ".set {}_HEIGHT, {}", prefix, image.height)?;
    writeln!(out, ".set {}_SIZE, {}", prefix, size)?;
    out.push_str(&match format {
        ImageFormat::Icon => Icon::from_image(image)?.to_assembly(name)?,
        ImageFormat::Rle => RleImage::from_image(image)?.to_assembly()?,
    });
    Ok(out)
}
