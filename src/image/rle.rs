// SPDX-License-Identifier: GPL-3.0-or-later
//! Run-length encoded two-color images.
//!
//! Each byte is the length of a run. The first run of every row is background,
//! and the runs then alternate between foreground and background. Rows are
//! stored from the bottom up.

use anyhow::{Context, Result, bail, ensure};
use std::fmt::Write;

use super::xpm::{IndexedImage, PaletteEntry};

const SYMBOLS: [&str; 2] = ["background", "foreground"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RleImage {
    pub width: usize,
    pub height: usize,
    /// Rows from the bottom up. True is foreground.
    rows: Vec<Vec<bool>>,
}

impl RleImage {
    /// Decode an image from the start of `data`.
    pub fn decode(data: &[u8], width: usize, height: usize) -> Result<Self> {
        let mut runs = data.iter();
        let mut rows = Vec::new();
        for y in 0..height {
            let mut row = Vec::with_capacity(width);
            let mut foreground = false;
            while row.len() < width {
                let run = *runs.next().context("Image data is too short")? as usize;
                row.resize(row.len() + run, foreground);
                foreground = !foreground;
            }
            ensure!(row.len() == width, "Row {} is longer than {}", y, width);
            rows.push(row);
        }
        Ok(RleImage {
            width,
            height,
            rows,
        })
    }

    fn encode_row(row: &[bool]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut foreground = false;
        let mut rest = row;
        while !rest.is_empty() {
            let run = rest
                .iter()
                .take(u8::MAX.into())
                .take_while(|&&pixel| pixel == foreground)
                .count();
            out.push(run as u8);
            rest = &rest[run..];
            foreground = !foreground;
        }
        out
    }

    /// Encode the image, padded to 4 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self.rows.iter().flat_map(|r| Self::encode_row(r)).collect();
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    pub fn to_image(&self) -> IndexedImage {
        IndexedImage {
            width: self.width,
            height: self.height,
            palette: SYMBOLS
                .iter()
                .zip(["#606070", "#f0f0f0"])
                .map(|(symbol, color)| PaletteEntry {
                    symbol: symbol.to_string(),
                    color: color.to_string(),
                })
                .collect(),
            pixels: self
                .rows
                .iter()
                .rev()
                .flatten()
                .map(|&pixel| pixel as usize)
                .collect(),
        }
    }

    pub fn from_image(image: &IndexedImage) -> Result<Self> {
        let foreground = image
            .palette
            .iter()
            .map(|entry| match entry.symbol.as_str() {
                "background" => Ok(false),
                "foreground" => Ok(true),
                symbol => bail!("Palette entry {:?} is not one of {:?}", symbol, SYMBOLS),
            })
            .collect::<Result<Vec<bool>>>()?;
        Ok(RleImage {
            width: image.width,
            height: image.height,
            rows: image
                .pixels
                .chunks(image.width)
                .rev()
                .map(|row| row.iter().map(|&pixel| foreground[pixel]).collect())
                .collect(),
        })
    }

    /// Format the run lengths as assembly, one row of pixels per line.
    pub fn to_assembly(&self) -> Result<String> {
        let mut out = String::new();
        for row in &self.rows {
            let runs = Self::encode_row(row);
            let runs: Vec<String> = runs.iter().map(u8::to_string).collect();
            writeln!(out, "\t.byte\t{}", runs.join(", "))?;
        }
        writeln!(out, "\t.balign\t4, 0")?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A blank row wider than one run, then a row that starts with foreground
    const DATA: [u8; 8] = [255, 0, 45, 0, 100, 200, 0, 0];

    #[test]
    fn test_rle_round_trip() {
        let rle = RleImage::decode(&DATA, 300, 2).unwrap();
        assert_eq!(rle.encode(), DATA);
        let image = rle.to_image();
        // The second row is the top one
        assert_eq!(image.pixels[99..101], [1, 0]);
        assert_eq!(RleImage::from_image(&image).unwrap(), rle);
    }

    #[test]
    fn test_rle_invalid_data() {
        assert!(RleImage::decode(&DATA, 299, 2).is_err());
        assert!(RleImage::decode(&DATA[..3], 300, 2).is_err());
    }
}
