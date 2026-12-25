// SPDX-License-Identifier: GPL-3.0-or-later
//! Uncompressed single-color bitmaps.
//!
//! Rows are stored from the bottom up, padded to 2 bytes. Only the set bits are
//! drawn.

use anyhow::{Context, Result};
use std::fmt::Write;

use super::xpm::IndexedImage;

const SYMBOLS: [&str; 2] = ["none", "foreground"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitmap {
    pub width: usize,
    /// Rows from the bottom up
    rows: Vec<Vec<bool>>,
}

impl Bitmap {
    /// Decode a bitmap from the start of `data`.
    pub fn decode(data: &[u8], width: usize, height: usize) -> Result<Self> {
        let row_size = width.div_ceil(16) * 2;
        let rows = (0..height)
            .map(|y| {
                let row = data
                    .get(y * row_size..(y + 1) * row_size)
                    .context("Bitmap data is too short")?;
                Ok((0..width)
                    .map(|x| row[x / 8] & (0x80 >> (x % 8)) != 0)
                    .collect())
            })
            .collect::<Result<_>>()?;
        Ok(Bitmap { width, rows })
    }

    fn encode_row(row: &[bool]) -> Vec<u16> {
        row.chunks(16)
            .map(|bits| {
                bits.iter()
                    .enumerate()
                    .fold(0, |word, (x, &bit)| word | (u16::from(bit) << (15 - x)))
            })
            .collect()
    }

    /// Encode the bitmap, padded to 4 bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = self
            .rows
            .iter()
            .flat_map(|row| Self::encode_row(row))
            .flat_map(u16::to_be_bytes)
            .collect();
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    pub fn to_image(&self) -> IndexedImage {
        IndexedImage::from_bits(self.width, &self.rows, SYMBOLS, ["None", "#000000"])
    }

    pub fn from_image(image: &IndexedImage) -> Result<Self> {
        Ok(Bitmap {
            width: image.width,
            rows: image.to_bits(SYMBOLS)?,
        })
    }

    /// Format the bitmap as assembly, one row of pixels per line.
    pub fn to_assembly(&self) -> Result<String> {
        let mut out = String::new();
        for row in &self.rows {
            let words = Self::encode_row(row);
            let words: Vec<String> = words.iter().map(|w| format!("{:#06x}", w)).collect();
            writeln!(out, "\t.hword\t{}", words.join(", "))?;
        }
        writeln!(out, "\t.balign\t4, 0")?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three rows of 9 pixels, padded to 4 bytes
    const DATA: [u8; 8] = [0x07, 0x80, 0x1f, 0x80, 0x38, 0x00, 0, 0];

    #[test]
    fn test_bitmap_round_trip() {
        let bitmap = Bitmap::decode(&DATA, 9, 3).unwrap();
        assert_eq!(bitmap.encode(), DATA);
        let image = bitmap.to_image();
        // The last row is the top one
        assert_eq!(image.pixels[..9], [0, 0, 1, 1, 1, 0, 0, 0, 0]);
        assert_eq!(Bitmap::from_image(&image).unwrap(), bitmap);
    }

    #[test]
    fn test_bitmap_assembly() {
        let bitmap = Bitmap::decode(&DATA, 9, 3).unwrap();
        assert_eq!(
            bitmap.to_assembly().unwrap(),
            "\t.hword\t0x0780\n\t.hword\t0x1f80\n\t.hword\t0x3800\n\t.balign\t4, 0\n"
        );
    }

    #[test]
    fn test_bitmap_short_data() {
        assert!(Bitmap::decode(&DATA, 9, 5).is_err());
    }
}
