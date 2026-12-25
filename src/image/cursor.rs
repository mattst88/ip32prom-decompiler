// SPDX-License-Identifier: GPL-3.0-or-later
//! Glyph of the GBE hardware cursor.
//!
//! The rows are stored from the top down, in the layout of the `crs_glyph`
//! registers: each has two words of 16 pixels, with the leftmost pixel in the
//! most significant 2 bits. A pixel is 0 if it is transparent, and otherwise
//! selects one of the three `crs_cmap` registers.
//!
//! The hardware's glyph is 32x32. The PROM image has only the top rows.

use anyhow::{Context, Result, ensure};
use std::fmt::Write;

use super::xpm::{IndexedImage, PaletteEntry};

const WIDTH: usize = 32;
const ROW_SIZE: usize = WIDTH / 4;

/// Names of the pixel values that have a color
const SYMBOLS: [&str; 3] = ["none", "color_1", "color_2"];

/// Colors that the PROM loads into the `crs_cmap` registers. It doesn't set the
/// last one.
const COLORS: [&str; 3] = ["None", "#ffffff", "#ff0000"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cursor {
    /// Pixel values of the rows from the top down
    rows: Vec<[u8; WIDTH]>,
}

impl Cursor {
    /// Decode a cursor from the start of `data`.
    pub fn decode(data: &[u8], height: usize) -> Result<Self> {
        let data = data
            .get(..height * ROW_SIZE)
            .context("Cursor data is too short")?;
        Ok(Cursor {
            rows: data
                .chunks(ROW_SIZE)
                .map(|row| std::array::from_fn(|x| row[x / 4] >> (6 - x % 4 * 2) & 3))
                .collect(),
        })
    }

    fn encode_row(row: &[u8; WIDTH]) -> [u32; 2] {
        std::array::from_fn(|i| {
            row[i * 16..(i + 1) * 16]
                .iter()
                .fold(0, |word, &pixel| word << 2 | u32::from(pixel))
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        self.rows
            .iter()
            .flat_map(Self::encode_row)
            .flat_map(u32::to_be_bytes)
            .collect()
    }

    pub fn to_image(&self) -> Result<IndexedImage> {
        let pixels: Vec<usize> = self.rows.iter().flatten().map(|&p| p.into()).collect();
        ensure!(
            pixels.iter().all(|&pixel| pixel < COLORS.len()),
            "The cursor uses a color that the PROM doesn't set"
        );
        Ok(IndexedImage {
            width: WIDTH,
            height: self.rows.len(),
            palette: SYMBOLS
                .iter()
                .zip(COLORS)
                .map(|(symbol, color)| PaletteEntry {
                    symbol: symbol.to_string(),
                    color: color.to_string(),
                })
                .collect(),
            pixels,
        })
    }

    pub fn from_image(image: &IndexedImage) -> Result<Self> {
        ensure!(
            image.width == WIDTH,
            "A cursor must be {} pixels wide, not {}",
            WIDTH,
            image.width
        );
        let values = image.palette_values(&SYMBOLS)?;
        Ok(Cursor {
            rows: image
                .pixels
                .chunks(WIDTH)
                .map(|row| std::array::from_fn(|x| values[row[x]]))
                .collect(),
        })
    }

    /// Format the cursor as assembly, one row of pixels per line.
    pub fn to_assembly(&self) -> Result<String> {
        let mut out = String::new();
        for row in &self.rows {
            let [left, right] = Self::encode_row(row);
            writeln!(out, "\t.int\t{:#010x}, {:#010x}", left, right)?;
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: [u8; 16] = [0x05, 0, 0, 0, 0, 0, 0, 0, 0x06, 0x40, 0, 0, 0, 0, 0, 1];

    #[test]
    fn test_cursor_round_trip() {
        let cursor = Cursor::decode(&DATA, 2).unwrap();
        assert_eq!(cursor.encode(), DATA);
        let image = cursor.to_image().unwrap();
        // The first row is the top one
        assert_eq!(image.pixels[..6], [0, 0, 1, 1, 0, 0]);
        assert_eq!(image.pixels[32..38], [0, 0, 1, 2, 1, 0]);
        assert_eq!(image.pixels[63], 1);
        assert_eq!(Cursor::from_image(&image).unwrap(), cursor);
        assert_eq!(
            cursor.to_assembly().unwrap(),
            "\t.int\t0x05000000, 0x00000000\n\t.int\t0x06400000, 0x00000001\n"
        );
    }

    #[test]
    fn test_cursor_invalid() {
        assert!(Cursor::decode(&DATA, 3).is_err());
        // Pixel value 3 has no color
        assert!(Cursor::decode(&[0xff; 8], 1).unwrap().to_image().is_err());

        let mut image = Cursor::decode(&DATA, 2).unwrap().to_image().unwrap();
        image.palette[1].symbol = "color_3".to_string();
        assert!(Cursor::from_image(&image).is_err());

        let mut image = Cursor::decode(&DATA, 2).unwrap().to_image().unwrap();
        image.width = 16;
        image.height = 4;
        assert!(Cursor::from_image(&image).is_err());
    }
}
