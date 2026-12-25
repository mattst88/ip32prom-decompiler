// SPDX-License-Identifier: GPL-3.0-or-later
//! Reading and writing indexed images as XPM files.

use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::fmt::Write;

/// Characters that stand for palette entries, in palette order
const PIXEL_CHARS: &str = ".abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

/// Keys that introduce a color in an XPM palette entry
const COLOR_KEYS: [&str; 5] = ["c", "m", "g", "g4", "s"];

/// A palette entry. The symbolic name says what the entry means in the PROM;
/// the color only affects how the image is displayed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaletteEntry {
    pub symbol: String,
    pub color: String,
}

/// An image whose pixels are indices into a palette, stored from the top row down
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedImage {
    pub width: usize,
    pub height: usize,
    pub palette: Vec<PaletteEntry>,
    pub pixels: Vec<usize>,
}

impl IndexedImage {
    /// Make a two-color image from rows of bits, stored from the bottom up.
    pub fn from_bits(
        width: usize,
        rows: &[Vec<bool>],
        symbols: [&str; 2],
        colors: [&str; 2],
    ) -> Self {
        IndexedImage {
            width,
            height: rows.len(),
            palette: symbols
                .iter()
                .zip(colors)
                .map(|(symbol, color)| PaletteEntry {
                    symbol: symbol.to_string(),
                    color: color.to_string(),
                })
                .collect(),
            pixels: rows.iter().rev().flatten().map(|&bit| bit.into()).collect(),
        }
    }

    /// Get the position in `symbols` of the symbol of each palette entry.
    pub fn palette_values(&self, symbols: &[&str]) -> Result<Vec<u8>> {
        self.palette
            .iter()
            .map(|entry| {
                symbols
                    .iter()
                    .position(|symbol| *symbol == entry.symbol)
                    .map(|value| value as u8)
                    .with_context(|| {
                        format!(
                            "Palette entry {:?} is not one of {:?}",
                            entry.symbol, symbols
                        )
                    })
            })
            .collect()
    }

    /// Get the rows of a two-color image as bits, from the bottom up. The
    /// symbols are those of a clear and a set bit.
    pub fn to_bits(&self, symbols: [&str; 2]) -> Result<Vec<Vec<bool>>> {
        let values = self.palette_values(&symbols)?;
        Ok(self
            .pixels
            .chunks(self.width)
            .rev()
            .map(|row| row.iter().map(|&pixel| values[pixel] == 1).collect())
            .collect())
    }

    /// Format the image as an XPM file.
    pub fn to_xpm(&self, name: &str) -> Result<String> {
        let chars: Vec<char> = PIXEL_CHARS.chars().collect();
        ensure!(
            self.palette.len() <= chars.len(),
            "{} has too many palette entries",
            name
        );

        let mut out = String::new();
        writeln!(out, "/* XPM */")?;
        writeln!(out, "static char *{}_xpm[] = {{", name)?;
        writeln!(
            out,
            "\"{} {} {} 1\",",
            self.width,
            self.height,
            self.palette.len()
        )?;
        for (entry, c) in self.palette.iter().zip(&chars) {
            writeln!(out, "\"{} s {} c {}\",", c, entry.symbol, entry.color)?;
        }
        let rows: Vec<String> = self
            .pixels
            .chunks(self.width)
            .map(|row| {
                let row: String = row.iter().map(|&i| chars[i]).collect();
                format!("\"{}\"", row)
            })
            .collect();
        writeln!(out, "{}", rows.join(",\n"))?;
        writeln!(out, "}};")?;
        Ok(out)
    }

    /// Parse an XPM file. Every palette entry must have a symbolic name.
    pub fn from_xpm(text: &str) -> Result<Self> {
        let strings = quoted_strings(text)?;
        let mut strings = strings.iter();

        let header = strings.next().context("No XPM header")?;
        let values = header
            .split_whitespace()
            .take(4)
            .map(|v| v.parse::<usize>())
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("Invalid XPM header {:?}", header))?;
        let [width, height, num_colors, chars_per_pixel] = values[..] else {
            bail!("Invalid XPM header {:?}", header);
        };
        ensure!(
            width > 0 && height > 0 && chars_per_pixel > 0,
            "Invalid XPM header {:?}",
            header
        );

        let mut palette = Vec::new();
        let mut indices = HashMap::new();
        for _ in 0..num_colors {
            let line = strings.next().context("Missing XPM palette entries")?;
            let (key, colors) = line
                .split_at_checked(chars_per_pixel)
                .with_context(|| format!("Invalid palette entry {:?}", line))?;
            ensure!(
                indices.insert(key, palette.len()).is_none(),
                "Duplicate palette entry {:?}",
                line
            );
            palette.push(parse_palette_entry(colors)?);
        }

        let mut pixels = Vec::new();
        for y in 0..height {
            let row = strings
                .next()
                .with_context(|| format!("Missing pixel row {}", y))?;
            ensure!(
                row.is_ascii() && row.len() == width * chars_per_pixel,
                "Pixel row {} is not {} pixels wide",
                y,
                width
            );
            for x in 0..width {
                let key = &row[x * chars_per_pixel..(x + 1) * chars_per_pixel];
                let index = indices
                    .get(key)
                    .with_context(|| format!("Unknown pixel {:?} at ({}, {})", key, x, y))?;
                pixels.push(*index);
            }
        }

        Ok(IndexedImage {
            width,
            height,
            palette,
            pixels,
        })
    }
}

/// Parse the part of a palette entry that follows the pixel characters.
fn parse_palette_entry(text: &str) -> Result<PaletteEntry> {
    let mut symbol = None;
    let mut color = None;
    let mut words = text.split_whitespace().peekable();
    while let Some(key) = words.next() {
        ensure!(
            COLOR_KEYS.contains(&key),
            "Invalid palette entry {:?}",
            text
        );
        let mut value = vec![
            words
                .next()
                .with_context(|| format!("Invalid palette entry {:?}", text))?,
        ];
        while let Some(word) = words.next_if(|word| !COLOR_KEYS.contains(word)) {
            value.push(word);
        }
        match key {
            "s" => symbol = Some(value.join(" ")),
            "c" => color = Some(value.join(" ")),
            _ => {}
        }
    }
    Ok(PaletteEntry {
        symbol: symbol.with_context(|| {
            format!(
                "Palette entry {:?} has no symbolic name (\"s\" key); \
                 the image editor may have dropped it",
                text
            )
        })?,
        color: color.unwrap_or_default(),
    })
}

/// Collect the string literals of a C source file, ignoring comments.
fn quoted_strings(text: &str) -> Result<Vec<&str>> {
    let mut strings = Vec::new();
    let mut rest = text;
    while let Some(pos) = rest.find(['"', '/']) {
        if let Some(comment) = rest[pos..].strip_prefix("/*") {
            let end = comment.find("*/").context("Unterminated comment")?;
            rest = &comment[end + 2..];
        } else if let Some(string) = rest[pos..].strip_prefix('"') {
            let end = string.find('"').context("Unterminated string")?;
            strings.push(&string[..end]);
            rest = &string[end + 1..];
        } else {
            rest = &rest[pos + 1..];
        }
    }
    Ok(strings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> IndexedImage {
        let entry = |symbol: &str, color: &str| PaletteEntry {
            symbol: symbol.to_string(),
            color: color.to_string(),
        };
        IndexedImage {
            width: 3,
            height: 2,
            palette: vec![entry("none", "None"), entry("color_7", "#f0f0f0")],
            pixels: vec![0, 1, 0, 1, 1, 0],
        }
    }

    #[test]
    fn test_xpm_round_trip() {
        let xpm = image().to_xpm("test").unwrap();
        assert_eq!(IndexedImage::from_xpm(&xpm).unwrap(), image());
    }

    #[test]
    fn test_xpm_other_formatting() {
        let xpm = r##"/* XPM */ /* "comment" */
            static const char * const x[] = {"3 2 2 2", "   c None s none",
            "/* c light gray s color_7", "  /*  ", "/*/*  "};"##;
        let parsed = IndexedImage::from_xpm(xpm).unwrap();
        assert_eq!(parsed.pixels, image().pixels);
        assert_eq!(parsed.palette[1].symbol, "color_7");
        assert_eq!(parsed.palette[1].color, "light gray");
    }

    #[test]
    fn test_xpm_missing_symbol() {
        let xpm = image().to_xpm("test").unwrap().replace("s color_7 ", "");
        let err = IndexedImage::from_xpm(&xpm).unwrap_err();
        assert!(err.to_string().contains("symbolic name"));
    }

    #[test]
    fn test_xpm_short_row() {
        let xpm = image().to_xpm("test").unwrap().replace(".a.", ".a");
        assert!(IndexedImage::from_xpm(&xpm).is_err());
    }
}
