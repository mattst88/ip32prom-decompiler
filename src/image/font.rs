// SPDX-License-Identifier: GPL-3.0-or-later
//! Bitmap fonts.
//!
//! A font is stored as the bitmaps of its glyphs, back to back, and a table
//! that describes the glyphs:
//!
//! ```text
//! struct glyph {
//!     unsigned short offset;       /* of the bitmap, in shorts */
//!     unsigned char width, height;
//!     signed char x, y;            /* of the lower left corner */
//!     short advance;
//! };
//! ```
//!
//! Bitmap rows are padded to 2 bytes and count from the bottom up. The bitmaps
//! are padded to 4 bytes as a whole.
//!
//! The table has no character codes. The firmware computes the index of a glyph
//! from the character, so a font must always have the same characters.

use anyhow::{Context, Result, bail, ensure};
use byteorder::{BigEndian, ByteOrder};
use std::collections::BTreeMap;
use std::fmt::{self, Write};
use std::str::{FromStr, SplitWhitespace};

/// Size of an entry in the glyph table in bytes
const GLYPH_SIZE: usize = 8;

/// The ISO 8859-1 codes of the characters in a font, in ascending order.
/// Written as a list of codes and ranges, like "32-126,161".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encodings(Vec<u8>);

impl FromStr for Encodings {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut codes = Vec::new();
        for part in s.split(',') {
            let (first, last) = part.split_once('-').unwrap_or((part, part));
            let parse = |code: &str| {
                code.parse::<u8>()
                    .with_context(|| format!("Invalid encodings {:?}", s))
            };
            codes.extend(parse(first)?..=parse(last)?);
        }
        ensure!(
            codes.is_sorted_by(|a, b| a < b),
            "Encodings {:?} are not in ascending order",
            s
        );
        Ok(Encodings(codes))
    }
}

impl fmt::Display for Encodings {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        for (i, range) in self.0.chunk_by(|a, b| a + 1 == *b).enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            match range {
                [first, .., last] => write!(f, "{}-{}", first, last)?,
                _ => write!(f, "{}", range[0])?,
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Glyph {
    encoding: u8,
    width: u8,
    height: u8,
    x: i8,
    y: i8,
    advance: i16,
    /// Rows from the bottom up, padded to 2 bytes
    bitmap: Vec<u8>,
}

impl Glyph {
    fn stride(width: u8) -> usize {
        usize::from(width).div_ceil(16) * 2
    }

    /// Bitmap rows from the bottom up
    fn rows(&self) -> impl DoubleEndedIterator<Item = &[u8]> {
        // The width is only 0 if there are no rows
        self.bitmap.chunks(Self::stride(self.width).max(1))
    }

    /// Name of the character for comments. Avoids characters that are special
    /// in a C comment or string.
    fn description(&self) -> String {
        let c = char::from(self.encoding);
        if c.is_ascii_alphanumeric() {
            format!("{} '{}'", self.encoding, c)
        } else {
            self.encoding.to_string()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Font {
    glyphs: Vec<Glyph>,
}

impl Font {
    /// Decode the font whose glyph table is at `table` in `data`. Returns the
    /// font and the offset of its bitmaps.
    pub fn decode(data: &[u8], table: usize, encodings: &Encodings) -> Result<(Self, usize)> {
        let entries = data
            .get(table..table + encodings.0.len() * GLYPH_SIZE)
            .context("Font extends past the end of the section")?;

        // The bitmaps are back to back, so the glyph sizes give their total size
        let bitmap_len = |entry: &[u8]| Glyph::stride(entry[2]) * usize::from(entry[3]);
        let len: usize = entries.chunks(GLYPH_SIZE).map(bitmap_len).sum();
        let start = table
            .checked_sub(len.next_multiple_of(4))
            .context("Font extends past the start of the section")?;

        let mut offset = start;
        let mut glyphs = Vec::new();
        for (entry, &encoding) in entries.chunks(GLYPH_SIZE).zip(&encodings.0) {
            ensure!(
                start + usize::from(BigEndian::read_u16(entry)) * 2 == offset,
                "The bitmap of glyph {} doesn't follow the previous one",
                encoding
            );
            let end = offset + bitmap_len(entry);
            glyphs.push(Glyph {
                encoding,
                width: entry[2],
                height: entry[3],
                x: entry[4] as i8,
                y: entry[5] as i8,
                advance: BigEndian::read_i16(&entry[6..]),
                bitmap: data[offset..end].to_vec(),
            });
            offset = end;
        }
        Ok((Font { glyphs }, start))
    }

    /// Offset of each bitmap in shorts, and the size of all of them in bytes
    fn layout(&self) -> Result<(Vec<u16>, usize)> {
        let mut len = 0;
        let offsets = self
            .glyphs
            .iter()
            .map(|glyph| {
                let offset = u16::try_from(len / 2).context("Font is too large")?;
                len += glyph.bitmap.len();
                Ok(offset)
            })
            .collect::<Result<_>>()?;
        Ok((offsets, len))
    }

    /// Build the bitmaps and glyph table.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let (offsets, len) = self.layout()?;
        let mut out: Vec<u8> = self.glyphs.iter().flat_map(|g| g.bitmap.clone()).collect();
        out.resize(len.next_multiple_of(4), 0);
        for (glyph, offset) in self.glyphs.iter().zip(offsets) {
            out.extend(offset.to_be_bytes());
            out.extend([glyph.width, glyph.height, glyph.x as u8, glyph.y as u8]);
            out.extend(glyph.advance.to_be_bytes());
        }
        Ok(out)
    }

    /// Format the font as a BDF file.
    pub fn to_bdf(&self, name: &str) -> Result<String> {
        let min = |f: fn(&Glyph) -> i32| self.glyphs.iter().map(f).min().unwrap_or(0);
        let max = |f: fn(&Glyph) -> i32| self.glyphs.iter().map(f).max().unwrap_or(0);
        let left = min(|g| g.x.into());
        let right = max(|g| i32::from(g.x) + i32::from(g.width));
        let bottom = min(|g| g.y.into());
        let top = max(|g| i32::from(g.y) + i32::from(g.height));
        let size = (top - bottom).max(1);

        let mut out = String::new();
        writeln!(out, "STARTFONT 2.1")?;
        writeln!(out, "FONT {}", name)?;
        writeln!(out, "SIZE {} 72 72", size)?;
        writeln!(
            out,
            "FONTBOUNDINGBOX {} {} {} {}",
            right - left,
            top - bottom,
            left,
            bottom
        )?;
        writeln!(out, "STARTPROPERTIES 4")?;
        writeln!(out, "FONT_ASCENT {}", top)?;
        writeln!(out, "FONT_DESCENT {}", -bottom)?;
        writeln!(out, "CHARSET_REGISTRY \"ISO8859\"")?;
        writeln!(out, "CHARSET_ENCODING \"1\"")?;
        writeln!(out, "ENDPROPERTIES")?;
        writeln!(out, "CHARS {}", self.glyphs.len())?;
        for glyph in &self.glyphs {
            writeln!(out, "STARTCHAR char{}", glyph.encoding)?;
            writeln!(out, "ENCODING {}", glyph.encoding)?;
            writeln!(out, "SWIDTH {} 0", i32::from(glyph.advance) * 1000 / size)?;
            writeln!(out, "DWIDTH {} 0", glyph.advance)?;
            writeln!(
                out,
                "BBX {} {} {} {}",
                glyph.width, glyph.height, glyph.x, glyph.y
            )?;
            writeln!(out, "BITMAP")?;
            for row in glyph.rows().rev() {
                for byte in &row[..usize::from(glyph.width).div_ceil(8)] {
                    write!(out, "{:02X}", byte)?;
                }
                writeln!(out)?;
            }
            writeln!(out, "ENDCHAR")?;
        }
        writeln!(out, "ENDFONT")?;
        Ok(out)
    }

    /// Parse a BDF file, which must have exactly the characters in `encodings`.
    pub fn from_bdf(text: &str, encodings: &Encodings) -> Result<Self> {
        let mut glyphs = BTreeMap::new();
        let mut lines = text.lines();
        while let Some(line) = lines.next() {
            if line.split_whitespace().next() == Some("STARTCHAR") {
                let glyph = parse_glyph(&mut lines)
                    .with_context(|| format!("Invalid glyph {:?}", line.trim()))?;
                let encoding = glyph.encoding;
                ensure!(
                    glyphs.insert(encoding, glyph).is_none(),
                    "Duplicate glyph {}",
                    encoding
                );
            }
        }

        let font = Font {
            glyphs: encodings
                .0
                .iter()
                .map(|encoding| {
                    glyphs
                        .remove(encoding)
                        .with_context(|| format!("Glyph {} is missing", encoding))
                })
                .collect::<Result<_>>()?,
        };
        // An additional glyph would change the indices of the others
        if let Some(encoding) = glyphs.keys().next() {
            bail!("Glyph {} is not in the original font", encoding);
        }
        Ok(font)
    }

    /// Format the bitmaps and glyph table as assembly.
    pub fn to_assembly(&self, name: &str) -> Result<String> {
        let (offsets, _) = self.layout()?;
        let mut out = String::new();
        for glyph in &self.glyphs {
            writeln!(out, "\t/* {} */", glyph.description())?;
            for row in glyph.rows() {
                let words: Vec<String> = row
                    .chunks(2)
                    .map(|word| format!("{:#06x}", BigEndian::read_u16(word)))
                    .collect();
                writeln!(out, "\t.hword\t{}", words.join(", "))?;
            }
        }
        writeln!(out, "\t.balign\t4, 0")?;
        writeln!(out, "{}_glyphs:", name)?;
        writeln!(out, "\t/* offset; width, height, x, y; advance */")?;
        for (glyph, offset) in self.glyphs.iter().zip(offsets) {
            writeln!(
                out,
                "\t.hword\t{}; .byte {}, {}, {}, {}; .hword {}\t/* {} */",
                offset,
                glyph.width,
                glyph.height,
                glyph.x,
                glyph.y,
                glyph.advance,
                glyph.description()
            )?;
        }
        Ok(out)
    }
}

/// Parse the next field of a BDF line.
fn field<T: FromStr>(fields: &mut SplitWhitespace) -> Result<T> {
    fields
        .next()
        .and_then(|field| field.parse().ok())
        .context("Missing or out of range number")
}

/// Parse the lines of a BDF glyph that follow STARTCHAR.
fn parse_glyph<'a>(lines: &mut impl Iterator<Item = &'a str>) -> Result<Glyph> {
    let mut encoding = None;
    let mut advance = None;
    let mut bbx = None;
    loop {
        let line = lines.next().context("Unexpected end of file")?;
        let mut fields = line.split_whitespace();
        let keyword = fields.next();
        let context = || format!("Invalid line {:?}", line);
        match keyword {
            Some("ENCODING") => encoding = Some(field(&mut fields).with_context(context)?),
            Some("DWIDTH") => advance = Some(field(&mut fields).with_context(context)?),
            Some("BBX") => {
                let mut parse = || -> Result<(u8, u8, i8, i8)> {
                    Ok((
                        field(&mut fields)?,
                        field(&mut fields)?,
                        field(&mut fields)?,
                        field(&mut fields)?,
                    ))
                };
                bbx = Some(parse().with_context(context)?);
            }
            Some("BITMAP") => break,
            Some("ENDCHAR") => bail!("No BITMAP"),
            _ => {}
        }
    }
    let encoding = encoding.context("No ENCODING")?;
    let advance = advance.context("No DWIDTH")?;
    let (width, height, x, y) = bbx.context("No BBX")?;

    let row_len = usize::from(width).div_ceil(8);
    let mut rows = Vec::new();
    for _ in 0..height {
        let line = lines.next().context("Unexpected end of file")?.trim();
        ensure!(
            line.len() == row_len * 2 && line.bytes().all(|b| b.is_ascii_hexdigit()),
            "Invalid bitmap row {:?}",
            line
        );
        let mut row = (0..row_len)
            .map(|i| u8::from_str_radix(&line[i * 2..i * 2 + 2], 16))
            .collect::<Result<Vec<_>, _>>()?;
        // Clear the bits past the width of the glyph
        if let Some(last) = row.last_mut() {
            *last &= 0xffu8 << (row_len * 8 - usize::from(width));
        }
        row.resize(Glyph::stride(width), 0);
        rows.push(row);
    }
    ensure!(
        lines.next().map(str::trim) == Some("ENDCHAR"),
        "Expected ENDCHAR after {} bitmap rows",
        height
    );

    Ok(Glyph {
        encoding,
        width,
        height,
        x,
        y,
        advance,
        bitmap: rows.into_iter().rev().flatten().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encodings() -> Encodings {
        "65-66".parse().unwrap()
    }

    fn font() -> Font {
        Font {
            glyphs: vec![
                Glyph {
                    encoding: 65,
                    width: 3,
                    height: 2,
                    x: 1,
                    y: -1,
                    advance: 5,
                    bitmap: vec![0x20, 0, 0xc0, 0],
                },
                Glyph {
                    encoding: 66,
                    width: 17,
                    height: 1,
                    x: -2,
                    y: 0,
                    advance: 18,
                    bitmap: vec![0xff, 0x01, 0x80, 0],
                },
            ],
        }
    }

    #[test]
    fn test_encodings() {
        let text = "32,65-67,161-255";
        let encodings: Encodings = text.parse().unwrap();
        assert_eq!(encodings.0.len(), 1 + 3 + 95);
        assert_eq!(encodings.to_string(), text);
        for invalid in ["", "a", "256", "66,65", "65,65", "65-"] {
            assert!(invalid.parse::<Encodings>().is_err(), "{:?}", invalid);
        }
    }

    #[test]
    fn test_font_data_round_trip() {
        // Data that precedes the font
        let mut data = vec![0xff; 4];
        data.extend(font().encode().unwrap());
        let (decoded, start) = Font::decode(&data, 12, &encodings()).unwrap();
        assert_eq!(decoded, font());
        assert_eq!(start, 4);
        // The second bitmap is at 2 shorts
        assert_eq!(data[20..], [0, 2, 17, 1, 0xfe, 0, 0, 18]);
    }

    #[test]
    fn test_font_bdf_round_trip() {
        let bdf = font().to_bdf("test").unwrap();
        assert!(bdf.contains("BBX 3 2 1 -1\nBITMAP\nC0\n20\nENDCHAR"));
        assert!(bdf.contains("BITMAP\nFF0180\nENDCHAR"));
        assert_eq!(Font::from_bdf(&bdf, &encodings()).unwrap(), font());
    }

    #[test]
    fn test_font_wrong_characters() {
        let bdf = font().to_bdf("test").unwrap();
        for (encodings, message) in [("65-67", "67 is missing"), ("65", "66 is not")] {
            let err = Font::from_bdf(&bdf, &encodings.parse().unwrap()).unwrap_err();
            assert!(err.to_string().contains(message), "{}", err);
        }
    }

    #[test]
    fn test_font_invalid_bdf() {
        let bdf = font().to_bdf("test").unwrap();
        for (from, to) in [
            ("C0\n", ""),
            ("C0\n", "C000\n"),
            ("BBX 3 2 1", "BBX 3 2 200"),
            ("DWIDTH 5 0\n", ""),
        ] {
            let bdf = bdf.replace(from, to);
            assert!(Font::from_bdf(&bdf, &encodings()).is_err(), "{:?}", from);
        }
    }
}
