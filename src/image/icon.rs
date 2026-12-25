// SPDX-License-Identifier: GPL-3.0-or-later
//! Icons made of single-color bitmap layers.
//!
//! An icon is stored as the bitmap of each layer, the table of layers, and a
//! header, in that order:
//!
//! ```text
//! struct layer { int color, x, y, width, height; short *bitmap; };
//! struct icon { int width, height, x, y; struct layer *layers; };
//! ```
//!
//! The table ends with a zeroed layer. Coordinates and bitmap rows count from
//! the bottom up. Bitmap rows are padded to 2 bytes and bitmaps to 4 bytes.

use anyhow::{Context, Result, ensure};
use byteorder::{BigEndian, ByteOrder};
use std::fmt::Write;

use super::xpm::{IndexedImage, PaletteEntry};

/// Size of the icon header in bytes
pub const ICON_HEADER_SIZE: usize = 20;
/// Size of an entry in the layer table in bytes
const LAYER_SIZE: usize = 24;
/// Largest icon width or height accepted when decoding
const MAX_DIMENSION: u32 = 1024;

const TRANSPARENT: &str = "none";
const COLOR_PREFIX: &str = "color_";

/// The part of the color map that the firmware sets to constant values.
/// Color 9 is the default page color, which $pagecolor overrides.
const COLORS: [(u32, u32); 38] = [
    (0x00, 0x000000),
    (0x01, 0xff0000),
    (0x02, 0x00ff00),
    (0x03, 0xffff00),
    (0x04, 0x0000ff),
    (0x05, 0xff00ff),
    (0x06, 0x00ffff),
    (0x07, 0xf0f0f0),
    (0x08, 0x7f9ebf),
    (0x09, 0x606070),
    (0x0a, 0x606070),
    (0x0e, 0x4040c0),
    (0x14, 0x5555d5),
    (0x15, 0x8080ff),
    (0x16, 0x55d5d5),
    (0x17, 0x80ffff),
    (0x18, 0x55d555),
    (0x19, 0x80ff80),
    (0x1a, 0xd555d5),
    (0x1b, 0xff80ff),
    (0x1c, 0xd55555),
    (0x1d, 0xff8080),
    (0x1e, 0xc28e8e),
    (0x1f, 0x8e6363),
    (0x20, 0x7171c6),
    (0x23, 0x2a2a2a),
    (0x24, 0x555555),
    (0x25, 0x808080),
    (0x26, 0xaaaaaa),
    (0x27, 0xd5d5d5),
    (0x33, 0x555555),
    (0x34, 0xc67171),
    (0x35, 0x71c671),
    (0x36, 0x8e8e38),
    (0x37, 0x7171c6),
    (0x38, 0x8e388e),
    (0x39, 0x388383),
    (0x3a, 0xaaaaaa),
];

/// Color to display for a color map index
fn display_color(index: u32) -> String {
    let rgb = COLORS
        .iter()
        .find(|(i, _)| *i == index)
        .map_or(0, |(_, rgb)| *rgb);
    format!("#{:06x}", rgb)
}

/// The pixels of an icon that have one color
#[derive(Debug, Clone, PartialEq, Eq)]
struct Layer {
    color: u32,
    x: usize,
    y: usize,
    width: usize,
    height: usize,
    bitmap: Vec<u8>,
}

impl Layer {
    fn stride(width: usize) -> usize {
        width.div_ceil(16) * 2
    }

    fn is_set(&self, x: usize, y: usize) -> bool {
        let byte = self.bitmap[y * Self::stride(self.width) + x / 8];
        byte & (0x80 >> (x % 8)) != 0
    }

    /// Bitmap padded to the alignment of the next object
    fn padded_bitmap(&self) -> Vec<u8> {
        let mut bitmap = self.bitmap.clone();
        bitmap.resize(bitmap.len().next_multiple_of(4), 0);
        bitmap
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    pub width: usize,
    pub height: usize,
    layers: Vec<Layer>,
}

impl Icon {
    /// Decode the icon whose header is at `header` in `data`. `to_offset`
    /// converts pointers to offsets in `data`. Returns the icon and the offset
    /// of its first bitmap.
    pub fn decode(
        data: &[u8],
        header: usize,
        to_offset: impl Fn(u32) -> Option<usize>,
    ) -> Result<(Self, usize)> {
        let bytes = |offset: usize, len: usize| {
            data.get(offset..offset + len)
                .context("Icon extends past the end of the section")
        };
        let pointer = |addr: u32| {
            to_offset(addr).with_context(|| format!("Invalid pointer {:#x} in icon", addr))
        };

        let fields = bytes(header, ICON_HEADER_SIZE)?;
        let width = BigEndian::read_u32(fields);
        let height = BigEndian::read_u32(&fields[4..]);
        ensure!(
            (1..=MAX_DIMENSION).contains(&width) && (1..=MAX_DIMENSION).contains(&height),
            "Invalid icon size {}x{}",
            width,
            height
        );
        let table = pointer(BigEndian::read_u32(&fields[16..]))?;

        let mut start = table;
        let mut layers = Vec::new();
        for offset in (table..).step_by(LAYER_SIZE) {
            let entry = bytes(offset, LAYER_SIZE)?;
            if entry.iter().all(|&b| b == 0) {
                break;
            }
            let mut fields = [0u32; 6];
            BigEndian::read_u32_into(entry, &mut fields);
            let [color, x, y, w, h, bitmap] = fields;
            ensure!(
                x.checked_add(w).is_some_and(|right| right <= width)
                    && y.checked_add(h).is_some_and(|top| top <= height),
                "Layer {} is outside of the icon",
                layers.len()
            );
            let bitmap = pointer(bitmap)?;
            start = start.min(bitmap);
            layers.push(Layer {
                color,
                x: x as usize,
                y: y as usize,
                width: w as usize,
                height: h as usize,
                bitmap: bytes(bitmap, Layer::stride(w as usize) * h as usize)?.to_vec(),
            });
        }

        let icon = Icon {
            width: width as usize,
            height: height as usize,
            layers,
        };
        Ok((icon, start))
    }

    /// Build the bitmaps and layer table as they appear at address `base`.
    pub fn encode(&self, base: u32) -> Vec<u8> {
        let mut out = Vec::new();
        let mut table = Vec::new();
        for layer in &self.layers {
            let bitmap_addr = base + out.len() as u32;
            for field in [
                layer.color,
                layer.x as u32,
                layer.y as u32,
                layer.width as u32,
                layer.height as u32,
                bitmap_addr,
            ] {
                table.extend(field.to_be_bytes());
            }
            out.extend(layer.padded_bitmap());
        }
        out.extend(table);
        out.extend([0; LAYER_SIZE]);
        out
    }

    /// Draw the layers into a single image, with one palette entry per layer.
    pub fn to_image(&self) -> Result<IndexedImage> {
        let mut palette = vec![PaletteEntry {
            symbol: TRANSPARENT.to_string(),
            color: "None".to_string(),
        }];
        let mut pixels = vec![0; self.width * self.height];
        for layer in &self.layers {
            for y in 0..layer.height {
                for x in 0..layer.width {
                    if layer.is_set(x, y) {
                        let row = self.height - 1 - (layer.y + y);
                        let pixel = &mut pixels[row * self.width + layer.x + x];
                        ensure!(*pixel == 0, "Icon layers overlap");
                        *pixel = palette.len();
                    }
                }
            }
            palette.push(PaletteEntry {
                symbol: format!("{}{}", COLOR_PREFIX, layer.color),
                color: display_color(layer.color),
            });
        }
        Ok(IndexedImage {
            width: self.width,
            height: self.height,
            palette,
            pixels,
        })
    }

    /// Split an image into layers, one for each palette entry that is used.
    pub fn from_image(image: &IndexedImage) -> Result<Self> {
        let mut layers = Vec::new();
        for (index, entry) in image.palette.iter().enumerate() {
            if entry.symbol == TRANSPARENT {
                continue;
            }
            let color = entry
                .symbol
                .strip_prefix(COLOR_PREFIX)
                .and_then(|color| color.parse::<u8>().ok())
                .with_context(|| {
                    format!(
                        "Palette entry {:?} is not \"none\" or \"color_<0-255>\"",
                        entry.symbol
                    )
                })?;

            // Coordinates counted from the bottom up
            let points: Vec<(usize, usize)> = (0..image.pixels.len())
                .filter(|&i| image.pixels[i] == index)
                .map(|i| (i % image.width, image.height - 1 - i / image.width))
                .collect();
            let (Some(left), Some(right), Some(bottom), Some(top)) = (
                points.iter().map(|p| p.0).min(),
                points.iter().map(|p| p.0).max(),
                points.iter().map(|p| p.1).min(),
                points.iter().map(|p| p.1).max(),
            ) else {
                continue;
            };

            let width = right - left + 1;
            let height = top - bottom + 1;
            let stride = Layer::stride(width);
            let mut bitmap = vec![0; stride * height];
            for (x, y) in points {
                let x = x - left;
                bitmap[(y - bottom) * stride + x / 8] |= 0x80 >> (x % 8);
            }
            layers.push(Layer {
                color: color.into(),
                x: left,
                y: bottom,
                width,
                height,
                bitmap,
            });
        }
        Ok(Icon {
            width: image.width,
            height: image.height,
            layers,
        })
    }

    /// Format the bitmaps and layer table as assembly.
    pub fn to_assembly(&self, name: &str) -> Result<String> {
        let mut out = String::new();
        for (i, layer) in self.layers.iter().enumerate() {
            writeln!(out, "{}_layer_{}:", name, i)?;
            for row in layer.bitmap.chunks(Layer::stride(layer.width)) {
                let words: Vec<String> = row
                    .chunks(2)
                    .map(|word| format!("{:#06x}", BigEndian::read_u16(word)))
                    .collect();
                writeln!(out, "\t.hword\t{}", words.join(", "))?;
            }
            writeln!(out, "\t.balign\t4, 0")?;
        }
        writeln!(out, "{}_layers:", name)?;
        writeln!(out, "\t/* color, x, y, width, height, bitmap */")?;
        for (i, layer) in self.layers.iter().enumerate() {
            writeln!(
                out,
                "\t.int\t{}, {}, {}, {}, {}, {}_layer_{}",
                layer.color, layer.x, layer.y, layer.width, layer.height, name, i
            )?;
        }
        writeln!(out, "\t.int\t0, 0, 0, 0, 0, 0")?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u32 = 0x8100_0000;

    /// A 17x3 icon with an L of color 7 and a dot of color 1
    fn icon() -> Icon {
        Icon {
            width: 17,
            height: 3,
            layers: vec![
                Layer {
                    color: 7,
                    x: 0,
                    y: 0,
                    width: 17,
                    height: 3,
                    bitmap: vec![
                        0xff, 0xff, 0x80, 0, // bottom row
                        0x80, 0, 0, 0, //
                        0x80, 0, 0, 0, // top row
                    ],
                },
                Layer {
                    color: 1,
                    x: 16,
                    y: 2,
                    width: 1,
                    height: 1,
                    bitmap: vec![0x80, 0],
                },
            ],
        }
    }

    #[test]
    fn test_icon_image_is_top_down() {
        let xpm = icon().to_image().unwrap().to_xpm("test").unwrap();
        let rows = "\"a...............b\",\n\"a................\",\n\"aaaaaaaaaaaaaaaaa\"";
        assert!(xpm.contains(rows), "{}", xpm);
    }

    #[test]
    fn test_icon_image_round_trip() {
        let image = icon().to_image().unwrap();
        assert_eq!(Icon::from_image(&image).unwrap(), icon());
    }

    #[test]
    fn test_icon_data_round_trip() {
        let mut data = icon().encode(BASE);
        let header = data.len();
        // Two bitmaps and three table entries, including the zeroed one
        assert_eq!(header, 12 + 4 + 3 * LAYER_SIZE);
        for field in [17, 3, 0, 0, BASE + 16] {
            data.extend(u32::to_be_bytes(field));
        }
        let (decoded, start) = Icon::decode(&data, header, |addr| {
            addr.checked_sub(BASE).map(|o| o as usize)
        })
        .unwrap();
        assert_eq!(decoded, icon());
        assert_eq!(start, 0);
    }

    #[test]
    fn test_icon_overlap() {
        let mut icon = icon();
        icon.layers[1].x = 0;
        assert!(icon.to_image().is_err());
    }

    #[test]
    fn test_icon_unknown_symbol() {
        let mut image = icon().to_image().unwrap();
        image.palette[1].symbol = "gray".to_string();
        assert!(Icon::from_image(&image).is_err());
    }
}
