// SPDX-License-Identifier: GPL-3.0-or-later
//! Extraction of annotated images and fonts from firmware sections.

use anyhow::{Context, Result, ensure};

use super::{DataType, Section};
use crate::annotations::{ImageAnnotation, Images, Labels};
use crate::image::{self, Bitmap, Cursor, Font, ICON_HEADER_SIZE, Icon, ImageFormat, RleImage};
use crate::output::util::read_word;

/// Size of the width and height that follow a run-length encoded image
const RLE_DIMENSIONS_SIZE: usize = 8;

/// An image or font found in a section. The data that is generated from the
/// extracted file is followed by fields that describe it: the header of an
/// icon, or the width and height of a run-length encoded image. Bitmaps,
/// cursors, and fonts have no such fields.
#[derive(Debug, Clone)]
pub struct SectionImage {
    pub name: String,
    pub format: ImageFormat,
    /// Contents of the extracted file
    pub text: String,
    /// Width and height, if the image can't be replaced by one of another size
    pub fixed_dimensions: Option<(usize, usize)>,
    /// Offset of the image data
    pub start: usize,
    /// Offset of the glyph table of a font, which is part of the image data
    pub glyphs: Option<usize>,
    /// Offset of the fields that follow the image data
    pub fields: usize,
    /// End offset of the fields (exclusive)
    pub end: usize,
}

impl SectionImage {
    /// Labels that the image defines in the section, by offset
    pub fn labels(&self) -> Vec<(usize, String)> {
        match &self.format {
            ImageFormat::Icon => vec![(self.fields, format!("{}_icon", self.name))],
            ImageFormat::Rle => vec![
                (self.start, self.name.clone()),
                (self.fields, format!("{}_width", self.name)),
                (self.fields + 4, format!("{}_height", self.name)),
            ],
            ImageFormat::Bitmap | ImageFormat::Cursor => vec![(self.start, self.name.clone())],
            ImageFormat::Font(_) => std::iter::once((self.start, format!("{}_bitmaps", self.name)))
                .chain(self.glyphs.map(|o| (o, format!("{}_glyphs", self.name))))
                .collect(),
        }
    }
}

impl Section {
    /// Extract the annotated images that are in this section, and label them.
    /// This should be called before `analyze()` so that the images aren't
    /// mistaken for strings or pointers.
    pub fn extract_images(&mut self, images: &Images, labels: &mut Labels) -> Result<()> {
        for addr in images.keys() {
            let (Some(annotation), Some(offset)) = (images.get(addr), self.addr_to_offset(addr))
            else {
                continue;
            };
            let image = self
                .extract_image(annotation, offset)
                .with_context(|| format!("Failed to extract the image at {:#010x}", addr))?;

            for offset in (image.start..image.end).step_by(4) {
                let dtype = self.data_types.insert(offset, DataType::Image);
                ensure!(
                    !matches!(dtype, Some(DataType::Image | DataType::Header)),
                    "The image at {:#010x} overlaps another image or a header",
                    addr
                );
            }
            for (offset, label) in image.labels() {
                labels.insert(self.offset_to_addr(offset), label);
            }
            self.images.insert(image.start, image);
        }
        Ok(())
    }

    fn extract_image(&self, annotation: &ImageAnnotation, offset: usize) -> Result<SectionImage> {
        let image = match annotation {
            ImageAnnotation::Icon { name } => {
                let (icon, start) =
                    Icon::decode(&self.data, offset, |addr| self.addr_to_offset(addr))?;
                SectionImage {
                    name: name.clone(),
                    format: ImageFormat::Icon,
                    text: icon.to_image()?.to_xpm(name)?,
                    fixed_dimensions: None,
                    start,
                    glyphs: None,
                    fields: offset,
                    end: offset + ICON_HEADER_SIZE,
                }
            }
            ImageAnnotation::Rle {
                name,
                width,
                height,
            } => {
                let rle = RleImage::decode(&self.data[offset..], *width, *height)?;
                let fields = offset + rle.encode().len();
                let end = fields + RLE_DIMENSIONS_SIZE;
                ensure!(
                    end <= self.data.len()
                        && read_word(&self.data, fields) as usize == *width
                        && read_word(&self.data, fields + 4) as usize == *height,
                    "The image data is not followed by {}x{}",
                    width,
                    height
                );
                SectionImage {
                    name: name.clone(),
                    format: ImageFormat::Rle,
                    text: rle.to_image().to_xpm(name)?,
                    fixed_dimensions: None,
                    start: offset,
                    glyphs: None,
                    fields,
                    end,
                }
            }
            ImageAnnotation::Bitmap {
                name,
                width,
                height,
            } => {
                let bitmap = Bitmap::decode(&self.data[offset..], *width, *height)?;
                let end = offset + bitmap.encode().len();
                ensure!(end <= self.data.len(), "Bitmap data is too short");
                SectionImage {
                    name: name.clone(),
                    format: ImageFormat::Bitmap,
                    text: bitmap.to_image().to_xpm(name)?,
                    fixed_dimensions: Some((*width, *height)),
                    start: offset,
                    glyphs: None,
                    fields: end,
                    end,
                }
            }
            ImageAnnotation::Cursor { name, height } => {
                let cursor = Cursor::decode(&self.data[offset..], *height)?;
                let end = offset + cursor.encode().len();
                SectionImage {
                    name: name.clone(),
                    format: ImageFormat::Cursor,
                    text: cursor.to_image()?.to_xpm(name)?,
                    fixed_dimensions: None,
                    start: offset,
                    glyphs: None,
                    fields: end,
                    end,
                }
            }
            ImageAnnotation::Font { name, encodings } => {
                let encodings = encodings.parse()?;
                let (font, start) = Font::decode(&self.data, offset, &encodings)?;
                let end = start + font.encode()?.len();
                SectionImage {
                    name: name.clone(),
                    text: font.to_bdf(name)?,
                    format: ImageFormat::Font(encodings),
                    fixed_dimensions: None,
                    start,
                    glyphs: Some(offset),
                    fields: end,
                    end,
                }
            }
        };

        ensure!(
            !image.name.is_empty()
                && image
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "Invalid image name {:?}",
            image.name
        );
        ensure!(
            self.images.values().all(|other| other.name != image.name),
            "Duplicate image name {:?}",
            image.name
        );

        // The rebuilt firmware is only identical if nothing was lost
        let encoded = image::encode(&image.text, &image.format, self.offset_to_addr(image.start))?;
        ensure!(
            encoded == self.data[image.start..image.fields],
            "Encoding the extracted image does not reproduce the original data"
        );
        Ok(image)
    }
}
