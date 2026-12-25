// SPDX-License-Identifier: GPL-3.0-or-later
//! Extraction of annotated tunes from firmware sections.

use anyhow::{Context, Result, ensure};

use super::{DataType, Section, is_valid_name};
use crate::annotations::{Labels, Sounds};
use crate::sound::Tune;

/// A tune found in a section
#[derive(Debug, Clone)]
pub struct SectionTune {
    pub name: String,
    /// Contents of the extracted file
    pub text: String,
    /// Number of notes
    pub notes: usize,
    /// End offset of the notes (exclusive)
    pub end: usize,
}

impl Section {
    /// Extract the annotated tunes that are in this section, and label them.
    /// Like `extract_images()`, this should be called before `analyze()`.
    pub fn extract_sounds(&mut self, sounds: &Sounds, labels: &mut Labels) -> Result<()> {
        for addr in sounds.keys() {
            let (Some(annotation), Some(offset)) = (sounds.get(addr), self.addr_to_offset(addr))
            else {
                continue;
            };
            let name = &annotation.name;
            ensure!(is_valid_name(name), "Invalid tune name {:?}", name);
            ensure!(
                self.tunes.values().all(|other| other.name != *name),
                "Duplicate tune name {:?}",
                name
            );

            let tune = Tune::decode(&self.data[offset..], annotation.notes)
                .with_context(|| format!("Failed to extract the tune at {:#010x}", addr))?;
            let end = offset + tune.encode().len();
            for offset in (offset..end).step_by(4) {
                let dtype = self.data_types.insert(offset, DataType::Sound);
                ensure!(
                    !matches!(
                        dtype,
                        Some(DataType::Sound | DataType::Image | DataType::Header)
                    ),
                    "The tune at {:#010x} overlaps another tune, an image, or a header",
                    addr
                );
            }
            labels.insert(addr, name.clone());
            self.tunes.insert(
                offset,
                SectionTune {
                    name: name.clone(),
                    text: tune.to_text(name),
                    notes: annotation.notes,
                    end,
                },
            );
        }
        Ok(())
    }
}
