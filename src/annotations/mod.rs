// SPDX-License-Identifier: GPL-3.0-or-later
//! Annotation loading and management for labels, comments, functions, operands, and relocations.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::ops::{Deref, DerefMut};
use std::path::Path;

use crate::hardware::SystemConstants;
use crate::mips::regs::gpr_name_to_number;

/// Generate a label string from a prefix and address (e.g., "data_0xbfc00000").
pub fn make_label(prefix: &str, addr: u32) -> String {
    format!("{}{:#010x}", prefix, addr)
}

/// Strip a "0x" or "0X" prefix from a string, if present.
pub fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// Parse a hex address string with optional 0x/0X prefix
fn parse_hex_addr(s: &str) -> Result<u32> {
    u32::from_str_radix(strip_hex_prefix(s), 16)
        .with_context(|| format!("Invalid hex address {:?}", s))
}

/// Deserialize an address written as a hex string.
fn deserialize_addr<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    let addr = String::deserialize(deserializer)?;
    parse_hex_addr(&addr).map_err(serde::de::Error::custom)
}

/// Load and deserialize a JSON file with standardized error context.
fn load_json_file<T: serde::de::DeserializeOwned>(path: &Path, description: &str) -> Result<T> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open {} file {:?}", description, path))?;
    serde_json::from_reader(file)
        .with_context(|| format!("Failed to parse {} file {:?}", description, path))
}

/// Load an annotation file that may be missing, in which case there are no
/// annotations of its kind.
fn load_optional<T: Default>(path: &Path, load: fn(&Path) -> Result<T>) -> Result<T> {
    if path.exists() {
        load(path)
    } else {
        Ok(T::default())
    }
}

/// Generic map from addresses to values, loaded from JSON.
/// JSON format: [{ "0xaddr": value }, ...]
#[derive(Debug)]
pub struct AddrMap<T>(HashMap<u32, T>);

impl<T> Default for AddrMap<T> {
    fn default() -> Self {
        AddrMap(HashMap::new())
    }
}

impl<T: serde::de::DeserializeOwned> AddrMap<T> {
    pub fn load(path: &Path, description: &str) -> Result<Self> {
        let json = load_json_file(path, description)?;
        Self::from_entries(json).with_context(|| format!("Invalid {} file {:?}", description, path))
    }

    /// Build the map, rejecting unparsable addresses and addresses that appear
    /// in more than one entry.
    fn from_entries(entries: Vec<HashMap<String, T>>) -> Result<Self> {
        let mut map = HashMap::new();
        for (addr_str, value) in entries.into_iter().flatten() {
            let addr = parse_hex_addr(&addr_str)?;
            ensure!(
                map.insert(addr, value).is_none(),
                "Duplicate address {:#x}",
                addr
            );
        }
        Ok(AddrMap(map))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn get(&self, addr: u32) -> Option<&T> {
        self.0.get(&addr)
    }
    pub fn remove(&mut self, addr: u32) -> Option<T> {
        self.0.remove(&addr)
    }
    pub fn insert(&mut self, addr: u32, value: T) {
        self.0.insert(addr, value);
    }
    pub fn contains_key(&self, addr: u32) -> bool {
        self.0.contains_key(&addr)
    }
    /// Keep only the entries whose address satisfies `keep`.
    pub fn retain(&mut self, keep: impl Fn(u32) -> bool) {
        self.0.retain(|&addr, _| keep(addr));
    }
    pub fn keys(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.keys().copied()
    }
}

/// Define an annotation type that wraps an `AddrMap` and derefs to it.
/// Distinct types keep, for example, comments from being passed as labels.
macro_rules! annotation_map {
    ($(#[$attr:meta])* $name:ident, $value:ty, $description:literal) => {
        $(#[$attr])*
        #[derive(Debug, Default)]
        pub struct $name(AddrMap<$value>);

        impl $name {
            pub fn load_from_file(path: &Path) -> Result<Self> {
                Ok(Self(AddrMap::load(path, $description)?))
            }
        }

        impl Deref for $name {
            type Target = AddrMap<$value>;
            fn deref(&self) -> &Self::Target {
                &self.0
            }
        }

        impl DerefMut for $name {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.0
            }
        }
    };
}

annotation_map!(
    /// Named labels for addresses (branch targets, function names, data labels)
    Labels,
    String,
    "labels"
);

annotation_map!(
    /// Comments for addresses
    Comments,
    String,
    "comments"
);

annotation_map!(
    /// Function descriptions for addresses
    Functions,
    String,
    "functions"
);

annotation_map!(
    /// BSS variable names for offsets
    BssNames,
    String,
    "bss names"
);

annotation_map!(
    /// Pointers to devices. The key is the address of a variable that holds a
    /// device base ("BASE_GBE"), or of an instruction after which a register
    /// does ("$a0 = BASE_MEC").
    Pointers,
    String,
    "pointers"
);

impl Pointers {
    /// Resolve the names to register numbers and base addresses.
    pub fn resolve(&self, sys_consts: &SystemConstants) -> Result<DevicePointers> {
        let mut pointers = DevicePointers::default();
        for (&addr, value) in &self.0.0 {
            let (reg, base_name) = match value.split_once(" = ") {
                Some((reg, base_name)) => (Some(reg), base_name),
                None => (None, value.as_str()),
            };
            let base = sys_consts
                .lookup_device_base(base_name)
                .with_context(|| format!("Unknown device {:?} at {:#x}", base_name, addr))?;
            pointers.bases.insert(base);
            if let Some(reg) = reg {
                let reg_num = gpr_name_to_number(reg)
                    .with_context(|| format!("Unknown register {:?} at {:#x}", reg, addr))?;
                pointers.registers.insert(addr, (reg_num as usize, base));
            } else {
                pointers.variables.insert(addr, base);
            }
        }
        Ok(pointers)
    }
}

/// Table of case addresses that a switch statement jumps through
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JumpTable {
    /// Address of the table
    #[serde(deserialize_with = "deserialize_addr")]
    pub table: u32,
    /// Number of addresses in the table
    pub entries: usize,
}

annotation_map!(
    /// Jump tables. The key is the address of the jr instruction that uses the
    /// table.
    JumpTables,
    JumpTable,
    "jump tables"
);

/// Resolved pointer annotations
#[derive(Debug, Default)]
pub struct DevicePointers {
    /// Device base held by each variable
    pub variables: HashMap<u32, u32>,
    /// Register and the device base it holds after each instruction
    pub registers: HashMap<u32, (usize, u32)>,
    /// All device bases that are pointed to
    pub bases: HashSet<u32>,
}

annotation_map!(
    /// Operand replacements for addresses: address -> (search -> replacement)
    Operands,
    HashMap<String, String>,
    "operands"
);

/// An image or font embedded in the firmware
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum ImageAnnotation {
    /// Icon made of single-color layers. The address is that of its header.
    Icon { name: String },
    /// Run-length encoded image. The address is that of its data.
    Rle {
        name: String,
        width: usize,
        height: usize,
    },
    /// Uncompressed single-color bitmap. The address is that of its data.
    Bitmap {
        name: String,
        width: usize,
        height: usize,
    },
    /// Hardware cursor glyph, 32 pixels wide. The address is that of its data.
    Cursor { name: String, height: usize },
    /// Bitmap font. The address is that of its glyph table. The encodings are
    /// the codes of its characters, like "32-126,161".
    Font { name: String, encodings: String },
}

annotation_map!(
    /// Images and fonts to extract
    Images,
    ImageAnnotation,
    "images"
);

/// A tune embedded in the firmware
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoundAnnotation {
    pub name: String,
    /// Number of notes
    pub notes: usize,
}

annotation_map!(
    /// Tunes to extract
    Sounds,
    SoundAnnotation,
    "sounds"
);

/// A block of data that is a single object
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataBlock {
    /// Size in bytes
    pub size: usize,
    /// Whether it is a program for the sequencer of an Adaptec SCSI controller
    #[serde(default)]
    pub sequencer: bool,
}

annotation_map!(
    /// Blocks of data. Strings inside one don't get labels of their own.
    DataBlocks,
    DataBlock,
    "data blocks"
);

impl Labels {
    /// Insert a generated label if one doesn't already exist.
    pub fn insert_generated(&mut self, addr: u32, prefix: Option<&str>) {
        if self.contains_key(addr) {
            return;
        }
        let label = make_label(prefix.unwrap_or("F_"), addr);
        self.insert(addr, label);
    }

    /// Check if any label exists in the given address range (exclusive of start)
    pub fn has_any_in_range(&self, start: u32, end: u32) -> bool {
        ((start + 1)..end).any(|addr| self.contains_key(addr))
    }
}

impl Operands {
    /// Apply replacements to an operand string for a given address and remove the entry
    pub fn apply_and_remove(&mut self, addr: u32, op_str: &str) -> String {
        if let Some(rules) = self.remove(addr) {
            let mut result = op_str.to_string();
            for (search, replace) in &rules {
                result = replace_token(&result, search, replace);
            }
            result
        } else {
            op_str.to_string()
        }
    }
}

/// Replace a token in a string only when it appears as a complete token
/// A token boundary is defined as: start/end of string, comma, space, parentheses
pub fn replace_token(s: &str, search: &str, replace: &str) -> String {
    if search.is_empty() {
        return s.to_string();
    }

    let mut result = String::new();
    let chars: Vec<char> = s.chars().collect();
    let search_chars: Vec<char> = search.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        // Check if we're at a potential match
        if chars[i..].starts_with(&search_chars) {
            // Check if this is a complete token (not part of a larger number/identifier)
            let before_ok = i == 0 || is_token_boundary(chars[i - 1]);
            let after_ok = i + search_chars.len() >= chars.len()
                || is_token_boundary(chars[i + search_chars.len()]);

            if before_ok && after_ok {
                result.push_str(replace);
                i += search_chars.len();
                continue;
            }
        }
        result.push(chars[i]);
        i += 1;
    }

    result
}

/// Check if a character is a token boundary for operand replacement
fn is_token_boundary(c: char) -> bool {
    matches!(c, ' ' | ',' | '(' | ')' | '\t')
}

/// A single relocation entry defining a region that executes at a different address
#[derive(Debug, Clone, Deserialize)]
pub struct RelocationEntry {
    /// Section name this relocation applies to
    pub section: String,
    /// Start offset within the section (ROM storage location)
    pub rom_start: String,
    /// End offset within the section (ROM storage location, exclusive)
    pub rom_end: String,
    /// Virtual memory address where this code executes
    pub vma: String,
    /// Name for the ELF section (e.g., "text_ram")
    pub elf_section: String,
}

/// Parsed relocation with addresses converted to u32
#[derive(Debug, Clone)]
pub struct Relocation {
    /// Section name this relocation applies to
    pub section: String,
    /// Start address in ROM
    pub rom_start: u32,
    /// End address in ROM (exclusive)
    pub rom_end: u32,
    /// Virtual memory address where code executes
    pub vma: u32,
    /// Name for the ELF section
    pub elf_section: String,
}

/// Relocations for code that executes at different addresses than where it's stored
#[derive(Debug, Default)]
pub struct Relocations(Vec<Relocation>);

impl Relocations {
    pub fn load_from_file(path: &Path) -> Result<Self> {
        let entries: Vec<RelocationEntry> = load_json_file(path, "relocations")?;

        let relocations = entries
            .into_iter()
            .map(|entry| {
                Ok(Relocation {
                    rom_start: parse_hex_addr(&entry.rom_start)?,
                    rom_end: parse_hex_addr(&entry.rom_end)?,
                    vma: parse_hex_addr(&entry.vma)?,
                    section: entry.section,
                    elf_section: entry.elf_section,
                })
            })
            .collect::<Result<_>>()
            .with_context(|| format!("Invalid relocations file {:?}", path))?;

        Ok(Relocations(relocations))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Get all relocations for a specific section
    pub fn for_section(&self, section_name: &str) -> Vec<&Relocation> {
        self.0
            .iter()
            .filter(|r| r.section == section_name)
            .collect()
    }
}

/// All annotations bundled together for convenience
pub struct Annotations {
    pub labels: Labels,
    pub comments: Comments,
    pub funcs: Functions,
    pub operands: Operands,
    pub relocations: Relocations,
    pub bss_names: BssNames,
    pub pointers: Pointers,
    pub jump_tables: JumpTables,
    pub images: Images,
    pub sounds: Sounds,
    pub data_blocks: DataBlocks,
}

impl Annotations {
    /// Load all annotations from a directory containing labels.json, comments.json,
    /// functions.json, operands.json, and optionally relocations.json.
    pub fn load_from_dir(dir: &Path) -> Result<Self> {
        let labels = Labels::load_from_file(&dir.join("labels.json"))?;
        let comments = Comments::load_from_file(&dir.join("comments.json"))?;
        let funcs = Functions::load_from_file(&dir.join("functions.json"))?;
        let operands = Operands::load_from_file(&dir.join("operands.json"))?;

        let relocations =
            load_optional(&dir.join("relocations.json"), Relocations::load_from_file)?;
        let bss_names = load_optional(&dir.join("bss.json"), BssNames::load_from_file)?;
        let pointers = load_optional(&dir.join("pointers.json"), Pointers::load_from_file)?;
        let jump_tables = load_optional(&dir.join("jump_tables.json"), JumpTables::load_from_file)?;
        let images = load_optional(&dir.join("images.json"), Images::load_from_file)?;
        let sounds = load_optional(&dir.join("sounds.json"), Sounds::load_from_file)?;
        let data_blocks = load_optional(&dir.join("data_blocks.json"), DataBlocks::load_from_file)?;

        Ok(Annotations {
            labels,
            comments,
            funcs,
            operands,
            relocations,
            bss_names,
            pointers,
            jump_tables,
            images,
            sounds,
            data_blocks,
        })
    }

    /// Print loading statistics
    pub fn print_stats(&self, dir: &Path) {
        println!(
            "Loaded {} labels from {:?}",
            self.labels.len(),
            dir.join("labels.json")
        );
        println!(
            "Loaded {} comments from {:?}",
            self.comments.len(),
            dir.join("comments.json")
        );
        println!(
            "Loaded {} functions from {:?}",
            self.funcs.len(),
            dir.join("functions.json")
        );
        println!(
            "Loaded {} operands from {:?}",
            self.operands.len(),
            dir.join("operands.json")
        );
        if !self.relocations.is_empty() {
            println!(
                "Loaded {} relocations from {:?}",
                self.relocations.len(),
                dir.join("relocations.json")
            );
        }
        if !self.bss_names.is_empty() {
            println!(
                "Loaded {} BSS names from {:?}",
                self.bss_names.len(),
                dir.join("bss.json")
            );
        }
        if !self.jump_tables.is_empty() {
            println!(
                "Loaded {} jump tables from {:?}",
                self.jump_tables.len(),
                dir.join("jump_tables.json")
            );
        }
        if !self.images.is_empty() {
            println!(
                "Loaded {} images from {:?}",
                self.images.len(),
                dir.join("images.json")
            );
        }
        if !self.sounds.is_empty() {
            println!(
                "Loaded {} sounds from {:?}",
                self.sounds.len(),
                dir.join("sounds.json")
            );
        }
        if !self.data_blocks.is_empty() {
            println!(
                "Loaded {} data blocks from {:?}",
                self.data_blocks.len(),
                dir.join("data_blocks.json")
            );
        }
    }

    /// Verify that all annotations have been used.
    /// Returns true if all annotations were consumed, false otherwise.
    /// Prints warnings for any unused annotations.
    pub fn verify_all_used(&self) -> bool {
        let mut all_used = true;

        if !self.comments.is_empty() {
            eprintln!("\nWarning: {} unused comments:", self.comments.len());
            for addr in self.comments.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.comments.get(addr));
            }
            all_used = false;
        }

        if !self.funcs.is_empty() {
            eprintln!(
                "\nWarning: {} unused function descriptions:",
                self.funcs.len()
            );
            for addr in self.funcs.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.funcs.get(addr));
            }
            all_used = false;
        }

        if !self.pointers.is_empty() {
            eprintln!("\nWarning: {} unused pointers:", self.pointers.len());
            for addr in self.pointers.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.pointers.get(addr));
            }
            all_used = false;
        }

        if !self.jump_tables.is_empty() {
            eprintln!("\nWarning: {} unused jump tables:", self.jump_tables.len());
            for addr in self.jump_tables.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.jump_tables.get(addr));
            }
            all_used = false;
        }

        if !self.images.is_empty() {
            eprintln!("\nWarning: {} unused images:", self.images.len());
            for addr in self.images.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.images.get(addr));
            }
            all_used = false;
        }

        if !self.sounds.is_empty() {
            eprintln!("\nWarning: {} unused sounds:", self.sounds.len());
            for addr in self.sounds.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.sounds.get(addr));
            }
            all_used = false;
        }

        if !self.data_blocks.is_empty() {
            eprintln!("\nWarning: {} unused data blocks:", self.data_blocks.len());
            for addr in self.data_blocks.keys() {
                eprintln!("  {:#010x}: {:?}", addr, self.data_blocks.get(addr));
            }
            all_used = false;
        }

        if !self.operands.is_empty() {
            eprintln!(
                "\nWarning: {} unused operand replacements:",
                self.operands.len()
            );
            for addr in self.operands.keys() {
                eprintln!("  {:#010x}", addr);
            }
            all_used = false;
        }

        all_used
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr_map(json: &str) -> Result<AddrMap<String>> {
        AddrMap::from_entries(serde_json::from_str(json).unwrap())
    }

    #[test]
    fn test_addr_map_valid() {
        let map = addr_map(r#"[{ "0x10": "a" }, { "0x20": "b" }, {}]"#).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map.get(0x20).unwrap(), "b");
    }

    #[test]
    fn test_addr_map_invalid_address() {
        let err = addr_map(r#"[{ "0x1g": "a" }]"#).unwrap_err();
        assert!(err.to_string().contains("0x1g"));
    }

    #[test]
    fn test_addr_map_duplicate_address() {
        let err = addr_map(r#"[{ "0xab": "a" }, { "0xAB": "b" }]"#).unwrap_err();
        assert!(err.to_string().contains("0xab"));
    }
}
