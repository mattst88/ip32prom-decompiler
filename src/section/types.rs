// SPDX-License-Identifier: GPL-3.0-or-later
//! Data types and supporting structures for section representation.

use std::collections::{HashMap, HashSet};

use crate::shdr::{SUBSECTION_HEADER_SIZE, SUBSECTION_RODATA, SUBSECTION_RWDATA};

/// Classification of data at a given offset
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataType {
    Header,
    Code,
    Data,
    String,
    Image,
    Sound,
    Sequencer,
    PadZero,
    PadOnes,
    Unknown,
}

impl DataType {
    /// Returns true if this is a padding type (PadZero or PadOnes).
    pub fn is_padding(self) -> bool {
        matches!(self, DataType::PadZero | DataType::PadOnes)
    }

    /// Returns true if this is unclassified data (Unknown or PadZero).
    /// Used to identify gaps that might contain unreachable code.
    pub fn is_unclassified(self) -> bool {
        matches!(self, DataType::Unknown | DataType::PadZero)
    }

    /// Returns true if this is a data-like type that should be emitted as data
    /// (Data, Unknown, PadZero, or PadOnes).
    pub fn is_data_like(self) -> bool {
        matches!(
            self,
            DataType::Data | DataType::Unknown | DataType::PadZero | DataType::PadOnes
        )
    }

    /// Returns the single-character identifier for this data type in XPM images.
    /// XPM (X PixMap) is used for visualizing the section layout.
    pub fn to_xpm_char(self) -> char {
        match self {
            DataType::Header => 'h',
            DataType::Code => 'c',
            DataType::Data => 'd',
            DataType::String => 's',
            DataType::Image => 'i',
            DataType::Sound => 'n',
            DataType::Sequencer => 'q',
            DataType::PadZero => '0',
            DataType::PadOnes => '1',
            DataType::Unknown => 'u',
        }
    }

    /// Returns the hex color code for this data type in XPM visualization.
    pub fn xpm_color(self) -> &'static str {
        match self {
            DataType::Header => "#1e90ff",    // Blue
            DataType::Code => "#dc143c",      // Red
            DataType::Data => "#ffff00",      // Yellow
            DataType::String => "#00ff00",    // Green
            DataType::Image => "#ff00ff",     // Magenta
            DataType::Sound => "#ffa500",     // Orange
            DataType::Sequencer => "#00ffff", // Cyan
            DataType::PadZero => "#000000",   // Black
            DataType::PadOnes => "#ffffff",   // White
            DataType::Unknown => "#808080",   // Gray
        }
    }
}

/// Signedness for the low 16 bits of a constructed address
/// - Unsigned: for ORI instruction (bitwise OR, zero-extended)
/// - Signed: for ADDIU and load/store instructions (sign-extended)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signedness {
    Unsigned,
    Signed,
}

impl Signedness {
    /// Returns the macro suffix for HI/LO macros.
    /// Signed uses no suffix (default), unsigned uses "_UNSIGNED" suffix.
    pub fn macro_suffix(self) -> &'static str {
        match self {
            Signedness::Signed => "",
            Signedness::Unsigned => "_UNSIGNED",
        }
    }
}

/// Represents a fully constructed 32-bit address from lui + addiu/ori/load/store pattern
#[derive(Debug, Clone, Copy)]
pub struct ConstructedAddr {
    /// Upper 16 bits (from lui instruction)
    pub hi_bits: u32,
    /// Lower 16 bits (from addiu/ori/displacement)
    pub lo_bits: i32,
    /// Whether the low bits are sign-extended or zero-extended
    pub signedness: Signedness,
    /// Whether this address is used for a memory access (load/store)
    pub is_memory_access: bool,
    /// Size of the memory access in bytes (1, 2, 4, or 8)
    pub access_size: u8,
}

impl ConstructedAddr {
    pub fn new(hi_bits: u32, lo_bits: i32, signedness: Signedness) -> Self {
        Self {
            hi_bits,
            lo_bits,
            signedness,
            is_memory_access: false,
            access_size: 4,
        }
    }

    pub fn new_memory_access(
        hi_bits: u32,
        lo_bits: i32,
        signedness: Signedness,
        access_size: u8,
    ) -> Self {
        Self {
            hi_bits,
            lo_bits,
            signedness,
            is_memory_access: true,
            access_size,
        }
    }

    /// Compute the full 32-bit address
    pub fn address(&self) -> u32 {
        match self.signedness {
            Signedness::Unsigned => (self.hi_bits << 16) | (self.lo_bits as u32 & 0xffff),
            Signedness::Signed => ((self.hi_bits << 16) as i32 + self.lo_bits) as u32,
        }
    }
}

/// Tracks an optional value for each of the 32 MIPS registers.
#[derive(Debug, Clone)]
pub struct RegisterState<T> {
    regs: [Option<T>; 32],
}

impl<T: Copy> Default for RegisterState<T> {
    fn default() -> Self {
        Self { regs: [None; 32] }
    }
}

impl<T: Copy> RegisterState<T> {
    /// Returns the state of the given register, if it is known.
    pub fn get(&self, reg: usize) -> Option<T> {
        self.regs[reg]
    }

    /// Marks the state of the given register as unknown.
    pub fn clear(&mut self, reg: usize) {
        self.regs[reg] = None;
    }

    /// Sets the state of a register. Protects `$zero` from modification.
    pub fn set(&mut self, reg: usize, value: T) {
        if reg != 0 {
            self.regs[reg] = Some(value);
        }
    }

    /// Copies the state from one register to another, including unknown state.
    /// Protects `$zero` from modification.
    pub fn copy(&mut self, src_reg: usize, dst_reg: usize) {
        if dst_reg != 0 {
            self.regs[dst_reg] = self.regs[src_reg];
        }
    }
}

/// A lui whose address construction is still pending in a register
#[derive(Debug, Clone, Copy)]
pub struct LuiState {
    /// Offset of the lui instruction that set this register
    pub lui_offset: usize,
    /// Upper 16 bits from the lui immediate
    pub bits: u32,
}

/// Tracks lui state for all 32 MIPS registers
pub type RegisterLuiState = RegisterState<LuiState>;

/// What is known about the contents of the registers while following a code path.
#[derive(Debug, Clone, Default)]
pub struct RegisterTracker {
    /// Registers holding the upper half of an address
    pub lui: RegisterLuiState,
    /// Registers holding a fully constructed address.
    /// This is used after ADDIU/ORI completes an address construction,
    /// so subsequent load/stores with non-zero offsets can still be recognized.
    pub known_addrs: RegisterState<u32>,
    /// Registers holding a device base plus a lui, for offsets that don't fit in 16 bits
    pub high_offsets: RegisterState<HighOffset>,
    /// Known addresses saved in the stack frame and the size of the store that
    /// saved them, by offset from `$sp`
    pub stack: HashMap<i64, (u32, u8)>,
}

/// A device base with the upper half of a register offset added to it
#[derive(Debug, Clone, Copy)]
pub struct HighOffset {
    pub base: u32,
    pub lui: LuiState,
}

/// GPR number of the stack pointer
pub const SP: usize = 29;

impl RegisterTracker {
    /// Forget everything about a register that has been overwritten.
    pub fn clear(&mut self, reg: usize) {
        self.lui.clear(reg);
        self.known_addrs.clear(reg);
        self.high_offsets.clear(reg);
        if reg == SP {
            self.stack.clear();
        }
    }

    /// Copy everything known about one register to another.
    pub fn copy(&mut self, src_reg: usize, dst_reg: usize) {
        self.lui.copy(src_reg, dst_reg);
        self.known_addrs.copy(src_reg, dst_reg);
        self.high_offsets.copy(src_reg, dst_reg);
        if dst_reg == SP {
            self.stack.clear();
        }
    }

    /// Get the known address that a load from the stack frame reads, if it reads
    /// all of what was saved.
    pub fn load_stack(&self, offset: i64, size: u8) -> Option<u32> {
        let &(addr, saved_size) = self.stack.get(&offset)?;
        (size == saved_size).then_some(addr)
    }

    /// Forget the known addresses that a store to the stack frame overwrites.
    pub fn clear_stack(&mut self, offset: i64, size: u8) {
        let end = offset + i64::from(size);
        self.stack.retain(|&saved, &mut (_, saved_size)| {
            saved >= end || saved + i64::from(saved_size) <= offset
        });
    }

    /// Forget the known addresses in registers that a function call may overwrite.
    pub fn clear_caller_saved(&mut self) {
        for reg in (1..=15).chain([24, 25]) {
            self.known_addrs.clear(reg);
            self.high_offsets.clear(reg);
        }
    }
}

/// Get the ELF section name for a data subsection index.
pub fn subsection_name(index: usize) -> &'static str {
    match index {
        SUBSECTION_RODATA => "rodata",
        SUBSECTION_RWDATA => "rwdata",
        _ => panic!("Unexpected subsection index: {}", index),
    }
}

/// A subsection within a loadable section
#[derive(Debug, Clone)]
pub struct Subsection {
    /// Load address where this subsection is relocated at runtime (VMA)
    pub load_addr: u32,
    /// Offset within the section data where the subsection header starts
    pub header_offset: usize,
    /// Offset within the section data where the code starts (after 8-byte header)
    pub code_offset: usize,
    /// Length of the subsection code (not including the header)
    pub length: usize,
    /// Whether this is the first subsection (index 0), which has special
    /// handling for the header area at load_addr
    pub is_first: bool,
    /// Whether this is a virtual subsection from relocation config (no firmware header)
    pub is_virtual: bool,
    /// ELF section name for virtual subsections (e.g., "text_ram")
    pub elf_section: Option<String>,
}

impl Subsection {
    /// ELF section name for a virtual subsection, without the leading dot.
    pub fn elf_section_name(&self) -> &str {
        self.elf_section.as_deref().unwrap_or("text_ram")
    }

    /// Check if an address is within this subsection's mapped range (VMA space).
    pub fn contains_addr(&self, addr: u32) -> bool {
        if self.is_first {
            // First subsection: header area OR code area
            let in_header =
                addr >= self.load_addr && addr < self.load_addr + SUBSECTION_HEADER_SIZE as u32;
            let code_load_addr = self.load_addr + self.code_offset as u32;
            let in_code = addr >= code_load_addr && addr < code_load_addr + self.length as u32;
            in_header || in_code
        } else {
            // Virtual and non-first subsections: simple range check
            addr >= self.load_addr && addr < self.load_addr + self.length as u32
        }
    }

    /// Convert an address (VMA) to an offset within the section data, if the address
    /// is within this subsection's mapped range.
    pub fn addr_to_offset(&self, addr: u32) -> Option<usize> {
        if !self.contains_addr(addr) {
            return None;
        }
        if self.is_first {
            // First subsection uses direct mapping: offset = addr - load_addr
            Some((addr - self.load_addr) as usize)
        } else {
            // Other subsections: offset = code_offset + (addr - load_addr)
            Some(self.code_offset + (addr - self.load_addr) as usize)
        }
    }

    /// Convert a section data offset to an address (VMA), if the offset is within
    /// this subsection's range.
    pub fn offset_to_addr(&self, offset: usize) -> Option<u32> {
        let in_range = if self.is_first {
            offset < SUBSECTION_HEADER_SIZE
                || (offset >= self.code_offset && offset < self.code_offset + self.length)
        } else {
            offset >= self.code_offset && offset < self.code_offset + self.length
        };
        if !in_range {
            return None;
        }
        if self.is_first {
            // First subsection uses direct mapping: addr = load_addr + offset
            Some(self.load_addr + offset as u32)
        } else {
            // Other subsections: addr = load_addr + (offset - code_offset)
            Some(self.load_addr + (offset - self.code_offset) as u32)
        }
    }
}

/// A detected string in the binary
#[derive(Debug, Clone)]
pub struct DetectedString {
    /// Length of the string including NUL terminator (but not padding)
    pub length: usize,
    /// The escaped string content (ready for assembly output)
    pub escaped: String,
}

/// Control flow information discovered during code analysis.
/// Groups together branch targets, function boundaries, and unreachable code markers.
#[derive(Debug, Clone, Default)]
pub struct ControlFlowInfo {
    /// Offsets that are targets of branch/jump instructions (need labels)
    pub branch_targets: HashSet<usize>,
    /// Offsets that contain branch/jump instructions (for CFG construction)
    pub branch_offsets: HashSet<usize>,
    /// Offsets that are targets of function call instructions (jal, bal, etc.)
    /// These get F_ prefix labels instead of L_ prefix
    pub function_starts: HashSet<usize>,
    /// Offsets immediately after function returns (jr + delay slot)
    /// Used to calculate function bounds
    pub function_ends: HashSet<usize>,
    /// Offsets of unreachable code (gaps between code blocks that disassemble)
    /// These are emitted as instructions but marked with an "unreachable" comment
    pub unreachable_code: HashSet<usize>,
}

/// Results accumulated during code discovery.
/// Groups constructed addresses, known memory accesses, and indirect jump targets.
#[derive(Debug, Clone, Default)]
pub struct DiscoveryResults {
    /// Maps instruction offsets to constructed addresses (from lui + addiu/ori/load/store patterns)
    /// Used to emit HI/LO macros in the output
    pub constructed_addrs: HashMap<usize, ConstructedAddr>,
    /// Maps instruction offsets to known memory access info (base_addr, displacement).
    /// These are load/store instructions that use a register with a known constructed address
    /// plus a displacement. Unlike constructed_addrs, these don't trigger label generation.
    pub known_addr_accesses: HashMap<usize, (u32, i64)>,
    /// Maps jr instruction offsets to their resolved target offsets.
    /// This captures indirect jumps where the target register has a known address
    /// (e.g., from KSEG1 OR patterns like: lui+addiu+or(KSEG1)+jr)
    pub indirect_jump_targets: HashMap<usize, usize>,
    /// Maps jr instruction offsets to the offsets of the cases in their jump table
    pub jump_table_targets: HashMap<usize, Vec<usize>>,
    /// Maps lui instruction offsets to the lowest device register they are used
    /// for, as (base_addr, register offset), when the lui is added to a known device base
    pub known_addr_luis: HashMap<usize, (u32, i64)>,
    /// Addresses of the pointer annotations that were used
    pub used_pointers: HashSet<u32>,
}
