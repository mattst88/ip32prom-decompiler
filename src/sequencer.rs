// SPDX-License-Identifier: GPL-3.0-or-later
//! Disassembler for the sequencer of Adaptec AIC-7xxx SCSI controllers.
//!
//! The SCSI controller has a small processor, the sequencer, that runs a program
//! which the driver writes to it. The instruction set and the register names are
//! those of aicasm and aic7xxx.reg in the Linux and FreeBSD drivers, although the
//! program in the firmware isn't the one from those drivers.
//!
//! The instructions are in the format for controllers older than the AIC-7890, 29
//! bits in a little-endian word:
//!
//! | Bits  | ALU operation     | Branch         |
//! | ----- | ----------------- | -------------- |
//! | 28-25 | opcode            | opcode         |
//! | 24    | return            | target, bit 8  |
//! | 23-16 | destination       | target         |
//! | 15-8  | source            | source         |
//! | 7-0   | immediate         | immediate      |
//!
//! An immediate of 0 stands for the accumulator, except in jumps and calls. Those
//! set SINDEX to the source ORed with the immediate.

use byteorder::{ByteOrder, LittleEndian};

const SCSISIG: u8 = 0x03;
const SCSIBUSL: u8 = 0x12;
const INTSTAT: u8 = 0x91;
const ACCUM: u8 = 0x64;
const SINDEX: u8 = 0x65;
const DINDEX: u8 = 0x66;
const ALLZEROS: u8 = 0x6a;

/// Prefix of the symbols in definitions.h, which has registers of other devices too
const PREFIX: &str = "AIC_";

/// A register, or a range of memory
pub struct Register {
    pub addr: u8,
    /// Size in bytes
    pub size: u8,
    pub name: &'static str,
    /// Names of the bits from 7 to 0
    pub bits: [&'static str; 8],
    pub comment: &'static str,
}

impl Register {
    fn contains(&self, addr: u8) -> bool {
        (self.addr..self.addr + self.size).contains(&addr)
    }
}

const NO_BITS: [&str; 8] = [""; 8];

const fn register(addr: u8, size: u8, name: &'static str, bits: [&'static str; 8]) -> Register {
    Register {
        addr,
        size,
        name,
        bits,
        comment: "",
    }
}

const fn variable(addr: u8, size: u8, name: &'static str, comment: &'static str) -> Register {
    Register {
        addr,
        size,
        name,
        bits: NO_BITS,
        comment,
    }
}

/// Where reads and writes have different names, the read one is first.
#[rustfmt::skip]
pub const REGISTERS: &[Register] = &[
    register(0x00, 1, "SCSISEQ", ["TEMODE", "ENSELO", "ENSELI", "ENRSELI", "ENAUTOATNO", "ENAUTOATNI", "ENAUTOATNP", "SCSIRSTO"]),
    register(0x01, 1, "SXFRCTL0", ["DFON", "DFPEXP", "FAST20", "CLRSTCNT", "SPIOEN", "SCAMEN", "CLRCHN", ""]),
    register(0x02, 1, "SXFRCTL1", ["BITBUCKET", "SWRAPEN", "ENSPCHK", "", "", "ENSTIMER", "ACTNEGEN", "STPWEN"]),
    register(SCSISIG, 1, "SCSISIGI", ["CDI", "IOI", "MSGI", "ATNI", "SELI", "BSYI", "REQI", "ACKI"]),
    register(SCSISIG, 1, "SCSISIGO", ["CDO", "IOO", "MSGO", "ATNO", "SELO", "BSYO", "REQO", "ACKO"]),
    register(0x04, 1, "SCSIRATE", ["WIDEXFER", "", "", "", "", "", "", ""]),
    register(0x05, 1, "SCSIID", NO_BITS),
    register(0x06, 1, "SCSIDATL", NO_BITS),
    register(0x08, 3, "STCNT", NO_BITS),
    register(0x0b, 1, "SSTAT0", ["TARGET", "SELDO", "SELDI", "SELINGO", "SWRAP", "SDONE", "SPIORDY", "DMADONE"]),
    register(0x0b, 1, "CLRSINT0", ["", "CLRSELDO", "CLRSELDI", "CLRSELINGO", "CLRSWRAP", "", "CLRSPIORDY", ""]),
    register(0x0c, 1, "SSTAT1", ["SELTO", "ATNTARG", "SCSIRSTI", "PHASEMIS", "BUSFREE", "SCSIPERR", "PHASECHG", "REQINIT"]),
    register(0x0c, 1, "CLRSINT1", ["CLRSELTIMEO", "CLRATNO", "CLRSCSIRSTI", "", "CLRBUSFREE", "CLRSCSIPERR", "CLRPHASECHG", "CLRREQINIT"]),
    register(0x11, 1, "SIMODE1", ["ENSELTIMO", "ENATNTARG", "ENSCSIRST", "ENPHASEMIS", "ENBUSFREE", "ENSCSIPERR", "ENPHASECHG", "ENREQINIT"]),
    register(SCSIBUSL, 1, "SCSIBUSL", NO_BITS),
    register(0x14, 4, "SHADDR", NO_BITS),
    register(0x19, 1, "SELID", ["", "", "", "", "ONEBIT", "", "", ""]),
    register(ACCUM, 1, "ACCUM", NO_BITS),
    register(SINDEX, 1, "SINDEX", NO_BITS),
    register(DINDEX, 1, "DINDEX", NO_BITS),
    register(0x69, 1, "ALLONES", NO_BITS),
    register(ALLZEROS, 1, "ALLZEROS", NO_BITS),
    register(ALLZEROS, 1, "NONE", NO_BITS),
    register(0x6c, 1, "SINDIR", NO_BITS),
    register(0x6d, 1, "DINDIR", NO_BITS),
    register(0x6e, 1, "FUNCTION1", NO_BITS),
    register(0x88, 4, "HADDR", NO_BITS),
    register(0x8c, 3, "HCNT", NO_BITS),
    register(0x90, 1, "SCBPTR", NO_BITS),
    register(0x91, 1, "INTSTAT", ["", "", "", "", "BRKADRINT", "SCSIINT", "CMDCMPLT", "SEQINT"]),
    register(0x93, 1, "DFCNTRL", ["", "WIDEODD", "SCSIEN", "SDMAEN", "HDMAEN", "DIRECTION", "FIFOFLUSH", "FIFORESET"]),
    register(0x94, 1, "DFSTATUS", ["", "DFCACHETH", "FIFOQWDEMP", "MREQPEND", "HDONE", "DFTHRESH", "FIFOFULL", "FIFOEMP"]),
    register(0x99, 1, "DFDAT", NO_BITS),
    register(0x9b, 1, "QINFIFO", NO_BITS),
    register(0x9c, 1, "QINCNT", NO_BITS),
    register(0xa0, 32, "SCB", NO_BITS),
];

/// Layout of the scratch RAM and the SCB. Unlike the registers, this is specific to
/// the program in the firmware. The names are from how it and its driver (the Ph_*
/// functions) use them. The driver sees the bytes of each word in reverse order.
pub const VARIABLES: &[Register] = &[
    variable(0x20, 16, "TARGET_SCSIRATE", "SCSIRATE for each target"),
    variable(0x30, 2, "FAST20_TARGETS", "bit mask of targets"),
    variable(0x32, 2, "NO_DISCONNECT_TARGETS", "bit mask of targets"),
    variable(0x34, 1, "SG_COUNT", "0 if this is the last S/G element"),
    variable(0x35, 4, "SG_PTR", "next S/G element"),
    variable(0x39, 1, "TEMP1", "also the count for DMA"),
    variable(0x3a, 1, "SELECTING_SCB", "SCB being selected"),
    variable(0x3b, 1, "CURRENT_SCB", "0xff if none"),
    variable(
        0x3c,
        1,
        "TEMP2",
        "also the status or message for the driver",
    ),
    variable(0x3d, 4, "SCB_ARRAY_PTR", "array of addresses of SCBs"),
    variable(
        0x46,
        16,
        "WAITING_SCBS",
        "untagged SCB waiting for each target",
    ),
    variable(0x56, 4, "DONE_QUEUE_PTR", "queue of completed SCB numbers"),
    variable(0xa0, 1, "SCB_TARGET_LUN", "target << 4 | LUN"),
    Register {
        addr: 0xa1,
        size: 1,
        name: "SCB_CONTROL",
        bits: [
            "SCB_SENSE",
            "SCB_DISCONNECT",
            "SCB_TAGGED",
            "SCB_LAST_SG",
            "SCB_ABORT",
            "",
            "",
            "",
        ],
        comment: "bits 1-0 are the type of tag",
    },
    variable(0xa2, 1, "SCB_CDB_LENGTH", ""),
    variable(0xa3, 1, "SCB_SG_COUNT", "copied to SG_COUNT"),
    variable(0xa4, 4, "SCB_SG_PTR", "S/G list"),
    variable(0xa8, 4, "SCB_CDB_PTR", ""),
    Register {
        addr: 0xad,
        size: 1,
        name: "SCB_STATE",
        bits: ["", "", "", "", "SCB_ABORTED", "", "", ""],
        comment: "",
    },
    variable(0xb0, 4, "SCB_RESIDUAL", "bytes not transferred"),
    variable(
        0xb7,
        1,
        "SCB_IN_DATA",
        "1 if a message interrupted the data phase",
    ),
    variable(0xb8, 4, "SCB_SAVED_HADDR", ""),
    variable(0xbc, 3, "SCB_SAVED_HCNT", ""),
    variable(
        0xbf,
        1,
        "SCB_ACTIVE",
        "untagged SCB active on the target with this SCB's number",
    ),
];

/// Codes in bits 7-4 of INTSTAT that tell the driver why the program interrupted it.
/// The names are from what aic7880_handle_interrupt does for each: value, name, and
/// comment
pub const INTERRUPTS: &[(u8, &str, &str)] = &[
    (0x00, "INT_NEGOTIATE", "negotiate the transfer rate"),
    (0x10, "INT_COMMAND", "the command phase was interrupted"),
    (0x20, "INT_MESSAGE_OUT", "the target wants a message"),
    (0x30, "INT_LENGTH", "too much or too little data"),
    (
        0x40,
        "INT_MESSAGE_IN",
        "message that the program doesn't handle",
    ),
    (0x50, "INT_STATUS", "the status in TEMP2 isn't 0"),
    (0x60, "INT_BAD_PHASE", "unexpected phase"),
    (0x70, "INT_EXTENDED_MESSAGE", ""),
    (
        0x80,
        "INT_ABORT_TARGET",
        "no SCB for the target, or nothing to abort",
    ),
    (
        0x90,
        "INT_NO_IDENTIFY",
        "reselected without an identify message",
    ),
];

/// Values that annotations in operands.json use: name, value, and comment
pub const CONSTANTS: &[(&str, &str, &str)] = &[
    (
        "SCB_SAVED_SG_PTR(n)",
        "AIC_SCB(0x13+(n))",
        "shares a byte with SCB_RESIDUAL",
    ),
    (
        "SCB_ABORT_MSG",
        "AIC_SCB(0x04)",
        "instead of SCB_SG_PTR if SCB_ABORT is set",
    ),
    (
        "NEED_NEGO",
        "0x8f",
        "in TARGET_SCSIRATE, if transfers must be negotiated",
    ),
    ("WAITING_NONE", "0x7f", "in WAITING_SCBS"),
    (
        "WAITING_READY",
        "0x80",
        "in WAITING_SCBS, if the target is free",
    ),
    ("MSG_ABORT", "0x06", ""),
    ("MSG_ABORT_TAG", "0x0d", ""),
];

/// Other values, which `format_immediate()` uses depending on the register
pub const PHASES: &[(u8, &str)] = &[
    (0x80, "P_COMMAND"),
    (0xa0, "P_MESGOUT"),
    (0xc0, "P_STATUS"),
    (0xe0, "P_MESGIN"),
];
pub const PHASE_MASK: u8 = 0xe0;
pub const MESSAGES: &[(u8, &str)] = &[
    (0x01, "MSG_EXTENDED"),
    (0x02, "MSG_SAVEDATAPOINTER"),
    (0x03, "MSG_RESTOREPOINTERS"),
    (0x04, "MSG_DISCONNECT"),
    (0x08, "MSG_NOOP"),
    (0x20, "MSG_SIMPLE_TAG"),
];

/// A sequencer instruction
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instruction {
    opcode: u8,
    source: u8,
    immediate: u8,
    /// Destination of an ALU operation, or the low bits of a branch target
    destination: u8,
    /// Whether an ALU operation returns, or the high bit of a branch target
    bit_24: bool,
}

impl Instruction {
    /// Decode the four bytes of an instruction. Returns None if it isn't one that
    /// these controllers have.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let word = LittleEndian::read_u32(bytes);
        let opcode = (word >> 25) as u8;
        // 6 and 7 are the block move and 16-bit move of newer controllers
        if matches!(opcode, 0..=5 | 8..=15) {
            Some(Instruction {
                opcode,
                source: (word >> 8) as u8,
                immediate: word as u8,
                destination: (word >> 16) as u8,
                bit_24: word & (1 << 24) != 0,
            })
        } else {
            None
        }
    }

    /// Index of the instruction that a branch goes to
    pub fn branch_target(&self) -> Option<usize> {
        (self.opcode >= 8).then(|| usize::from(self.destination) | usize::from(self.bit_24) << 8)
    }

    /// Format the instruction as one of the seq_* macros. `label` returns the label
    /// of an instruction.
    pub fn format(&self, label: impl Fn(usize) -> String) -> String {
        let insn = match self.branch_target() {
            Some(target) => self.format_branch(&label(target)),
            None => self.format_alu(),
        };
        // Align the operands. The longest names take two tab stops.
        match insn.split_once('\t') {
            Some((name, operands)) if name.len() < 8 => format!("{}\t\t{}", name, operands),
            _ => insn,
        }
    }

    fn format_alu(&self) -> String {
        let Instruction {
            source,
            immediate,
            destination,
            ..
        } = *self;
        let src = register_name(source, false);
        let dst = register_name(destination, true);
        let ret = if self.bit_24 { ", ret" } else { "" };

        // Name the bits of the destination, unless it is only a place to put the result
        let bits_of = if bit_names(destination, true).is_some() {
            (destination, true)
        } else {
            (source, false)
        };
        let imm = || format_immediate(bits_of.0, bits_of.1, immediate);

        match (self.opcode, source, immediate) {
            (0, ALLZEROS, 1..) if matches!(destination, SINDEX | DINDEX) => {
                format!("seq_mvi\t{}, {}{}", dst, format_address(immediate), ret)
            }
            (0, ALLZEROS, 1..) => format!("seq_mvi\t{}, {}{}", dst, imm(), ret),
            (1, ALLZEROS, 0xff) if destination == ALLZEROS && self.bit_24 => "seq_ret".to_string(),
            (1, ALLZEROS, 0) => format!("seq_clr\t{}{}", dst, ret),
            (1, _, 0xff) => format!("seq_mov\t{}, {}{}", dst, src, ret),
            // An AND that clears bits
            (1, ..) if immediate.count_ones() > 4 && bit_names(bits_of.0, bits_of.1).is_some() => {
                let cleared = format_immediate(bits_of.0, bits_of.1, !immediate);
                format!("seq_and\t{}, {}, AIC_NOT({}){}", dst, src, cleared, ret)
            }
            (0..=2, ..) => {
                let name = ["seq_or", "seq_and", "seq_xor"][usize::from(self.opcode)];
                format!("{}\t{}, {}, {}{}", name, dst, src, imm(), ret)
            }
            (3 | 4, ..) => {
                let name = if self.opcode == 3 {
                    "seq_add"
                } else {
                    "seq_adc"
                };
                // Adding the start of an array to an index
                let is_array = find_variable(immediate).is_some_and(|var| var.addr == immediate);
                let imm = if is_array && matches!(destination, SINDEX | DINDEX) {
                    format_address(immediate)
                } else {
                    hex(immediate)
                };
                format!("{}\t{}, {}, {}{}", name, dst, src, imm, ret)
            }
            // The immediate is the count to rotate left by in bits 2-0, whether it is a
            // right shift in bit 3, and the number of bits to clear in bits 6-4
            _ => {
                let (count, clear) = (immediate & 7, immediate >> 4);
                let (name, count) = if clear == 0 && immediate & 8 == 0 {
                    ("seq_rol", count)
                } else if (1..8).contains(&clear) && immediate == (clear << 4 | clear) {
                    ("seq_shl", clear)
                } else if (1..8).contains(&clear) && immediate == (clear << 4 | (8 - clear) | 8) {
                    ("seq_shr", clear)
                } else {
                    ("seq_shift", immediate)
                };
                format!("{}\t{}, {}, {}{}", name, dst, src, count, ret)
            }
        }
    }

    fn format_branch(&self, label: &str) -> String {
        let Instruction {
            source, immediate, ..
        } = *self;
        let src = register_name(source, false);

        if let 12..=15 = self.opcode {
            let name = ["cmp_jne", "test_jnz", "cmp_je", "test_jz"][usize::from(self.opcode) - 12];
            let phases = source == ACCUM && matches!(self.opcode, 12 | 14);
            let imm = if immediate != 0 && matches!(source, SINDEX | DINDEX) {
                format_address(immediate)
            } else if phases {
                named_value(PHASES, immediate)
            } else {
                format_immediate(source, false, immediate)
            };
            return format!("seq_{}\t{}, {}, {}", name, src, imm, label);
        }

        let name = ["jmp", "jc", "jnc", "call"][usize::from(self.opcode) - 8];
        match (source, immediate) {
            (SINDEX, 0) => format!("seq_{}\t{}", name, label),
            (ALLZEROS, _) => {
                format!("seq_mvi_{}\t{}, {}", name, format_address(immediate), label)
            }
            (_, 0) => format!("seq_mov_{}\t{}, {}", name, src, label),
            _ => format!("seq_or_{}\t{}, {}, {}", name, src, hex(immediate), label),
        }
    }
}

/// Format a number, or the accumulator, which 0 stands for
fn hex(value: u8) -> String {
    match value {
        0 => format!("{}A", PREFIX),
        _ => format!("{:#04x}", value),
    }
}

/// Format a value that has a name
fn named_value(names: &[(u8, &str)], value: u8) -> String {
    match names.iter().find(|(v, _)| *v == value) {
        Some((_, name)) => format!("{}{}", PREFIX, name),
        None => hex(value),
    }
}

/// Format an immediate that is put in SINDEX or DINDEX. Those usually hold the
/// address of a register, but the lowest values are arguments.
fn format_address(value: u8) -> String {
    if value < 8 {
        format!("{:#04x}", value)
    } else {
        register_name(value, false)
    }
}

fn find_variable(addr: u8) -> Option<&'static Register> {
    VARIABLES.iter().find(|var| var.contains(addr))
}

/// Find the variable or register at an address. There are two registers if reads and
/// writes differ.
fn find_register(addr: u8, write: bool) -> Option<&'static Register> {
    let mut found = REGISTERS.iter().filter(|reg| reg.contains(addr));
    let first = found.next();
    let register = if write { found.next().or(first) } else { first };
    find_variable(addr).or(register)
}

fn bit_names(addr: u8, write: bool) -> Option<&'static [&'static str; 8]> {
    find_register(addr, write)
        .map(|reg| &reg.bits)
        .filter(|bits| **bits != NO_BITS)
}

fn register_name(addr: u8, write: bool) -> String {
    match find_register(addr, write) {
        Some(reg) if reg.size == 1 => format!("{}{}", PREFIX, reg.name),
        Some(reg) => format!("{}{}({:#04x})", PREFIX, reg.name, addr - reg.addr),
        None => format!("{:#04x}", addr),
    }
}

/// Format an immediate using the names of the bits of a register
fn format_immediate(addr: u8, write: bool, value: u8) -> String {
    if addr == SCSIBUSL {
        return named_value(MESSAGES, value);
    }
    let Some(names) = bit_names(addr, write) else {
        return hex(value);
    };
    if value == 0 {
        return hex(value);
    }
    if addr == INTSTAT && write {
        // The code for negotiation is 0, which is the same as no code
        let code = INTERRUPTS
            .iter()
            .find(|(code, ..)| *code != 0 && *code == value & 0xf0);
        if let Some((code, name, _)) = code {
            let bits = format_immediate(addr, write, value & !code);
            return format!("{}{}|{}", PREFIX, name, bits);
        }
    }
    if addr == SCSISIG && value == PHASE_MASK {
        return format!("{}PHASE_MASK", PREFIX);
    }
    let mut parts = Vec::new();
    let mut unnamed = value;
    for (i, name) in names.iter().enumerate() {
        let bit = 0x80 >> i;
        if value & bit != 0 && !name.is_empty() {
            parts.push(format!("{}{}", PREFIX, name));
            unnamed &= !bit;
        }
    }
    if unnamed != 0 {
        parts.insert(0, format!("{:#04x}", unnamed));
    }
    parts.join("|")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(word: u32) -> String {
        Instruction::decode(&word.to_be_bytes())
            .unwrap()
            .format(|target| format!("L{:#05x}", target))
    }

    #[test]
    fn test_alu() {
        assert_eq!(format(0xff9b_9002), "seq_mov\t\tAIC_SCBPTR, AIC_QINFIFO");
        assert_eq!(
            format(0xf711_1102),
            "seq_and\t\tAIC_SIMODE1, AIC_SIMODE1, AIC_NOT(AIC_ENBUSFREE)"
        );
        assert_eq!(format(0x006a_9302), "seq_clr\t\tAIC_DFCNTRL");
        assert_eq!(
            format(0x466a_6500),
            "seq_mvi\t\tAIC_SINDEX, AIC_WAITING_SCBS(0x00)"
        );
        assert_eq!(
            format(0x0014_8806),
            "seq_add\t\tAIC_HADDR(0x00), AIC_SHADDR(0x00), AIC_A"
        );
        assert_eq!(format(0x4c65_650a), "seq_shr\t\tAIC_SINDEX, AIC_SINDEX, 4");
        assert_eq!(format(0xff6a_6a03), "seq_ret");
        assert_eq!(
            format(0x416a_9101),
            "seq_mvi\t\tAIC_INTSTAT, AIC_INT_MESSAGE_IN|AIC_SEQINT, ret"
        );
    }

    #[test]
    fn test_variables() {
        assert_eq!(
            format(0x08a1_4b1a),
            "seq_test_jnz\tAIC_SCB_CONTROL, AIC_SCB_ABORT, L0x04b"
        );
        assert_eq!(
            format(0x4666_6607),
            "seq_add\t\tAIC_DINDEX, AIC_DINDEX, AIC_WAITING_SCBS(0x00), ret"
        );
        assert_eq!(
            format(0xff65_6506),
            "seq_add\t\tAIC_SINDEX, AIC_SINDEX, 0xff"
        );
    }

    #[test]
    fn test_interrupts() {
        assert_eq!(
            format(0x316a_9100),
            "seq_mvi\t\tAIC_INTSTAT, AIC_INT_LENGTH|AIC_SEQINT"
        );
        assert_eq!(format(0x026a_9100), "seq_mvi\t\tAIC_INTSTAT, AIC_CMDCMPLT");
        assert_eq!(format(0x016a_9100), "seq_mvi\t\tAIC_INTSTAT, AIC_SEQINT");
    }

    #[test]
    fn test_branch() {
        assert_eq!(format(0x0065_0710), "seq_jmp\t\tL0x007");
        assert_eq!(
            format(0x400b_551a),
            "seq_test_jnz\tAIC_SSTAT0, AIC_SELDO, L0x055"
        );
        assert_eq!(
            format(0xa064_6c19),
            "seq_cmp_jne\tAIC_ACCUM, AIC_P_MESGOUT, L0x16c"
        );
        assert_eq!(
            format(0xa46a_4717),
            "seq_mvi_call\tAIC_SCB_SG_PTR(0x00), L0x147"
        );
        assert_eq!(format(0x0090_9717), "seq_mov_call\tAIC_SCBPTR, L0x197");
    }

    #[test]
    fn test_invalid() {
        assert_eq!(Instruction::decode(&[0, 0, 0, 0x0c]), None);
        assert_eq!(Instruction::decode(&[0, 0, 0, 0x20]), None);
    }
}
