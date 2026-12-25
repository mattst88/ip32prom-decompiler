// SPDX-License-Identifier: GPL-3.0-or-later
//! Header file generation for assembly output.
//!
//! This module generates the definitions.h and macros.inc header files used by
//! the generated assembly code.

use anyhow::Result;
use std::io::Write;
use std::path::Path;

use crate::annotations::BssNames;

use super::util::{OutputFile, create_output_file};

use crate::hardware::constants::{
    ARCS_MAGIC, CTYPE_TOLOWER, ELF_MAGIC, EPOC_1970, GDA_MAGIC, HEXDIGIT_INVALID,
    MALLOC_MAGIC_ALLOCATED, MALLOC_MAGIC_FIRST, MALLOC_MAGIC_LAST, RAND_INCREMENT, RAND_MULTIPLIER,
    RTSB_MAGIC, SECONDS_IN_1_DAY, SECONDS_IN_365_DAYS, SECONDS_IN_366_DAYS, SGI_LABEL_MAGIC,
    SHDR_MAGIC, SystemConstants, UART_BASE_CLOCK, WARM_START_COOKIE,
};
use crate::hardware::memmap::{
    ARCS_SPB, ARCS_SPB_CACHED, ARCS_SPB_OFFSET_ADAPTER_COUNT, ARCS_SPB_OFFSET_DEBUG_BLOCK,
    ARCS_SPB_OFFSET_FIRMWARE_VECTOR, ARCS_SPB_OFFSET_FIRMWARE_VECTOR_LENGTH,
    ARCS_SPB_OFFSET_GE_VECTOR, ARCS_SPB_OFFSET_LENGTH, ARCS_SPB_OFFSET_PRIVATE_VECTOR,
    ARCS_SPB_OFFSET_PRIVATE_VECTOR_LENGTH, ARCS_SPB_OFFSET_RESTART_BLOCK, ARCS_SPB_OFFSET_REVISION,
    ARCS_SPB_OFFSET_SIGNATURE, ARCS_SPB_OFFSET_UTLB_MISS_VECTOR, ARCS_SPB_OFFSET_VERSION,
    BASE_AUDIO, BASE_CRIME, BASE_GBE, BASE_I2C, BASE_ISA, BASE_KBD_MS, BASE_MACE_PCI, BASE_RENDER,
    BASE_RTC, DEBUG_UART_BASE, FIRMWARE_VECTOR, FV_OFFSET_ADD_CHILD, FV_OFFSET_CLOSE,
    FV_OFFSET_DELETE_COMPONENT, FV_OFFSET_ENTER_INTERACTIVE_MODE, FV_OFFSET_EXECUTE,
    FV_OFFSET_FLUSH_ALL_CACHES, FV_OFFSET_GET_CHILD, FV_OFFSET_GET_COMPONENT,
    FV_OFFSET_GET_CONFIGURATION_DATA, FV_OFFSET_GET_DIRECTORY_ENTRY, FV_OFFSET_GET_DISPLAY_STATUS,
    FV_OFFSET_GET_ENVIRONMENT_VARIABLE, FV_OFFSET_GET_FILE_INFORMATION,
    FV_OFFSET_GET_MEMORY_DESCRIPTOR, FV_OFFSET_GET_PARENT, FV_OFFSET_GET_PEER,
    FV_OFFSET_GET_READ_STATUS, FV_OFFSET_GET_RELATIVE_TIME, FV_OFFSET_GET_SYSTEM_ID,
    FV_OFFSET_GET_TIME, FV_OFFSET_HALT, FV_OFFSET_INVOKE, FV_OFFSET_LOAD, FV_OFFSET_MOUNT,
    FV_OFFSET_OPEN, FV_OFFSET_POWER_DOWN, FV_OFFSET_READ, FV_OFFSET_REBOOT, FV_OFFSET_RESTART,
    FV_OFFSET_SAVE_CONFIGURATION, FV_OFFSET_SEEK, FV_OFFSET_SET_ENVIRONMENT_VARIABLE,
    FV_OFFSET_SET_FILE_INFORMATION, FV_OFFSET_TEST_UNICODE_CHARACTER, FV_OFFSET_WRITE, KSEG0,
    KSEG1, KSEG2, MACE_ETHERNET, MACE_ISA_EXTERNAL, MACE_PCI, MACE_PERIPHERAL,
    MACE_PERIPHERAL_AUDIO, MACE_PERIPHERAL_I2C, MACE_PERIPHERAL_ISA, MACE_PERIPHERAL_KBD_MS,
    MACE_PERIPHERAL_UST, PHYS_ADDR_MASK, PHYS_BASE_CRIME, PHYS_BASE_GBE, PHYS_BASE_MACE,
    PHYS_BASE_RENDER, PHYS_SYSTEM_ROM, PRIVATE_VECTOR, RAM_VECTOR_CACHE_ERROR, RAM_VECTOR_GENERAL,
    RAM_VECTOR_XTLB_REFILL, ROM_ALIGN, ROM_SIZE, RTSB_OFFSET_BOOT_MASTER_ID,
    RTSB_OFFSET_BOOT_STATUS, RTSB_OFFSET_CHECKSUM, RTSB_OFFSET_LENGTH, RTSB_OFFSET_NEXT_RSTB,
    RTSB_OFFSET_PROCESSOR_ID, RTSB_OFFSET_RESTART_ADDRESS, RTSB_OFFSET_REVISION,
    RTSB_OFFSET_SAVE_AREA_LENGTH, RTSB_OFFSET_SAVED_STATE_AREA, RTSB_OFFSET_SIGNATURE,
    RTSB_OFFSET_VERSION,
};
use crate::mips::format::{BRK_DIVZERO, BRK_OVERFLOW, CACHE_OP_NAMES, CACHE_TYPE_NAMES};
use crate::mips::regs::{CP0_REG_NAMES, GPR_NAMES};
use crate::sequencer;
use crate::shdr::{
    SECTION_TYPE_CODE, SECTION_TYPE_DATA, SECTION_TYPE_LOADABLE, SHDR_OFFSET_CHECKSUM,
    SHDR_OFFSET_MAGIC, SHDR_OFFSET_NAME, SHDR_OFFSET_NAME_LEN, SHDR_OFFSET_SECTION_LEN,
    SHDR_OFFSET_SECTION_TYPE, SHDR_OFFSET_SUBSECTION_HEADER, SHDR_OFFSET_VERSION,
    SHDR_OFFSET_VERSION_LEN, SHDR_SIZE, SUBSECTION_HEADER_OFFSET_ADDR,
    SUBSECTION_HEADER_OFFSET_LEN, SUBSECTION_HEADER_SIZE,
};

/// Emit a #define statement. When given an identifier, uses stringify! to
/// generate the name automatically. Otherwise takes explicit name and value.
///
/// Usage:
///   emit_define!(file, CONST_NAME);              // name from identifier
///   emit_define!(file, CONST_NAME, "comment");   // with comment
///   emit_define!(file, "name", value);           // explicit name/value
///   emit_define!(file, "name", value, "comment"); // explicit with comment
macro_rules! emit_define {
    // Identifier only (no comment)
    ($file:expr, $name:ident) => {
        emit_define_fn($file, stringify!($name), $name, None)
    };
    // Identifier with comment
    ($file:expr, $name:ident, $comment:expr) => {
        emit_define_fn($file, stringify!($name), $name, Some($comment))
    };
    // Explicit name and value (no comment)
    ($file:expr, $name:expr, $value:expr) => {
        emit_define_fn($file, $name, $value, None)
    };
    // Explicit name, value, and comment
    ($file:expr, $name:expr, $value:expr, $comment:expr) => {
        emit_define_fn($file, $name, $value, Some($comment))
    };
}

/// Emit a #define statement with a hex-formatted value (0x prefix, 8 digits).
/// When given an identifier, uses stringify! to generate the name automatically.
///
/// Usage:
///   emit_define_hex!(file, CONST_NAME);              // name from identifier
///   emit_define_hex!(file, CONST_NAME, "comment");   // with comment
///   emit_define_hex!(file, "name", value);           // explicit name/value
///   emit_define_hex!(file, "name", value, "comment"); // explicit with comment
macro_rules! emit_define_hex {
    // Identifier only (no comment)
    ($file:expr, $name:ident) => {
        emit_define_fn(
            $file,
            stringify!($name),
            format_args!("0x{:08x}", $name),
            None,
        )
    };
    // Identifier with comment
    ($file:expr, $name:ident, $comment:expr) => {
        emit_define_fn(
            $file,
            stringify!($name),
            format_args!("0x{:08x}", $name),
            Some($comment),
        )
    };
    // Explicit name and value (no comment)
    ($file:expr, $name:expr, $value:expr) => {
        emit_define_fn($file, $name, format_args!("0x{:08x}", $value), None)
    };
    // Explicit name, value, and comment
    ($file:expr, $name:expr, $value:expr, $comment:expr) => {
        emit_define_fn(
            $file,
            $name,
            format_args!("0x{:08x}", $value),
            Some($comment),
        )
    };
}

/// Generate the definitions.h header file
pub fn generate_definitions_header(
    output_path: &Path,
    sys_consts: &SystemConstants,
    bss_names: &BssNames,
) -> Result<()> {
    let mut file = create_output_file(output_path, "definitions header")?;

    writeln!(file, "/* Auto-generated definitions header */")?;
    writeln!(file, "#ifndef _DEFINITIONS_H_")?;
    writeln!(file, "#define _DEFINITIONS_H_")?;
    writeln!(file)?;

    emit_elf_constants(&mut file)?;
    emit_memory_segments(&mut file)?;
    emit_low_memory_areas(&mut file)?;
    emit_shdr_constants(&mut file)?;
    emit_magic_constants(&mut file)?;
    emit_time_constants(&mut file)?;
    emit_tlb_constants(&mut file)?;
    emit_gpr_definitions(&mut file)?;
    emit_cp0_definitions(&mut file)?;
    emit_cp1_definitions(&mut file)?;
    emit_cache_ops(&mut file)?;
    emit_ip32_definitions(&mut file, sys_consts)?;
    emit_crime_definitions(&mut file, sys_consts)?;
    emit_gbe_definitions(&mut file, sys_consts)?;
    emit_rtc_definitions(&mut file, sys_consts)?;
    emit_sequencer_definitions(&mut file)?;
    emit_bss_names(&mut file, bss_names)?;

    writeln!(file, "#endif /* _DEFINITIONS_H_ */")?;
    file.flush()?;

    Ok(())
}

/// Emit ELF header constants
fn emit_elf_constants(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* ELF Header Constants */")?;
    emit_define!(file, "ELFCLASS32", 1)?;
    emit_define!(file, "ELFDATA2MSB", 2)?;
    emit_define!(file, "EV_CURRENT", 1)?;
    emit_define!(file, "ELFOSABI_NONE", 0)?;
    emit_define!(file, "EM_MIPS", 8)?;
    writeln!(file)?;
    writeln!(file, "/* MIPS ELF e_flags */")?;
    emit_define!(file, "EF_MIPS_NOREORDER", "0x00000001")?;
    emit_define!(file, "EF_MIPS_PIC", "0x00000002")?;
    emit_define!(file, "EF_MIPS_ARCH_2", "0x10000000")?;
    writeln!(file)?;
    Ok(())
}

/// Emit memory segment definitions (KSEG0/1/2)
#[rustfmt::skip]
fn emit_memory_segments(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Memory Segments */")?;
    emit_define!(file, "KUSEG", "0x00000000")?;
    emit_define_hex!(file, KSEG0)?;
    emit_define_hex!(file, KSEG1)?;
    emit_define_hex!(file, KSEG2)?;
    emit_define_hex!(file, PHYS_ADDR_MASK, "KSEG0/KSEG1 address to physical address")?;
    writeln!(file)?;
    writeln!(file, "/* Exception Vectors in RAM (Status.BEV=0) */")?;
    emit_define_hex!(file, RAM_VECTOR_XTLB_REFILL)?;
    emit_define_hex!(file, RAM_VECTOR_CACHE_ERROR)?;
    emit_define_hex!(file, RAM_VECTOR_GENERAL)?;
    writeln!(file)?;
    writeln!(file, "/* Break codes emitted by the compiler for integer division */")?;
    emit_define!(file, BRK_OVERFLOW)?;
    emit_define!(file, BRK_DIVZERO)?;
    writeln!(file)?;
    writeln!(file, "/* Register Access */")?;
    emit_define!(file, "LO32_OFFSET", "0x04", "Offset to low 32 bits of 64-bit register (big-endian)")?;
    writeln!(file)?;
    Ok(())
}

/// Emit low memory area definitions used by firmware
#[rustfmt::skip]
fn emit_low_memory_areas(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Low Memory Areas */")?;
    emit_define_hex!(file, ARCS_SPB, "ARCS System Parameter Block")?;
    emit_define_hex!(file, ARCS_SPB_CACHED, "Cached view of the SPB")?;
    writeln!(file)?;
    writeln!(file, "/* ARCS SPB Field Offsets */")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_SIGNATURE, "SPB Signature")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_LENGTH, "SPB Length")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_VERSION, "Version")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_REVISION, "Revision")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_RESTART_BLOCK, "Pointer to Restart Block")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_DEBUG_BLOCK, "Pointer to Debug Block")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_GE_VECTOR, "GEVector")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_UTLB_MISS_VECTOR, "UTLBMiss Vector")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_FIRMWARE_VECTOR_LENGTH, "Firmware Vector Length")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_FIRMWARE_VECTOR, "Pointer to Firmware Vector")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_PRIVATE_VECTOR_LENGTH, "Private Vector Length")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_PRIVATE_VECTOR, "Pointer to Private Vector")?;
    emit_define_hex!(file, ARCS_SPB_OFFSET_ADAPTER_COUNT, "Adapter Count")?;
    writeln!(file)?;
    writeln!(file, "/* Restart Block Field Offsets */")?;
    emit_define_hex!(file, RTSB_OFFSET_SIGNATURE, "RSTB Signature")?;
    emit_define_hex!(file, RTSB_OFFSET_LENGTH, "RSTB Length")?;
    emit_define_hex!(file, RTSB_OFFSET_VERSION, "Version")?;
    emit_define_hex!(file, RTSB_OFFSET_REVISION, "Revision")?;
    emit_define_hex!(file, RTSB_OFFSET_NEXT_RSTB, "Pointer to Next Restart Block")?;
    emit_define_hex!(file, RTSB_OFFSET_RESTART_ADDRESS, "Restart Address")?;
    emit_define_hex!(file, RTSB_OFFSET_BOOT_MASTER_ID, "Boot Master ID")?;
    emit_define_hex!(file, RTSB_OFFSET_PROCESSOR_ID, "Processor ID")?;
    emit_define_hex!(file, RTSB_OFFSET_BOOT_STATUS, "Boot Status")?;
    emit_define_hex!(file, RTSB_OFFSET_CHECKSUM, "Checksum")?;
    emit_define_hex!(file, RTSB_OFFSET_SAVE_AREA_LENGTH, "Save Area Length")?;
    emit_define_hex!(file, RTSB_OFFSET_SAVED_STATE_AREA, "Saved State Area")?;
    writeln!(file)?;
    emit_define_hex!(file, FIRMWARE_VECTOR, "Firmware vector table")?;
    emit_define_hex!(file, PRIVATE_VECTOR, "Private vector table")?;
    writeln!(file)?;
    emit_define_hex!(file, FV_OFFSET_LOAD)?;
    emit_define_hex!(file, FV_OFFSET_INVOKE)?;
    emit_define_hex!(file, FV_OFFSET_EXECUTE)?;
    emit_define_hex!(file, FV_OFFSET_HALT)?;
    emit_define_hex!(file, FV_OFFSET_POWER_DOWN)?;
    emit_define_hex!(file, FV_OFFSET_RESTART)?;
    emit_define_hex!(file, FV_OFFSET_REBOOT)?;
    emit_define_hex!(file, FV_OFFSET_ENTER_INTERACTIVE_MODE)?;
    emit_define_hex!(file, FV_OFFSET_GET_PEER)?;
    emit_define_hex!(file, FV_OFFSET_GET_CHILD)?;
    emit_define_hex!(file, FV_OFFSET_GET_PARENT)?;
    emit_define_hex!(file, FV_OFFSET_GET_CONFIGURATION_DATA)?;
    emit_define_hex!(file, FV_OFFSET_ADD_CHILD)?;
    emit_define_hex!(file, FV_OFFSET_DELETE_COMPONENT)?;
    emit_define_hex!(file, FV_OFFSET_GET_COMPONENT)?;
    emit_define_hex!(file, FV_OFFSET_SAVE_CONFIGURATION)?;
    emit_define_hex!(file, FV_OFFSET_GET_SYSTEM_ID)?;
    emit_define_hex!(file, FV_OFFSET_GET_MEMORY_DESCRIPTOR)?;
    emit_define_hex!(file, FV_OFFSET_GET_TIME)?;
    emit_define_hex!(file, FV_OFFSET_GET_RELATIVE_TIME)?;
    emit_define_hex!(file, FV_OFFSET_GET_DIRECTORY_ENTRY)?;
    emit_define_hex!(file, FV_OFFSET_OPEN)?;
    emit_define_hex!(file, FV_OFFSET_CLOSE)?;
    emit_define_hex!(file, FV_OFFSET_READ)?;
    emit_define_hex!(file, FV_OFFSET_GET_READ_STATUS)?;
    emit_define_hex!(file, FV_OFFSET_WRITE)?;
    emit_define_hex!(file, FV_OFFSET_SEEK)?;
    emit_define_hex!(file, FV_OFFSET_MOUNT)?;
    emit_define_hex!(file, FV_OFFSET_GET_ENVIRONMENT_VARIABLE)?;
    emit_define_hex!(file, FV_OFFSET_SET_ENVIRONMENT_VARIABLE)?;
    emit_define_hex!(file, FV_OFFSET_GET_FILE_INFORMATION)?;
    emit_define_hex!(file, FV_OFFSET_SET_FILE_INFORMATION)?;
    emit_define_hex!(file, FV_OFFSET_FLUSH_ALL_CACHES)?;
    emit_define_hex!(file, FV_OFFSET_TEST_UNICODE_CHARACTER)?;
    emit_define_hex!(file, FV_OFFSET_GET_DISPLAY_STATUS)?;
    writeln!(file)?;
    Ok(())
}

/// Emit SHDR constants and section types
fn emit_shdr_constants(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* SHDR Constants */")?;
    emit_define!(file, SHDR_SIZE)?;
    emit_define!(file, SHDR_OFFSET_MAGIC)?;
    emit_define!(file, SHDR_OFFSET_SECTION_LEN)?;
    emit_define!(file, SHDR_OFFSET_NAME_LEN)?;
    emit_define!(file, SHDR_OFFSET_VERSION_LEN)?;
    emit_define!(file, SHDR_OFFSET_SECTION_TYPE)?;
    emit_define!(file, SHDR_OFFSET_NAME)?;
    emit_define!(file, SHDR_OFFSET_VERSION)?;
    emit_define!(file, SHDR_OFFSET_CHECKSUM)?;
    emit_define!(file, SHDR_OFFSET_SUBSECTION_HEADER)?;
    emit_define!(file, SUBSECTION_HEADER_SIZE)?;
    emit_define!(file, SUBSECTION_HEADER_OFFSET_ADDR)?;
    emit_define!(file, SUBSECTION_HEADER_OFFSET_LEN)?;
    writeln!(file)?;
    writeln!(file, "/* Section Types */")?;
    emit_define!(file, SECTION_TYPE_DATA)?;
    emit_define!(file, SECTION_TYPE_CODE)?;
    emit_define!(file, SECTION_TYPE_LOADABLE)?;
    writeln!(file)?;
    Ok(())
}

/// Emit magic number constants
#[rustfmt::skip]
fn emit_magic_constants(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Magic Numbers */")?;
    emit_define_hex!(file, ARCS_MAGIC, "\"ARCS\"")?;
    emit_define_hex!(file, ELF_MAGIC, "\"\\x7fELF\"")?;
    emit_define_hex!(file, GDA_MAGIC, "\"XFER\"")?;
    emit_define_hex!(file, RTSB_MAGIC, "\"RTSB\" (Restart Block)")?;
    emit_define_hex!(file, SGI_LABEL_MAGIC, "SGI disk partition label")?;
    emit_define_hex!(file, SHDR_MAGIC, "\"SHDR\"")?;
    writeln!(file)?;

    emit_define_hex!(file, WARM_START_COOKIE)?;
    writeln!(file)?;

    writeln!(file, "/* malloc Block Markers */")?;
    emit_define_hex!(file, MALLOC_MAGIC_ALLOCATED)?;
    emit_define_hex!(file, MALLOC_MAGIC_FIRST, "Dummy block at the head of the list")?;
    emit_define_hex!(file, MALLOC_MAGIC_LAST, "Dummy block at the tail of the list")?;
    writeln!(file)?;

    writeln!(file, "/* Random Number Generator */")?;
    emit_define!(file, RAND_MULTIPLIER)?;
    emit_define!(file, RAND_INCREMENT)?;
    writeln!(file)?;

    writeln!(file, "/* Sentinel Values */")?;
    emit_define!(file, "HEXDIGIT_INVALID", format_args!("{}\t/* 0x{:08x} */", HEXDIGIT_INVALID, HEXDIGIT_INVALID))?;
    writeln!(file)?;

    writeln!(file, "/* Hardware Constants */")?;
    emit_define!(file, "UART_BASE_CLOCK", format_args!("{}", UART_BASE_CLOCK), "1.8432 MHz")?;
    writeln!(file)?;

    writeln!(file, "/* Global Data Area address */")?;
    emit_define!(file, "GDA_ADDR", "(KSEG0 | 0x400)")?;
    writeln!(file)?;

    writeln!(file, "/* Stack addresses */")?;
    emit_define!(file, "SLOADER_STACK", "(KSEG0 | 0x1000)")?;
    emit_define!(file, "POST1_STACK", "(KSEG1 | 0x1000)")?;
    writeln!(file)?;

    writeln!(file, "/* ctype Table Offsets */")?;
    emit_define!(file, "CTYPE_TOLOWER", format_args!("0x{:03x}", CTYPE_TOLOWER))?;
    writeln!(file)?;
    Ok(())
}

/// Emit time constants
fn emit_time_constants(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Time Constants */")?;
    emit_define!(file, SECONDS_IN_1_DAY)?;
    emit_define!(file, SECONDS_IN_365_DAYS)?;
    emit_define!(file, SECONDS_IN_366_DAYS)?;
    emit_define!(file, EPOC_1970)?;
    writeln!(file)?;
    Ok(())
}

/// Emit TLB constants
#[rustfmt::skip]
fn emit_tlb_constants(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* TLB Constants */")?;
    emit_define!(file, "PAGE_SIZE", 4096)?;
    emit_define!(file, "PAGE_SHIFT", 12)?;
    emit_define!(file, "PAGE_OFFSET_MASK", "0x1fff", "TLB entry offset mask (covers two 4KB pages)")?;
    emit_define!(file, "R5000_NUM_TLB_ENTRIES", 48)?;
    emit_define!(file, "RM7000_NUM_TLB_ENTRIES", 48)?;
    emit_define!(file, "R10000_NUM_TLB_ENTRIES", 64)?;
    writeln!(file)?;
    Ok(())
}

/// Emit GPR register definitions
fn emit_gpr_definitions(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* General Purpose Registers */")?;
    emit_register_defines(
        file,
        GPR_NAMES.iter().map(|&(name, num)| (name, num as usize)),
    )?;
    writeln!(file)?;
    Ok(())
}

/// Emit CP0 register definitions
#[rustfmt::skip]
fn emit_cp0_definitions(file: &mut OutputFile) -> Result<()> {
    // https://en.wikichip.org/wiki/mips/coprocessor_0
    writeln!(file, "/* CP0 (System Control Coprocessor) Registers */")?;
    emit_register_defines(
        file,
        CP0_REG_NAMES
            .iter()
            .enumerate()
            .map(|(num, &name)| (name, num)),
    )?;
    writeln!(file)?;

    // CP0_STATUS bits
    writeln!(file, "/* CP0_STATUS bits */")?;
    emit_define!(file, "ST0_IE", "(1 <<  0)")?;
    emit_define!(file, "ST0_EXL", "(1 <<  1)")?;
    emit_define!(file, "ST0_KX", "(1 <<  7)")?;
    emit_define!(file, "ST0_IM", "0x0000ff00")?;
    emit_define!(file, "ST0_DE", "(1 << 16)")?;
    emit_define!(file, "ST0_CH", "(1 << 18)")?;
    emit_define!(file, "ST0_NMI", "(1 << 19)")?;
    emit_define!(file, "ST0_SR", "(1 << 20)")?;
    emit_define!(file, "ST0_BEV", "(1 << 22)")?;
    emit_define!(file, "ST0_FR", "(1 << 26)")?;
    emit_define!(file, "ST0_CU0", "(1 << 28)")?;
    emit_define!(file, "ST0_CU1", "(1 << 29)")?;
    writeln!(file)?;

    // CP0_CAUSE bits
    writeln!(file, "/* CP0_CAUSE bits */")?;
    emit_define!(file, "CAUSE_EXCCODE", "0x7c")?;
    writeln!(file)?;
    writeln!(file, "/* Exception codes (ExcCode field values, already shifted) */")?;
    emit_define!(file, "EXC_BP", "0x24", "Breakpoint")?;
    writeln!(file)?;

    // CP0_ENTRYLO bits
    writeln!(file, "/* CP0_ENTRYLO0/1 bits */")?;
    emit_define!(file, "ENTRYLO_G", "(1 << 0)", "Global")?;
    emit_define!(file, "ENTRYLO_C_UNCACHED", "(2 << 3)")?;
    emit_define!(file, "ENTRYLO_PFN_SHIFT", 6, "Page frame number shift")?;
    writeln!(file)?;

    // CP0_CONFIG bits
    writeln!(file, "/* CP0_CONFIG bits */")?;
    emit_define!(file, "CONF_CM_CACHABLE_NONCOHERENT", 3)?;
    emit_define!(file, "CONF_CM_CMASK", 7)?;
    emit_define!(file, "CONF_CU", "( 1u <<  3)")?;
    emit_define!(file, "CONF_DB", "( 1u <<  4)")?;
    emit_define!(file, "CONF_IB", "( 1u <<  5)")?;
    emit_define!(file, "CONF_DC", "( 7u <<  6)")?;
    emit_define!(file, "CONF_DC_SHIFT", 6)?;
    emit_define!(file, "CONF_IC", "( 7u <<  9)")?;
    emit_define!(file, "CONF_IC_SHIFT", 9)?;
    emit_define!(file, "CONF_CACHE_SIZE_MASK", 7)?;
    emit_define!(file, "CONF_SC", "( 1u << 17)")?;
    emit_define!(file, "CONF_SB", "( 3u << 22)")?;
    writeln!(file)?;

    // R5000-specific CONFIG bits
    writeln!(file, "/* R5000-specific CONFIG bits */")?;
    emit_define!(file, "R5K_CONF_SE", "( 1u << 12)")?;
    emit_define!(file, "R5K_CONF_SS", "( 3u << 20)")?;
    writeln!(file)?;

    // R5000-specific TAGLO bits
    writeln!(file, "/* R5000-specific CP0_TAGLO bits */")?;
    emit_define!(file, "R5K_TAGLO_PTAG_SHIFT", 8)?;
    emit_define!(file, "R5K_TAGLO_DIRTY", "0xc0")?;
    writeln!(file)?;

    // RM7000-specific CONFIG bits
    writeln!(file, "/* RM7000-specific CONFIG bits */")?;
    emit_define!(file, "RM7K_CONF_TE", "( 1u << 12)")?;
    writeln!(file)?;

    // RM7000-specific TAGLO bits
    writeln!(file, "/* RM7000-specific CP0_TAGLO bits */")?;
    emit_define!(file, "RM7K_TAGLO_DIRTY", "0xc0")?;
    writeln!(file)?;

    // RM7000-specific TAGHI bits
    writeln!(file, "/* RM7000-specific CP0_TAGHI bits */")?;
    emit_define!(file, "RM7K_TAGHI_PTAG_SHIFT", 8)?;
    writeln!(file)?;

    // R10000-specific CONFIG bits
    writeln!(file, "/* R10000-specific CONFIG bits */")?;
    emit_define!(file, "R10K_CONF_SS_SHIFT", 16)?;
    writeln!(file)?;

    // R10000 cache block sizes (for CACHE instruction indexing)
    writeln!(file, "/* R10000 cache block sizes */")?;
    emit_define!(file, "R10K_L1I_BLOCK_SIZE", "0x40")?;
    emit_define!(file, "R10K_L1D_BLOCK_SIZE", "0x20")?;
    emit_define!(file, "R10K_L2_BLOCK_SIZE", "0x10")?;
    writeln!(file)?;

    // R10000-specific TAGLO bits
    writeln!(file, "/* R10000-specific CP0_TAGLO bits */")?;
    emit_define!(file, "R10K_TAGLO_DIRTY", "0xc8")?;
    emit_define!(file, "R10K_L2_TAGLO_DIRTY", "0xc00")?;
    writeln!(file)?;

    // CP0_PRID constants
    // https://en.wikichip.org/wiki/mips/prid_register
    writeln!(file, "/* CP0_PRID constants */")?;
    emit_define!(file, "PRID_REV_MASK", "0x00ff")?;
    emit_define!(file, "PRID_IMP_MASK", "0xff00")?;
    emit_define!(file, "PRID_IMP_SHIFT", 8)?;
    emit_define!(file, "PRID_IMP_R4000", "0x04")?;
    emit_define!(file, "PRID_IMP_R4600", "0x20")?;
    emit_define!(file, "PRID_IMP_R4700", "0x21")?;
    emit_define!(file, "PRID_IMP_R5000", "0x23")?;
    emit_define!(file, "PRID_IMP_RM7000", "0x27")?;
    emit_define!(file, "PRID_IMP_NEVADA", "0x28")?;
    writeln!(file)?;

    Ok(())
}

/// Emit CP1 (FPU) control register definitions
fn emit_cp1_definitions(file: &mut OutputFile) -> Result<()> {
    // Only emit the CP1 control registers that are actually used
    writeln!(file, "/* CP1 (FPU) Control Registers */")?;
    emit_define!(file, "CP1_FEIR", 30)?;
    emit_define!(file, "CP1_FCSR", 31)?;
    writeln!(file)?;

    Ok(())
}

/// Calculate tabs needed to align to a target column (assuming 8-char tab stops)
fn tabs_to_align(current_col: usize, target_col: usize) -> String {
    let mut col = current_col;
    let mut count = 0;
    while col < target_col {
        col = (col + 8) & !7;
        count += 1;
    }
    "\t".repeat(count.max(1))
}

/// Column width for #define alignment (target column for values)
const DEFINE_TARGET_COL: usize = 40;
/// Length of "#define " prefix
const DEFINE_PREFIX_LEN: usize = 8;

/// Emit a #define statement with aligned value and optional comment.
fn emit_define_fn<V: std::fmt::Display>(
    file: &mut OutputFile,
    name: &str,
    value: V,
    comment: Option<&str>,
) -> Result<()> {
    let tabs = tabs_to_align(DEFINE_PREFIX_LEN + name.len(), DEFINE_TARGET_COL);
    match comment {
        Some(c) => writeln!(file, "#define {}{}{}\t/* {} */", name, tabs, value, c),
        None => writeln!(file, "#define {}{}{}", name, tabs, value),
    }?;
    Ok(())
}

/// Emit #define statements for register names with numeric values.
/// Takes an iterator of (name, number) pairs.
fn emit_register_defines<'a>(
    file: &mut OutputFile,
    registers: impl Iterator<Item = (&'a str, usize)>,
) -> Result<()> {
    for (name, num) in registers {
        emit_define_fn(file, name, num, None)?;
    }
    Ok(())
}

/// Emit cache operation constants
fn emit_cache_ops(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Cache Operation Constants */")?;
    for (i, name) in CACHE_TYPE_NAMES.iter().enumerate() {
        emit_define_fn(file, name, format_args!("0x{:02x}", i), None)?;
    }
    writeln!(file)?;
    for (i, name) in CACHE_OP_NAMES.iter().enumerate() {
        emit_define_fn(file, name, format_args!("0x{:02x}", i << 2), None)?;
    }
    writeln!(file)?;
    emit_define!(file, "CACHE_LINE_SIZE", "0x20")?;
    writeln!(file)?;
    Ok(())
}

/// Emit IP32 device address definitions
#[rustfmt::skip]
fn emit_ip32_definitions(file: &mut OutputFile, sys_consts: &SystemConstants) -> Result<()> {
    writeln!(file, "/* IP32 Physical Addresses */")?;
    emit_define_hex!(file, PHYS_BASE_CRIME)?;
    emit_define_hex!(file, PHYS_BASE_RENDER)?;
    emit_define_hex!(file, PHYS_BASE_GBE)?;
    emit_define_hex!(file, PHYS_BASE_MACE)?;
    // Hierarchical sub-entries for MACE
    writeln!(file, "#define  MACE_PCI\t\t\t  0x{:06x}", MACE_PCI)?;
    writeln!(file, "#define  MACE_ETHERNET\t\t\t  0x{:06x}", MACE_ETHERNET)?;
    writeln!(file, "#define  MACE_PERIPHERAL\t\t  0x{:06x}", MACE_PERIPHERAL)?;
    writeln!(file, "#define   MACE_PERIPHERAL_AUDIO\t\t   0x{:05x}", MACE_PERIPHERAL_AUDIO)?;
    writeln!(file, "#define   MACE_PERIPHERAL_ISA\t\t   0x{:05x}", MACE_PERIPHERAL_ISA)?;
    writeln!(file, "#define   MACE_PERIPHERAL_KBD_MS\t   0x{:05x}", MACE_PERIPHERAL_KBD_MS)?;
    writeln!(file, "#define   MACE_PERIPHERAL_I2C\t\t   0x{:05x}", MACE_PERIPHERAL_I2C)?;
    writeln!(file, "#define   MACE_PERIPHERAL_UST\t\t   0x{:05x}", MACE_PERIPHERAL_UST)?;
    writeln!(file, "#define  MACE_ISA_EXTERNAL\t\t  0x{:06x}", MACE_ISA_EXTERNAL)?;
    writeln!(file, "#define   MACE_ISA_UART_1\t\t   0x10000")?;
    writeln!(file, "#define   MACE_ISA_UART_2\t\t   0x18000")?;
    writeln!(file, "#define   MACE_ISA_RTC\t\t\t   0x20000")?;
    emit_define_hex!(file, PHYS_SYSTEM_ROM)?;
    writeln!(file)?;

    writeln!(file, "/* ROM Addresses */")?;
    emit_define!(file, "ROM_SIZE", format_args!("0x{:x}", ROM_SIZE))?;
    emit_define!(file, "ROM_START", "(KSEG1 | PHYS_SYSTEM_ROM)")?;
    emit_define!(file, "ROM_END", "(KSEG1 | (PHYS_SYSTEM_ROM + ROM_SIZE))")?;
    emit_define!(file, ROM_ALIGN)?;
    writeln!(file)?;

    writeln!(file, "/* IP32 Device Base Addresses */")?;
    emit_define!(file, "BASE_CRIME", "(KSEG1 | PHYS_BASE_CRIME)")?;
    emit_define!(file, "BASE_RENDER", "(KSEG1 | PHYS_BASE_RENDER)")?;
    emit_define!(file, "BASE_GBE", "(KSEG1 | PHYS_BASE_GBE)")?;
    emit_define!(file, "BASE_MACE_PCI", "(KSEG1 | PHYS_BASE_MACE | MACE_PCI)")?;
    emit_define!(file, "BASE_MEC", "(KSEG1 | PHYS_BASE_MACE | MACE_ETHERNET)")?;
    emit_define!(file, "BASE_AUDIO", "(KSEG1 | PHYS_BASE_MACE | MACE_PERIPHERAL | MACE_PERIPHERAL_AUDIO)")?;
    emit_define!(file, "BASE_ISA", "(KSEG1 | PHYS_BASE_MACE | MACE_PERIPHERAL | MACE_PERIPHERAL_ISA)")?;
    emit_define!(file, "BASE_KBD_MS", "(KSEG1 | PHYS_BASE_MACE | MACE_PERIPHERAL | MACE_PERIPHERAL_KBD_MS)")?;
    emit_define!(file, "BASE_I2C", "(KSEG1 | PHYS_BASE_MACE | MACE_PERIPHERAL | MACE_PERIPHERAL_I2C)")?;
    emit_define!(file, "BASE_UST", "(KSEG1 | PHYS_BASE_MACE | MACE_PERIPHERAL | MACE_PERIPHERAL_UST)")?;
    emit_define!(file, "BASE_UART_1", "(KSEG1 | PHYS_BASE_MACE | MACE_ISA_EXTERNAL | MACE_ISA_UART_1)")?;
    emit_define!(file, "BASE_UART_2", "(KSEG1 | PHYS_BASE_MACE | MACE_ISA_EXTERNAL | MACE_ISA_UART_2)")?;
    emit_define!(file, "BASE_RTC", "(KSEG1 | PHYS_BASE_MACE | MACE_ISA_EXTERNAL | MACE_ISA_RTC)")?;
    writeln!(file)?;

    // ISA Interface Registers
    // mace.pdf, page 122, TABLE 52. ISA Interface Registers
    writeln!(file, "/* ISA Interface Registers */")?;
    emit_device_registers(file, sys_consts, BASE_ISA, 2, true)?;
    // mace.pdf, TABLE 53. Peripheral ring base and reset register
    emit_define!(file, "ISA_RESET", "0x01")?;
    // mace.pdf, TABLE 54. Flash-ROM/NIC control register
    emit_define!(file, "ISA_FLASH_ROM_WRITE_ENABLE", "(1 << 0)")?;
    emit_define!(file, "ISA_PASSWORD_CLEAR", "(1 << 1)")?;
    emit_define!(file, "ISA_RED_LED", "(1 << 4)")?;
    emit_define!(file, "ISA_GREEN_LED", "(1 << 5)")?;
    // mace.pdf, page 127, TABLE 58. Channel Control Register
    emit_define!(file, "MACE_SERIAL_DMA_CONTROL_RESET", "(1 << 10)")?;
    writeln!(file)?;

    // PCI Host Bridge Registers
    // mace.pdf, page 162, TABLE 82. PCI Host Bridge Internal Registers
    writeln!(file, "/* MACE PCI Host Bridge Registers */")?;
    emit_device_registers(file, sys_consts, BASE_MACE_PCI, 2, true)?;
    // mace.pdf, page 163, TABLE 84. PCI Error Flags Register
    emit_define!(file, "MACE_PCI_ERROR_PARITY", "(1 << 24)")?;
    emit_define!(file, "MACE_PCI_ERROR_SYSTEM", "(1 << 26)")?;
    emit_define!(file, "MACE_PCI_ERROR_ILLEGAL", "(1 << 27)")?;
    emit_define!(file, "MACE_PCI_ERROR_RETRY", "(1 << 28)")?;
    emit_define!(file, "MACE_PCI_ERROR_DATA_PARITY", "(1 << 29)")?;
    emit_define!(file, "MACE_PCI_ERROR_TARGET_ABORT", "(1 << 30)")?;
    emit_define!(file, "MACE_PCI_ERROR_MASTER_ABORT", "(1 << 31)")?;
    emit_define!(file, "MACE_PCI_ERROR_MASK", "(MACE_PCI_ERROR_MASTER_ABORT | MACE_PCI_ERROR_TARGET_ABORT | MACE_PCI_ERROR_DATA_PARITY | MACE_PCI_ERROR_RETRY | MACE_PCI_ERROR_ILLEGAL | MACE_PCI_ERROR_SYSTEM | MACE_PCI_ERROR_PARITY)")?;
    // mace.pdf, pages 164 and 165, TABLE 85. PCI Host Bridge Control Register
    emit_define!(file, "MACE_PCI_CONTROL_SERR_ENABLE", "(1 << 8)")?;
    emit_define!(file, "MACE_PCI_CONTROL_PARITY_ENABLE", "(1 << 10)")?;
    emit_define!(file, "MACE_PCI_CONTROL_ERROR_INT_ENABLE_MASK", "(0xff << 24)")?;
    writeln!(file)?;

    // Audio Interface Registers
    // mace.pdf, page 62, TABLE 26. Audio Interface Registers
    writeln!(file, "/* MACE Audio Interface Registers */")?;
    emit_device_registers(file, sys_consts, BASE_AUDIO, 2, true)?;
    // mace.pdf, page 62, TABLE 27. Reset Control & Status Register
    emit_define!(file, "MACE_AUDIO_STATUS_CODEC_RESET", "(1 << 0)")?;
    emit_define!(file, "MACE_AUDIO_STATUS_CODEC_PRESENT", "(1 << 1)")?;
    emit_define!(file, "MACE_AUDIO_RING_CTRL_CHAN(x)", "(0x20 * (x) + 0x8 * 0)")?;
    emit_define!(file, "MACE_AUDIO_RD_PTR_CHAN(x)", "(0x20 * (x) + 0x8 * 1)")?;
    emit_define!(file, "MACE_AUDIO_WR_PTR_CHAN(x)", "(0x20 * (x) + 0x8 * 2)")?;
    emit_define!(file, "MACE_AUDIO_RING_DEPTH_CHAN(x)", "(0x20 * (x) + 0x8 * 3)")?;
    writeln!(file)?;

    // I2C Interface Registers
    // mace.pdf, page 150, TABLE 76. I2C Interface Registers
    writeln!(file, "/* MACE I2C Interface Registers */")?;
    emit_device_registers(file, sys_consts, BASE_I2C, 2, true)?;
    // mace.pdf, page 150, TABLE 77. Writing 0 to NOT_IDLE forces the idle state
    emit_define!(file, "MACE_I2C_STATUS_NOT_IDLE", "(1 << 0)")?;
    emit_define!(file, "MACE_I2C_STATUS_READ", "(1 << 1)")?;
    emit_define!(file, "MACE_I2C_STATUS_BUSY_SHIFT", "4")?;
    emit_define!(file, "MACE_I2C_STATUS_NACK_SHIFT", "5")?;
    writeln!(file)?;

    // UART Registers
    writeln!(file, "/* UART Registers */")?;
    emit_define!(file, "BYTE_OFFSET", 7)?;
    emit_define!(file, "UART_REG(x)", "(((x) << 8) + BYTE_OFFSET)")?;
    emit_define!(file, "UART_DATA", "UART_REG(0x00)")?;
    emit_define!(file, "UART_IER", "UART_REG(0x01)")?;
    emit_define!(file, "UART_IIR", "UART_REG(0x02)")?;
    emit_define!(file, "UART_LCR", "UART_REG(0x03)")?;
    emit_define!(file, "UART_MCR", "UART_REG(0x04)")?;
    emit_define!(file, "UART_LSR", "UART_REG(0x05)")?;
    emit_define!(file, "UART_MSR", "UART_REG(0x06)")?;
    emit_define!(file, "UART_SCR", "UART_REG(0x07)")?;
    emit_define!(file, "UART_DLL", "UART_REG(0x00)", "when LCR.DLAB=1")?;
    emit_define!(file, "UART_DLM", "UART_REG(0x01)", "when LCR.DLAB=1")?;
    writeln!(file)?;
    writeln!(file, "/* Debug UART used by POST1. Writes put the data in the low address byte. */")?;
    emit_define_hex!(file, DEBUG_UART_BASE)?;
    emit_define!(file, "DEBUG_UART_READ(reg)", "(DEBUG_UART_BASE + ((reg) & 0x700) + 3)")?;
    emit_define!(file, "DEBUG_UART_WRITE(reg, val)", "(DEBUG_UART_BASE + ((reg) & 0x700) + (val))")?;
    writeln!(file)?;

    // Ethernet Interface Registers
    // mace.pdf, page 70, TABLE 37. Ethernet Interface Registers
    writeln!(file, "/* MACE Ethernet Interface Registers */")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL", "0x00")?;
    emit_define!(file, "MACE_ETH_INTR_STATUS", "0x08")?;
    emit_define!(file, "MACE_ETH_DMA_CONTROL", "0x10")?;
    emit_define!(file, "MACE_ETH_TX_RING_RD_PTR", "0x34")?;
    emit_define!(file, "MACE_ETH_TX_RING_WR_PTR", "0x36")?;
    emit_define!(file, "MACE_ETH_RX_MCL_WR_PTR", "0x45")?;
    emit_define!(file, "MACE_ETH_RX_MCL_RD_PTR", "0x46")?;
    emit_define!(file, "MACE_ETH_RX_MCL_DEPTH", "0x47")?;
    emit_define!(file, "MACE_ETH_PHY_DATA", "0x60")?;
    emit_define!(file, "MACE_ETH_PHY_ADDRESS", "0x68")?;
    emit_define!(file, "MACE_ETH_PHY_READ_START", "0x70")?;
    emit_define!(file, "MACE_ETH_PHYS_ADDR", "0xa0")?;
    emit_define!(file, "MACE_ETH_SECONDARY_PHYS_ADDR", "0xa8")?;
    emit_define!(file, "MACE_ETH_MULTICAST_FILTER", "0xb0")?;
    emit_define!(file, "MACE_ETH_TX_RING_BASE", "0xb8")?;
    emit_define!(file, "MACE_ETH_MCL_RECEIVE_FIFO(x)", "((x) + 0x100)")?;
    writeln!(file)?;

    // Size of the driver's receive buffers, not a hardware value
    emit_define!(file, "ETH_RX_BUFFER_SIZE", "0x800")?;
    writeln!(file)?;

    // mace.pdf, page 71, TABLE 38. The IPG fields are the inter-packet gaps
    writeln!(file, "/* MACE Ethernet Register Bits */")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_RESET", "(1 << 0)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_FULL_DUPLEX", "(1 << 1)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_LOOPBACK", "(1 << 2)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_100MBIT", "(1 << 3)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_FILTER_MASK", "(3 << 5)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_FILTER_MULTICAST", "(1 << 5)")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_IPG(ipgt, ipgr1, ipgr2)", "(((ipgt) << 8) | ((ipgr1) << 15) | ((ipgr2) << 22))")?;
    emit_define!(file, "MACE_ETH_MAC_CONTROL_REV_SHIFT", "29")?;
    // mace.pdf, page 73, TABLE 40. DMA Control Register
    emit_define!(file, "MACE_ETH_DMA_CONTROL_TX_ENABLE", "(1 << 1)")?;
    emit_define!(file, "MACE_ETH_DMA_CONTROL_RX_OFFSET(x)", "((x) << 12)")?;
    emit_define!(file, "MACE_ETH_DMA_CONTROL_RX_ENABLE", "(1 << 15)")?;
    // mace.pdf, page 76, TABLEs 47 and 48. PHY registers
    emit_define!(file, "MACE_ETH_PHY_DATA_BUSY_SHIFT", "16")?;
    emit_define!(file, "MACE_ETH_PHY_ADDRESS_REGISTER_MASK", "0x1f")?;
    emit_define!(file, "MACE_ETH_PHY_ADDRESS_DEVICE_SHIFT", "5")?;
    writeln!(file)?;

    // PS/2 Interface Registers
    // mace.pdf, page 140, TABLE 70. PS/2 Interface Registers
    writeln!(file, "/* MACE PS/2 Interface Registers */")?;
    emit_device_registers(file, sys_consts, BASE_KBD_MS, 2, true)?;
    // mace.pdf, page 141, TABLE 73. Command and Control Register
    emit_define!(file, "MACE_PS2_CONTROL_TX_ENABLE", "(1 << 1)")?;
    emit_define!(file, "MACE_PS2_CONTROL_CLOCK_INHIBIT", "(1 << 4)")?;
    // mace.pdf, page 142, TABLE 74. Status Register
    emit_define!(file, "MACE_PS2_STATUS_TX_EMPTY", "(1 << 3)")?;
    emit_define!(file, "MACE_PS2_STATUS_RX_FULL", "(1 << 4)")?;
    emit_define!(file, "MACE_PS2_STATUS_PARITY_ERROR", "(1 << 6)")?;
    emit_define!(file, "MACE_PS2_STATUS_FRAMING_ERROR", "(1 << 7)")?;
    writeln!(file)?;

    Ok(())
}

/// Helper to emit device register definitions from the SystemConstants HashMap.
/// `hex_width` controls the minimum hex digit width (e.g., 2 for `0x0a`, 4 for `0x000a`).
/// `skip_parameterized` skips entries containing `(` (parameterized macros).
fn emit_device_registers(
    file: &mut OutputFile,
    sys_consts: &SystemConstants,
    base: u32,
    hex_width: usize,
    skip_parameterized: bool,
) -> Result<()> {
    for (offset, name) in sys_consts.registers_for_base(base) {
        // Skip derived offsets (those containing "+")
        if name.contains('+') {
            continue;
        }
        if skip_parameterized && name.contains('(') {
            continue;
        }
        let tabs = tabs_to_align(DEFINE_PREFIX_LEN + name.len(), DEFINE_TARGET_COL);
        writeln!(
            file,
            "#define {}{}0x{:0width$x}",
            name,
            tabs,
            offset,
            width = hex_width
        )?;
    }
    Ok(())
}

/// Emit CRIME memory controller definitions
fn emit_crime_definitions(file: &mut OutputFile, sys_consts: &SystemConstants) -> Result<()> {
    // crime.pdf, page 113, Register Map
    writeln!(file, "/* CRIME Registers */")?;
    emit_device_registers(file, sys_consts, BASE_CRIME, 4, false)?;
    writeln!(file)?;

    writeln!(file, "/* CRIME ID Register Bits */")?;
    emit_define!(file, "CRIME_ID_REV", "0x0f")?;
    // crime.pdf, page 114
    emit_define!(file, "CRIME_ID_PETTY_CRIME", "0xa0")?;
    emit_define!(file, "CRIME_ID_CRIME_1_1", "0xa1")?;
    writeln!(file)?;

    // crime.pdf, page 152, Table 6-14. SDRAM_SIZE is set for 64 Mbit, clear for 16 Mbit
    writeln!(file, "/* CRIME Bank Control Register Bits */")?;
    emit_define!(file, "CRIME_BANK_CTRL_SDRAM_SIZE", "0x100")?;
    emit_define!(file, "CRIME_BANK_CTRL_ADDR_MASK", "0x1f")?;
    emit_define!(file, "CRIME_BANK_CTRL_ADDR_SHIFT", "25")?;
    writeln!(file)?;

    writeln!(file, "/* CRIME Control Register Bits */")?;
    emit_define!(file, "CRIME_CONTROL_TRITON_SYSADC", "0x2000")?;
    emit_define!(file, "CRIME_CONTROL_CRIME_SYSADC", "0x1000")?;
    emit_define!(file, "CRIME_CONTROL_HARD_RESET", "0x0800")?;
    emit_define!(file, "CRIME_CONTROL_SOFT_RESET", "0x0400")?;
    writeln!(file)?;

    // crmfbreg.h register offsets
    writeln!(file, "/* CRIME Rendering Engine Registers */")?;
    emit_device_registers(file, sys_consts, BASE_RENDER, 4, false)?;
    emit_define!(file, "CRIME_DE_START", "0x0800")?;
    writeln!(file)?;

    // crime.pdf, page 174, TABLE 7-7. The table appears to swap bits 8 and 9: the
    // PROM sets bit 9 only where it also writes CRIME_DE_ROP, and crmfbreg.h agrees
    writeln!(file, "/* CRIME Rendering Engine Register Bits */")?;
    emit_define!(file, "CRIME_DE_DRAWMODE_PIXEL_XFER", "(1 << 21)")?;
    emit_define!(file, "CRIME_DE_DRAWMODE_LINE_STIPPLE", "(1 << 19)")?;
    emit_define!(file, "CRIME_DE_DRAWMODE_ROP", "(1 << 9)")?;
    emit_define!(file, "CRIME_DE_DRAWMODE_COLOR_MASK", "(1 << 7)")?;
    emit_define!(file, "CRIME_DE_DRAWMODE_BYTE_MASK", "(0xf << 3)")?;
    // crime.pdf, page 175, TABLE 7-8. Bits 15:0 are half the line width in
    // subpixels. The default direction is left to right, bottom to top.
    emit_define!(file, "CRIME_DE_PRIM_LINE", "(1 << 24)")?;
    emit_define!(file, "CRIME_DE_PRIM_RECTANGLE", "(3 << 24)")?;
    emit_define!(file, "CRIME_DE_PRIM_RL", "(1 << 16)")?;
    emit_define!(file, "CRIME_DE_PRIM_TB", "(2 << 16)")?;
    // crime.pdf, page 177, TABLE 7-12
    emit_define!(file, "CRIME_DE_STIPPLE_INDEX(x)", "((x) << 24)")?;
    emit_define!(file, "CRIME_DE_STIPPLE_MAX_INDEX(x)", "((x) << 16)")?;
    // crime.pdf, page 210, TABLE 7-23 lists the operations in order, without
    // their values. The NetBSD crmfb driver also uses 3 to copy
    emit_define!(file, "CRIME_DE_ROP_COPY", "3")?;
    // The spec does not give the layout of the status register. These come from
    // crmfbreg.h.
    emit_define!(file, "CRIME_DE_STATUS_MTE_IDLE_SHIFT", "25")?;
    emit_define!(file, "CRIME_DE_STATUS_LEVEL_SHIFT", "18")?;
    emit_define!(file, "CRIME_DE_STATUS_LEVEL_MASK", "0x7f")?;
    // crime.pdf, pages 184 and 185
    emit_define!(file, "MTE_MODE_DST_LINEAR_A", "(4 << 2)")?;
    emit_define!(file, "MTE_MODE_DST_ECC", "(1 << 0)")?;
    writeln!(file)?;

    Ok(())
}

/// Emit GBE (graphics back end) register definitions
#[rustfmt::skip]
fn emit_gbe_definitions(file: &mut OutputFile, sys_consts: &SystemConstants) -> Result<()> {
    writeln!(file, "/* GBE Registers */")?;
    emit_device_registers(file, sys_consts, BASE_GBE, 5, false)?;
    writeln!(file)?;

    // GBE ASIC spec for REV1.1, section 3.2
    // IO pin n has a data bit and an active low output enable
    writeln!(file, "/* GBE CTRLSTAT Bits */")?;
    emit_define!(file, "GBE_CTRLSTAT_CHIPID_MASK", "0xf")?;
    emit_define!(file, "GBE_CTRLSTAT_IO_DATA(n)", "(1 << (6 + 2 * (n)))")?;
    emit_define!(file, "GBE_CTRLSTAT_IO_OE_N(n)", "(1 << (7 + 2 * (n)))")?;
    emit_define!(file, "GBE_CTRLSTAT_IO_3_6_OE_N", "(GBE_CTRLSTAT_IO_OE_N(3) | GBE_CTRLSTAT_IO_OE_N(4) | GBE_CTRLSTAT_IO_OE_N(5) | GBE_CTRLSTAT_IO_OE_N(6))")?;
    emit_define!(file, "GBE_CTRLSTAT_PCLKSEL_PLL", "(3 << 28)")?;
    writeln!(file)?;

    // RUN is not in the spec; the name is from Linux
    writeln!(file, "/* GBE DOTCLOCK Bits */")?;
    emit_define!(file, "GBE_DOTCLOCK_M_MASK", "0xff")?;
    emit_define!(file, "GBE_DOTCLOCK_N_MASK", "0x3f")?;
    emit_define!(file, "GBE_DOTCLOCK_N_SHIFT", "8")?;
    emit_define!(file, "GBE_DOTCLOCK_P_MASK", "0x3")?;
    emit_define!(file, "GBE_DOTCLOCK_P_SHIFT", "14")?;
    emit_define!(file, "GBE_DOTCLOCK_MNP_MASK", "0xffff")?;
    emit_define!(file, "GBE_DOTCLOCK_RUN", "(1 << 20)")?;
    writeln!(file)?;

    writeln!(file, "/* GBE I2C and I2CFP Bits */")?;
    emit_define!(file, "GBE_I2C_SDA", "(1 << 0)")?;
    emit_define!(file, "GBE_I2C_SDC", "(1 << 1)")?;
    writeln!(file)?;

    // Most hold two 12-bit fields: on or y in the upper one, off or x in the lower
    writeln!(file, "/* GBE VT and FP Bits */")?;
    emit_define!(file, "GBE_VT_XY_FREEZE", "0x80000000")?;
    emit_define!(file, "GBE_VT_FIELD_MASK", "0xfff")?;
    emit_define!(file, "GBE_VT_UPPER_SHIFT", "12")?;
    emit_define!(file, "GBE_VT_FLAGS_VDRV_LOW", "(1 << 1)")?;
    emit_define!(file, "GBE_VT_FLAGS_MASK", "0x7f")?;
    writeln!(file)?;

    writeln!(file, "/* GBE OVR, FRM, and DID Bits */")?;
    emit_define!(file, "GBE_OVR_WIDTH_TILE_FIFO_RESET", "(1 << 13)")?;
    emit_define!(file, "GBE_OVR_DMA_ENABLE", "(1 << 0)")?;
    emit_define!(file, "GBE_FRM_SIZE_TILE_FIFO_RESET", "(1 << 15)")?;
    emit_define!(file, "GBE_FRM_DMA_ENABLE", "(1 << 0)")?;
    emit_define!(file, "GBE_DID_DMA_ENABLE", "(1 << 16)")?;
    writeln!(file)?;

    // CM_FIFO counts the free entries
    writeln!(file, "/* GBE MODE_REGS, color map, and cursor Bits */")?;
    emit_define!(file, "GBE_WID_BUF_BOTH", "(3 << 0)")?;
    emit_define!(file, "GBE_RGB_RED_SHIFT", "24")?;
    emit_define!(file, "GBE_RGB_GREEN_SHIFT", "16")?;
    emit_define!(file, "GBE_RGB_BLUE_SHIFT", "8")?;
    emit_define!(file, "GBE_CM_FIFO_MASK", "0x3f")?;
    emit_define!(file, "GBE_CRS_POS_Y_SHIFT", "16")?;
    emit_define!(file, "GBE_CRS_CTL_ENABLE", "(1 << 0)")?;
    writeln!(file)?;

    Ok(())
}

/// Emit RTC register definitions
#[rustfmt::skip]
fn emit_rtc_definitions(file: &mut OutputFile, sys_consts: &SystemConstants) -> Result<()> {
    writeln!(file, "/* RTC Register Definitions */")?;
    emit_define!(file, "RTC_REG(x)", "((x) << 8)")?;
    writeln!(file)?;

    for (offset, name) in sys_consts.registers_for_base(BASE_RTC) {
        // Skip BYTE_OFFSET which is emitted elsewhere
        if name == "BYTE_OFFSET" {
            continue;
        }
        // RTC registers use the RTC_REG macro which shifts by 8
        let reg_index = offset >> 8;
        emit_define_fn(file, name, format_args!("RTC_REG(0x{:02x})", reg_index), None)?;
    }
    writeln!(file)?;

    emit_define!(file, "RTC_NVRAM_BASE", "0x0E")?;
    emit_define!(file, "RTC_NVRAM(x)", "RTC_REG(RTC_NVRAM_BASE + (x))")?;
    writeln!(file)?;

    Ok(())
}

/// Emit definitions for the sequencer of Adaptec SCSI controllers
fn emit_sequencer_definitions(file: &mut OutputFile) -> Result<()> {
    writeln!(file, "/* Adaptec AIC-7880 Sequencer Definitions */")?;
    emit_sequencer_constant(file, "A", 0, "as an immediate, the accumulator")?;
    emit_sequencer_registers(file, sequencer::REGISTERS)?;
    emit_sequencer_constant(file, "PHASE_MASK", sequencer::PHASE_MASK, "")?;
    for (value, name) in sequencer::PHASES.iter().chain(sequencer::MESSAGES) {
        emit_sequencer_constant(file, name, *value, "")?;
    }
    writeln!(file, "#define AIC_NOT(bits)\t(~(bits)&0xff)")?;
    writeln!(file)?;

    writeln!(file, "/* Variables of the program in the firmware */")?;
    emit_sequencer_registers(file, sequencer::VARIABLES)?;
    for (value, name, comment) in sequencer::INTERRUPTS {
        emit_sequencer_constant(file, name, *value, comment)?;
    }
    for (name, value, comment) in sequencer::CONSTANTS {
        let comment = Some(*comment).filter(|comment| !comment.is_empty());
        emit_define_fn(file, &format!("AIC_{}", name), value, comment)?;
    }
    writeln!(file)?;
    Ok(())
}

/// Emit the addresses of registers, and the values of their bits
fn emit_sequencer_registers(
    file: &mut OutputFile,
    registers: &[sequencer::Register],
) -> Result<()> {
    for reg in registers {
        if reg.size == 1 {
            emit_sequencer_constant(file, reg.name, reg.addr, reg.comment)?;
        } else {
            let name = format!("AIC_{}(n)", reg.name);
            let value = format_args!("({:#04x}+(n))", reg.addr);
            let comment = Some(reg.comment).filter(|comment| !comment.is_empty());
            emit_define_fn(file, &name, value, comment)?;
        }
        for (i, bit) in reg.bits.iter().enumerate().filter(|(_, b)| !b.is_empty()) {
            emit_sequencer_constant(file, bit, 0x80 >> i, "")?;
        }
    }
    Ok(())
}

fn emit_sequencer_constant(
    file: &mut OutputFile,
    name: &str,
    value: u8,
    comment: &str,
) -> Result<()> {
    let comment = Some(comment).filter(|comment| !comment.is_empty());
    let value = format_args!("{:#04x}", value);
    emit_define_fn(file, &format!("AIC_{}", name), value, comment)
}

/// Emit BSS variable name definitions.
/// Maps symbolic names to numeric offsets from BSS_BASE.
fn emit_bss_names(file: &mut OutputFile, bss_names: &BssNames) -> Result<()> {
    if bss_names.is_empty() {
        return Ok(());
    }

    writeln!(file, "/* BSS Variable Names */")?;

    // Collect and sort by offset
    let mut entries: Vec<(u32, &str)> = bss_names
        .keys()
        .filter_map(|k| Some((k, bss_names.get(k)?.as_str())))
        .collect();
    entries.sort_by_key(|(offset, _)| *offset);

    for (offset, name) in entries {
        emit_define_fn(file, name, format_args!("{:#x}", offset), None)?;
    }
    writeln!(file)?;

    Ok(())
}

/// The complete macros.inc content as a raw string literal.
///
/// This contains all SHDR assembly macros: HI/LO address construction,
/// BSS access, section/subsection tracking, SHDR header emission,
/// checksum placeholders, and string padding.
const MACROS_TEMPLATE: &str = r#"/* Auto-generated assembly macros */

/*
 * Macros for constructing 32-bit addresses from lui + addiu/load/store patterns.
 * Use HI and LO when the low bits come from ADDIU or load/store displacement
 * (sign-extended). These match the GNU assembler's %hi/%lo operators.
 *
 * When the low 16 bits have bit 15 set (>= 0x8000), they will be sign-extended
 * to a negative value. To compensate, HI adds 1 to the high bits.
 */
#define LO(x) (((x) & 0xffff) - (((x) & 0x8000) << 1))
#define HI(x) (((x) >> 16) + (((x) & 0x8000) >> 15))

/*
 * Macros for constructing 32-bit values from lui + ori patterns.
 * Use HI_UNSIGNED and LO_UNSIGNED when the low bits come from ORI (zero-extended).
 * WARNING: Do not use these with %hi/%lo assembler operators.
 */
#define LO_UNSIGNED(x) ((x) & 0xffff)
#define HI_UNSIGNED(x) (((x) >> 16) & 0xffff)

/*
 * Macros for accessing BSS (uninitialized data).
 * BSS_BASE is automatically calculated as the end of rwdata.
 * Use BSS_HI and BSS_LO with offsets relative to BSS_BASE.
 * These use %%hi/%%lo relocations to allow forward reference to BSS_BASE.
 */
#define BSS_HI(offset) %hi(BSS_BASE + (offset))
#define BSS_LO(offset) %lo(BSS_BASE + (offset))

/*
 * Mark the start of a section for automatic length calculation.
 * Call this immediately after the first two instructions.
 * The section start is 8 bytes before the current position
 * (accounting for the two instructions already emitted).
 */
.macro section_start name
\name\()_start = . - 8
.endm

/*
 * Mark the end of a section for automatic length calculation.
 * Call this as the last directive in the section.
 */
.macro section_end name
\name\()_end = .
.endm

/*
 * Track the size of an ELF section.
 * Use elfsect_start at the beginning and elfsect_end at the end.
 * The size is: __elfsect_<name>_end - __elfsect_<name>_start
 */
.macro elfsect_start name
__elfsect_\name\()_start = .
.endm

.macro elfsect_end name
__elfsect_\name\()_end = .
.endm

/* Shorthand for section size */
#define ELFSECT_SIZE(name) (__elfsect_ ## name ## _end - __elfsect_ ## name ## _start)

/*
 * Emit an SHDR header (56 bytes).
 * This macro emits the header starting at the "SHDR" magic.
 * The first two instructions should be emitted as code before this macro.
 * String lengths and section length are calculated automatically
 * using label arithmetic (requires section_start before and section_end after).
 * The SHDR checksum is set to zero; use the checksum tool to set it.
 *
 * Usage: shdr <name>, <version>, <type>
 *
 * Parameters:
 *   name          - Section name string (max 31 chars)
 *   version       - Version string (max 7 chars)
 *   type          - Section type (SECTION_TYPE_*)
 */
.macro shdr name, version, type
	/* Magic "SHDR" */
	.ascii "SHDR"
	/* Section length (calculated from section_start/section_end labels) */
	.int \name\()_end - \name\()_start
	/* name_len, version_len, section_type, padding */
	.byte \name\()_name_end - \name\()_name_start
	.byte \name\()_version_end - \name\()_version_start
	.byte \type
	.byte 0
	/* Name field (32 bytes) */
\name\()_name_start:
	.ascii "\name"
\name\()_name_end:
	.fill 32 - (\name\()_name_end - \name\()_name_start), 1, 0
	/* Version field (8 bytes) */
\name\()_version_start:
	.ascii "\version"
\name\()_version_end:
	.fill 8 - (\name\()_version_end - \name\()_version_start), 1, 0
	/* SHDR Checksum (placeholder, set by checksum tool) */
	shdr_checksum
.endm

/*
 * Emit a placeholder SHDR checksum (4 bytes of zeros).
 * The checksum tool will calculate and set the correct value.
 */
.macro shdr_checksum
	.int 0x00000000
.endm

/*
 * Emit an SHDR header with explicit length (for multi-section loadable firmware).
 * Use this instead of 'shdr' when section content spans multiple ELF sections.
 * The length should be the sum of all ELF section sizes.
 */
.macro shdr_with_len name, version, type, length
	.ascii "SHDR"
	.int \length
	.byte \name\()_name_end - \name\()_name_start
	.byte \name\()_version_end - \name\()_version_start
	.byte \type
	.byte 0
\name\()_name_start:
	.ascii "\name"
\name\()_name_end:
	.fill 32 - (\name\()_name_end - \name\()_name_start), 1, 0
\name\()_version_start:
	.ascii "\version"
\name\()_version_end:
	.fill 8 - (\name\()_version_end - \name\()_version_start), 1, 0
	shdr_checksum
.endm

/*
 * Emit a placeholder section checksum (4 bytes of zeros).
 * This should be the last 4 bytes of the section.
 * The checksum tool will calculate and set the correct value.
 */
.macro section_checksum
	.int 0x00000000
.endm

/*
 * Mark the start of a subsection for automatic length calculation.
 * The subsection length is calculated from subsect_start to subsect_end.
 */
.macro subsect_start addr
subsection_\addr\()_start = .
.endm

/*
 * Emit a subsection header (8 bytes).
 * Contains the load address and subsection length.
 * The length is calculated automatically using label arithmetic.
 */
.macro subsect_header addr
	.int \addr
	.int subsection_\addr\()_end - subsection_\addr\()_start
.endm

/*
 * Mark the end of a subsection.
 */
.macro subsect_end addr
subsection_\addr\()_end = .
.endm

/*
 * Emit a sentinel marker (8 bytes) at the end of all subsections.
 * The sentinel has a load address and zero length.
 */
.macro sentinel addr
	.int \addr
	.int 0x00000000
.endm

/*
 * Emit a string with automatic zero-padding to pad_to boundary.
 * The padding fills from the end of the string to the next multiple of pad_to.
 * Use pad_to=4 for code sections (4-byte alignment).
 * Use pad_to=1 for data sections (no padding).
 *
 * The string is a vararg because that keeps its quotes. \@ is the number of
 * macros executed so far, which makes the labels unique.
 */
.macro string pad_to, str:vararg
.Lstring_start\@ = .
.ascii \str
.Lstring_end\@ = .
/* Always emit at least 1 byte (NUL terminator), plus padding to pad_to */
.fill (\pad_to - ((.Lstring_end\@ - .Lstring_start\@) & (\pad_to - 1))), 1, 0
.endm

/*
 * Pad the data of an image to its size in the original firmware, so that
 * replacing the image doesn't move what follows. Some code has hardcoded
 * addresses.
 */
.macro image_end name, size
.if \name\()_SIZE > \size
	.error "image \name is larger than \size bytes"
.else
	.fill \size - \name\()_SIZE, 1, 0
.endif
.endm

/*
 * A note of a tune: the parameters of a Karplus-Strong plucked string. The period
 * and duration are in stereo frames, and the start is in samples, two per frame.
 * "previous" and "current" are the weights of the two samples that the low-pass
 * filter mixes.
 */
.set TUNE_NOTE_DURATION, 88200
.macro tune_note period:req, start:req, amplitude:req, gain:req, previous:req, current:req, all_pass:req
	.int	\period, TUNE_NOTE_DURATION, \start
	.float	\amplitude, \gain, \previous, \current, \all_pass
.endm

/*
 * Pad consecutive tunes to their size in the original firmware, so that changing
 * the number of notes doesn't move what follows.
 */
.macro tunes_end max_notes, count:vararg
.if (\count) > \max_notes
	.error "the tunes have more than \max_notes notes in total"
.else
	.fill (\max_notes - (\count)) * 32, 1, 0
.endif
.endm

/* Check the dimensions of a bitmap, which are also in the code or data that uses it. */
.macro bitmap_dimensions name, width, height
.if (\name\()_WIDTH != \width) || (\name\()_HEIGHT != \height)
	.error "bitmap \name is not \width x \height pixels"
.endif
.endm

/*
 * Instructions of the sequencer of Adaptec AIC-7xxx SCSI controllers, in the
 * format for those older than the AIC-7890. They are modeled on the syntax of
 * aicasm, from the Linux and FreeBSD drivers, but always name both the destination
 * and the source.
 *
 * An immediate of AIC_A (0) stands for the accumulator, except in jumps and calls.
 * Those set SINDEX to the source ORed with the immediate. There are no delay slots.
 */
.macro seq_start
.set seq_base, .
.endm

/*
 * Pad the program to its size in the original firmware. The driver always loads
 * that many bytes, and some code has hardcoded addresses of what follows.
 */
.macro seq_end size
.if (. - seq_base) > \size
	.error "the sequencer program is larger than \size bytes"
.else
	.fill \size - (. - seq_base), 1, 0
.endif
.endm

.macro seq_alu opcode, dst, src, imm, ret
.ifc \ret,ret
	.byte	\imm, \src, \dst, (\opcode << 1) | 1
.else
.ifnb \ret
	.error "expected ret instead of \ret"
.endif
	.byte	\imm, \src, \dst, \opcode << 1
.endif
.endm

.macro seq_branch opcode, src, imm, target
	.byte	\imm, \src, ((\target - seq_base) >> 2) & 0xff, (\opcode << 1) | ((\target - seq_base) >> 10)
.endm

.macro seq_or dst:req, src:req, imm:req, ret
	seq_alu 0, \dst, \src, \imm, \ret
.endm
.macro seq_and dst:req, src:req, imm:req, ret
	seq_alu 1, \dst, \src, \imm, \ret
.endm
.macro seq_xor dst:req, src:req, imm:req, ret
	seq_alu 2, \dst, \src, \imm, \ret
.endm
.macro seq_add dst:req, src:req, imm:req, ret
	seq_alu 3, \dst, \src, \imm, \ret
.endm
.macro seq_adc dst:req, src:req, imm:req, ret
	seq_alu 4, \dst, \src, \imm, \ret
.endm

/* The value is the count to rotate left by, bit 3 for a right shift, and the number of bits to clear << 4 */
.macro seq_shift dst:req, src:req, value:req, ret
	seq_alu 5, \dst, \src, \value, \ret
.endm
.macro seq_rol dst:req, src:req, count:req, ret
	seq_alu 5, \dst, \src, \count, \ret
.endm
.macro seq_shl dst:req, src:req, count:req, ret
	seq_alu 5, \dst, \src, ((\count<<4)|\count), \ret
.endm
.macro seq_shr dst:req, src:req, count:req, ret
	seq_alu 5, \dst, \src, ((\count<<4)|(8-\count)|8), \ret
.endm

.macro seq_mov dst:req, src:req, ret
	seq_alu 1, \dst, \src, 0xff, \ret
.endm
/* The immediate can't be 0. Use seq_clr for that. */
.macro seq_mvi dst:req, imm:req, ret
.if (\imm) == 0
	.error "use seq_clr to clear a register"
.endif
	seq_alu 0, \dst, AIC_ALLZEROS, \imm, \ret
.endm
.macro seq_clr dst:req, ret
	seq_alu 1, \dst, AIC_ALLZEROS, AIC_A, \ret
.endm
.macro seq_ret
	seq_alu 1, AIC_NONE, AIC_ALLZEROS, 0xff, ret
.endm

.macro seq_jmp target:req
	seq_branch 8, AIC_SINDEX, 0, \target
.endm
.macro seq_mov_jmp src:req, target:req
	seq_branch 8, \src, 0, \target
.endm
.macro seq_mvi_jmp imm:req, target:req
	seq_branch 8, AIC_ALLZEROS, \imm, \target
.endm
.macro seq_or_jmp src:req, imm:req, target:req
	seq_branch 8, \src, \imm, \target
.endm
.macro seq_jc target:req
	seq_branch 9, AIC_SINDEX, 0, \target
.endm
.macro seq_mov_jc src:req, target:req
	seq_branch 9, \src, 0, \target
.endm
.macro seq_mvi_jc imm:req, target:req
	seq_branch 9, AIC_ALLZEROS, \imm, \target
.endm
.macro seq_or_jc src:req, imm:req, target:req
	seq_branch 9, \src, \imm, \target
.endm
.macro seq_jnc target:req
	seq_branch 10, AIC_SINDEX, 0, \target
.endm
.macro seq_mov_jnc src:req, target:req
	seq_branch 10, \src, 0, \target
.endm
.macro seq_mvi_jnc imm:req, target:req
	seq_branch 10, AIC_ALLZEROS, \imm, \target
.endm
.macro seq_or_jnc src:req, imm:req, target:req
	seq_branch 10, \src, \imm, \target
.endm
.macro seq_call target:req
	seq_branch 11, AIC_SINDEX, 0, \target
.endm
.macro seq_mov_call src:req, target:req
	seq_branch 11, \src, 0, \target
.endm
.macro seq_mvi_call imm:req, target:req
	seq_branch 11, AIC_ALLZEROS, \imm, \target
.endm
.macro seq_or_call src:req, imm:req, target:req
	seq_branch 11, \src, \imm, \target
.endm
.macro seq_cmp_jne src:req, imm:req, target:req
	seq_branch 12, \src, \imm, \target
.endm
.macro seq_test_jnz src:req, imm:req, target:req
	seq_branch 13, \src, \imm, \target
.endm
.macro seq_cmp_je src:req, imm:req, target:req
	seq_branch 14, \src, \imm, \target
.endm
.macro seq_test_jz src:req, imm:req, target:req
	seq_branch 15, \src, \imm, \target
.endm
"#;

/// Generate the macros.inc file with SHDR assembly macros
pub fn generate_macros_header(output_path: &Path) -> Result<()> {
    let mut file = create_output_file(output_path, "macros header")?;
    write!(file, "{}", MACROS_TEMPLATE)?;
    file.flush()?;
    Ok(())
}
