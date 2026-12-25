// SPDX-License-Identifier: GPL-3.0-or-later
//! Code discovery and analysis for firmware sections.
//!
//! This module handles discovering code regions in firmware sections by following
//! control flow, tracking LUI state for address construction patterns, and marking
//! branch targets and function boundaries.

use capstone::arch::mips::{MipsInsn, MipsOperand};
use capstone::prelude::*;
use std::collections::{HashSet, VecDeque};

use super::{
    ConstructedAddr, DiscoveryResults, HighOffset, LuiState, RegisterState, RegisterTracker, SP,
    Section, Signedness,
};
use crate::annotations::{DevicePointers, Functions, JumpTable, JumpTables};
use crate::hardware::memmap::{
    BYTE_OFFSET, HI_BASE_RTC, HI_BASE_UART_1, HI_BASE_UART_2, HI_KSEG1, LO_BASE_UART_2,
};
use crate::mips::insn::{
    LOAD_INSNS, get_branch_target, insn_in, insn_is, is_branch, is_branch_likely,
    is_call_instruction, is_function_end, is_load_or_store, is_move_insn, is_unconditional_branch,
    load_store_access_size, with_single_insn,
};
use crate::mips::regs::capstone_reg_to_gpr_num;
use crate::mips::{
    EXCEPTION_CACHE_ERROR, EXCEPTION_GENERAL, EXCEPTION_TLB_REFILL, EXCEPTION_UNCACHED,
    EXCEPTION_XTLB_REFILL,
};
use crate::shdr::{SHDR_SIZE, SUBSECTION_HEADER_SIZE};

/// Check if an ADDIU/ORI immediate should preserve lui_state.
/// Lui state is preserved when the immediate is:
/// - 0 (no modification to base address)
/// - BYTE_OFFSET (7) when base is BASE_RTC or BASE_UART_1
/// - LO(BASE_UART_2) when base is BASE_UART_2
fn should_preserve_lui_state(hi_bits: u32, imm: i32) -> bool {
    if imm == 0 {
        return true;
    }
    if imm == BYTE_OFFSET && (hi_bits == HI_BASE_RTC || hi_bits == HI_BASE_UART_1) {
        return true;
    }
    if imm == LO_BASE_UART_2 && hi_bits == HI_BASE_UART_2 {
        return true;
    }
    false
}

/// Get the device base held by the variable at `addr`, if it is annotated as a pointer.
fn load_pointer(
    pointers: &DevicePointers,
    addr: u32,
    results: &mut DiscoveryResults,
) -> Option<u32> {
    let &base = pointers.variables.get(&addr)?;
    results.used_pointers.insert(addr);
    Some(base)
}

/// Handle ADDIU/ORI address construction pattern (lui + addiu/ori).
/// Returns true if the instruction was handled.
fn handle_addr_construction(
    operands: &[MipsOperand],
    offset: usize,
    pointers: &DevicePointers,
    regs: &mut RegisterTracker,
    results: &mut DiscoveryResults,
    signedness: Signedness,
) -> bool {
    if let (MipsOperand::Reg(dst), MipsOperand::Reg(src), MipsOperand::Imm(imm)) =
        (&operands[0], &operands[1], &operands[2])
    {
        let dst_reg = capstone_reg_to_gpr_num(*dst);
        let src_reg = capstone_reg_to_gpr_num(*src);

        if let (Some(dst_num), Some(src_num)) = (dst_reg, src_reg) {
            // Check if source register has valid lui state
            if src_num != 0
                && let Some(lui_info) = regs.lui.get(src_num)
            {
                // Copy values from lui_info before any mutations
                let lui_offset = lui_info.lui_offset;
                let hi_bits = lui_info.bits;
                let imm_val = *imm as i32;
                let addr = ConstructedAddr::new(hi_bits, imm_val, signedness);

                // Only record constructed addresses when dst == src (true address construction).
                // When dst != src, we're computing a derived value that shouldn't be symbolically
                // formatted (e.g., addiu $at, $t9, 0x7fff to compute an intermediate pointer).
                if dst_num == src_num {
                    // Record for the lui instruction only if not already set (don't overwrite
                    // the first addiu's constructed address with subsequent ones)
                    results.constructed_addrs.entry(lui_offset).or_insert(addr);
                    // Always record for this instruction
                    results.constructed_addrs.insert(offset, addr);
                }

                // Preserve lui state in special cases where subsequent load/stores
                // should still be tracked. This allows patterns like:
                //   lui $t8, HI(BASE_RTC)
                //   addiu $t8, $t8, BYTE_OFFSET
                //   sb $t9, 0x3e00($t8)  <- should be tracked as constructed addr
                if !should_preserve_lui_state(hi_bits, imm_val) {
                    // Address construction is complete, so forget the old contents
                    regs.clear(dst_num);
                    // Track known address for potential future load/stores with displacement
                    regs.known_addrs.set(dst_num, addr.address());
                } else if dst_num != src_num {
                    regs.clear(dst_num);
                }
            } else {
                // An offset from a device base is the address of a register
                if signedness == Signedness::Signed
                    && let Some(base) = regs.known_addrs.get(src_num)
                    && pointers.bases.contains(&base)
                {
                    results.known_addr_accesses.insert(offset, (base, *imm));
                }
                // No valid lui state, clear any existing state for destination
                regs.clear(dst_num);
            }
            return true;
        }
    }
    false
}

/// Track the effect of an instruction on the registers, then apply the pointer
/// annotation for its address, if there is one.
fn process_insn(
    cs: &Capstone,
    insn: &capstone::Insn,
    offset: usize,
    pointers: &DevicePointers,
    regs: &mut RegisterTracker,
    results: &mut DiscoveryResults,
) {
    process_insn_operands(cs, insn, offset, pointers, regs, results);

    let addr = insn.address() as u32;
    if let Some(&(reg, base)) = pointers.registers.get(&addr) {
        regs.clear(reg);
        regs.known_addrs.set(reg, base);
        results.used_pointers.insert(addr);
    }
}

/// Updates the register state based on the instruction and records any constructed addresses
fn process_insn_operands(
    cs: &Capstone,
    insn: &capstone::Insn,
    offset: usize,
    pointers: &DevicePointers,
    regs: &mut RegisterTracker,
    results: &mut DiscoveryResults,
) {
    let Ok(detail) = cs.insn_detail(insn) else {
        return;
    };
    let arch_detail = detail.arch_detail();
    let Some(mips_detail) = arch_detail.mips() else {
        return;
    };

    let operands: Vec<_> = mips_detail.operands().collect();

    // LUI: Set lui state for destination register
    if insn_is(insn, MipsInsn::MIPS_INS_LUI)
        && let (MipsOperand::Reg(dst), MipsOperand::Imm(imm)) = (&operands[0], &operands[1])
        && let Some(dst_reg) = capstone_reg_to_gpr_num(*dst)
    {
        // Forget the old contents since we're starting a new construction
        regs.clear(dst_reg);
        regs.lui.set(
            dst_reg,
            LuiState {
                lui_offset: offset,
                bits: *imm as u32,
            },
        );
        return;
    }

    // ADDIU: Check for address construction with signed displacement
    if insn_is(insn, MipsInsn::MIPS_INS_ADDIU) {
        handle_addr_construction(
            &operands,
            offset,
            pointers,
            regs,
            results,
            Signedness::Signed,
        );
        return;
    }

    // ORI: Check for address construction with unsigned displacement
    if insn_is(insn, MipsInsn::MIPS_INS_ORI) {
        handle_addr_construction(
            &operands,
            offset,
            pointers,
            regs,
            results,
            Signedness::Unsigned,
        );
        return;
    }

    // Load/Store: Check for address construction with signed displacement
    if is_load_or_store(insn) {
        let size = load_store_access_size(insn);
        let mut loaded = None;
        if let MipsOperand::Mem(mem) = &operands[1]
            && let Some(base_reg) = capstone_reg_to_gpr_num(mem.base())
        {
            if base_reg == SP && regs.lui.get(SP).is_none() {
                if insn_in(insn, LOAD_INSNS) {
                    loaded = regs.load_stack(mem.disp(), size);
                } else {
                    regs.clear_stack(mem.disp(), size);
                    if insn_in(insn, &[MipsInsn::MIPS_INS_SW, MipsInsn::MIPS_INS_SD])
                        && let MipsOperand::Reg(src) = &operands[0]
                        && let Some(src_num) = capstone_reg_to_gpr_num(*src)
                        && let Some(addr) = regs.known_addrs.get(src_num)
                    {
                        regs.stack.insert(mem.disp(), (addr, size));
                    }
                }
            } else if let Some(high) = regs.high_offsets.get(base_reg) {
                // Device base + lui + load/store displacement
                let reg_offset = ((high.lui.bits as i64) << 16) + mem.disp();
                results
                    .known_addr_accesses
                    .insert(offset, (high.base, reg_offset));
                // A lui can be shared, so name it after the lowest register it is used for
                results
                    .known_addr_luis
                    .entry(high.lui.lui_offset)
                    .and_modify(|(_, lowest)| *lowest = reg_offset.min(*lowest))
                    .or_insert((high.base, reg_offset));
            } else if base_reg != 0
                && let Some(lui_info) = regs.lui.get(base_reg)
            {
                // Case 1: Base register has pending LUI state (lui + load/store pattern)
                let addr = ConstructedAddr::new_memory_access(
                    lui_info.bits,
                    mem.disp() as i32,
                    Signedness::Signed,
                    size,
                );
                // Record for the lui instruction only if not already set
                results
                    .constructed_addrs
                    .entry(lui_info.lui_offset)
                    .or_insert(addr);
                // Always record for this instruction
                results.constructed_addrs.insert(offset, addr);
                loaded = load_pointer(pointers, addr.address(), results);
            } else if base_reg != 0
                && let Some(known_addr) = regs.known_addrs.get(base_reg)
            {
                let addr = known_addr.wrapping_add(mem.disp() as u32);
                loaded = load_pointer(pointers, addr, results);

                // Case 2: Base register has a known constructed address (lui + addiu + load/store)
                // with a non-zero displacement. Record base address and displacement separately
                // so we can look up symbolic names for the displacement.
                // Record in known_addr_accesses for formatting (not constructed_addrs,
                // which would trigger label generation)
                if mem.disp() != 0 || pointers.bases.contains(&known_addr) {
                    results
                        .known_addr_accesses
                        .insert(offset, (known_addr, mem.disp()));
                }
            }
        }
        // Clear lui state and known address for destination register of load instructions
        if let MipsOperand::Reg(dst) = &operands[0]
            && let Some(dst_num) = capstone_reg_to_gpr_num(*dst)
            && insn_in(insn, LOAD_INSNS)
        {
            // Only loads write to the destination; stores read from it
            regs.clear(dst_num);
            // A narrower or unaligned load gets only part of the pointer
            if let Some(addr) = loaded
                && insn_in(
                    insn,
                    &[
                        MipsInsn::MIPS_INS_LW,
                        MipsInsn::MIPS_INS_LWU,
                        MipsInsn::MIPS_INS_LD,
                    ],
                )
            {
                regs.known_addrs.set(dst_num, addr);
            }
        }
        return;
    }

    // MOVE: Propagate lui state and known addresses from source to destination
    if is_move_insn(insn)
        && let (MipsOperand::Reg(dst), MipsOperand::Reg(src)) = (&operands[0], &operands[1])
        && let (Some(dst_num), Some(src_num)) =
            (capstone_reg_to_gpr_num(*dst), capstone_reg_to_gpr_num(*src))
    {
        regs.copy(src_num, dst_num);
        return;
    }

    // ADDU of a device base and a lui, for register offsets that don't fit in 16 bits
    if insn_is(insn, MipsInsn::MIPS_INS_ADDU)
        && let (MipsOperand::Reg(dst), MipsOperand::Reg(src0), MipsOperand::Reg(src1)) =
            (&operands[0], &operands[1], &operands[2])
        && let (Some(dst_num), Some(src0_num), Some(src1_num)) = (
            capstone_reg_to_gpr_num(*dst),
            capstone_reg_to_gpr_num(*src0),
            capstone_reg_to_gpr_num(*src1),
        )
        && let Some((base, lui)) = [(src0_num, src1_num), (src1_num, src0_num)]
            .into_iter()
            .find_map(|(base, lui)| Some((regs.known_addrs.get(base)?, regs.lui.get(lui)?)))
        && pointers.bases.contains(&base)
    {
        regs.clear(dst_num);
        regs.high_offsets.set(dst_num, HighOffset { base, lui });
        return;
    }

    // Shifts by 32 come in pairs that sign or zero extend a 32-bit address
    if insn_in(
        insn,
        &[
            MipsInsn::MIPS_INS_DSLL32,
            MipsInsn::MIPS_INS_DSRL32,
            MipsInsn::MIPS_INS_DSRA32,
        ],
    ) && let (MipsOperand::Reg(dst), MipsOperand::Reg(src), MipsOperand::Imm(0)) =
        (&operands[0], &operands[1], &operands[2])
        && let (Some(dst_num), Some(src_num)) =
            (capstone_reg_to_gpr_num(*dst), capstone_reg_to_gpr_num(*src))
    {
        let known_addr = regs.known_addrs.get(src_num);
        regs.clear(dst_num);
        if let Some(addr) = known_addr {
            regs.known_addrs.set(dst_num, addr);
        }
        return;
    }

    // Ignore ADDU where dst and src0 are the same register.
    // This is used to add an array index offset while preserving the lui state.
    // Example: lui $s1, 0x8105 ... addu $s1, $s1, $t6 ... lw $s1, 0x5250($s1)
    if insn_is(insn, MipsInsn::MIPS_INS_ADDU)
        && let (MipsOperand::Reg(dst), MipsOperand::Reg(src0)) = (&operands[0], &operands[1])
        && dst == src0
    {
        // Don't clear lui state for array index calculations, but the register no
        // longer holds the known address
        if let Some(dst_num) = capstone_reg_to_gpr_num(*dst) {
            regs.known_addrs.clear(dst_num);
            regs.high_offsets.clear(dst_num);
        }
        return;
    }

    // OR: Check for KSEG1 conversion pattern (or $dst, $kseg1_reg, $func_reg)
    // This pattern is used to convert a cached (KSEG0) function address to uncached (KSEG1)
    // for execution from uncached memory. The underlying function address is preserved.
    if insn_is(insn, MipsInsn::MIPS_INS_OR)
        && let (MipsOperand::Reg(dst), MipsOperand::Reg(src0), MipsOperand::Reg(src1)) =
            (&operands[0], &operands[1], &operands[2])
        && let (Some(dst_num), Some(src0_num), Some(src1_num)) = (
            capstone_reg_to_gpr_num(*dst),
            capstone_reg_to_gpr_num(*src0),
            capstone_reg_to_gpr_num(*src1),
        )
    {
        // Check both orderings: or $dst, $kseg1, $func OR or $dst, $func, $kseg1
        let (kseg1_reg, func_reg) = if let Some(s) = regs.lui.get(src0_num)
            && s.bits == HI_KSEG1
        {
            (Some(src0_num), Some(src1_num))
        } else if let Some(s) = regs.lui.get(src1_num)
            && s.bits == HI_KSEG1
        {
            (Some(src1_num), Some(src0_num))
        } else {
            (None, None)
        };

        if let (Some(_kseg1), Some(func)) = (kseg1_reg, func_reg)
            && let Some(func_addr) = regs.known_addrs.get(func)
        {
            // Propagate the known address to the destination register
            // The KSEG1 OR doesn't change the underlying function identity
            regs.clear(dst_num);
            regs.known_addrs.set(dst_num, func_addr);
            return;
        }

        // Not a KSEG1 pattern we recognize - clear destination state
        regs.clear(dst_num);
        return;
    }

    // For all other instructions, clear the state of the written register
    for op in &operands {
        if let MipsOperand::Reg(reg) = op
            && let Some(reg_num) = capstone_reg_to_gpr_num(*reg)
        {
            // Check if this operand is written to (for R-type ALU ops, first operand is dest)
            // For most MIPS instructions, the first register operand is the destination
            // For simplicity, clear lui state for first register operand
            // This is conservative but safe
            if is_branch(cs, insn) {
                // Branches read their first operand, and resolve_jr_target() still
                // needs the known address of a jr's register after this returns
                regs.lui.clear(reg_num);
            } else {
                regs.clear(reg_num);
            }
            break; // Only clear the first (destination) register
        }
    }
}

/// Process a delay slot instruction for lui state tracking
fn process_delay_slot(
    cs: &Capstone,
    section: &Section,
    offset: usize,
    pointers: &DevicePointers,
    regs: &mut RegisterTracker,
    results: &mut DiscoveryResults,
) {
    let delay_offset = offset + 4;
    if delay_offset >= section.data.len() {
        return;
    }
    let delay_code = &section.data[delay_offset..];
    let delay_addr = section.offset_to_addr(delay_offset);
    with_single_insn(cs, delay_code, delay_addr.into(), |insn| {
        process_insn(cs, insn, delay_offset, pointers, regs, results);
    });
}

/// Process a visited target for lui state tracking.
/// When we reach an already-visited offset with new lui state, we still need to
/// process the instruction (and its delay slot if it's a branch) to record any
/// constructed addresses that result from pairing our lui state with the target.
fn process_visited_target(
    cs: &Capstone,
    section: &Section,
    offset: usize,
    pointers: &DevicePointers,
    regs: &mut RegisterTracker,
    results: &mut DiscoveryResults,
) {
    if offset >= section.data.len() {
        return;
    }
    let code = &section.data[offset..];
    let addr = section.offset_to_addr(offset);
    with_single_insn(cs, code, addr.into(), |insn| {
        process_insn(cs, insn, offset, pointers, regs, results);
        if is_branch(cs, insn) {
            process_delay_slot(cs, section, offset, pointers, regs, results);
        }
    });
}

/// Initialize the work queue with all known code entry points.
fn init_code_discovery_queue(
    section: &mut Section,
    funcs: &Functions,
    queue: &mut VecDeque<(usize, RegisterTracker)>,
) {
    // Start at the first instruction in the SHDR header (offset 0)
    queue.push_back((0, RegisterTracker::default()));

    // For loadable sections, only the first subsection contains code
    // Subsequent subsections contain data
    if let Some(first_subsection) = section.subsections.first() {
        queue.push_back((first_subsection.code_offset, RegisterTracker::default()));
    } else {
        // For non-loadable sections, start at the code after the SHDR header
        queue.push_back((SHDR_SIZE, RegisterTracker::default()));
    }

    // Add MIPS BEV=1 exception vector entry points (relative to ROM_START)
    // BEV=1 mode is used during boot when Status.BEV is set
    // Only for non-loadable sections since loadable sections use different addresses
    if section.subsections.is_empty() {
        let exception_vectors = [
            EXCEPTION_UNCACHED,
            EXCEPTION_TLB_REFILL,
            EXCEPTION_XTLB_REFILL,
            EXCEPTION_CACHE_ERROR,
            EXCEPTION_GENERAL,
        ];

        for &vec_offset in &exception_vectors {
            let section_offset = vec_offset.saturating_sub(section.shdr.offset);
            if section_offset >= SHDR_SIZE && section_offset < section.data.len() {
                queue.push_back((section_offset, RegisterTracker::default()));
                section.exception_vectors.push(section_offset);
            }
        }
    }

    // Add known function addresses from functions.json
    for addr in funcs.keys() {
        if let Some(offset) = section.addr_to_offset(addr)
            && offset < section.data.len()
        {
            queue.push_back((offset, RegisterTracker::default()));
            section.mark_function_start(offset);
        }
    }
}

/// Determine the end of the code region for a given offset.
/// For loadable sections, only the first subsection contains code.
fn get_code_end(section: &Section, offset: usize) -> usize {
    if let Some(first_subsection) = section.subsections.first() {
        if offset < SUBSECTION_HEADER_SIZE {
            SUBSECTION_HEADER_SIZE // Initial instructions end at subsection header
        } else if offset >= first_subsection.code_offset
            && offset < first_subsection.code_offset + first_subsection.length
        {
            first_subsection.code_offset + first_subsection.length
        } else {
            section.data.len()
        }
    } else {
        section.data.len()
    }
}

/// Try to resolve a jr instruction's target from known register state.
/// Returns the target address if the register has a known value.
fn resolve_jr_target(
    cs: &Capstone,
    insn: &capstone::Insn,
    current_offset: usize,
    known_addrs: &RegisterState<u32>,
    section: &Section,
    results: &mut DiscoveryResults,
) -> Option<u32> {
    if !insn_is(insn, MipsInsn::MIPS_INS_JR) {
        return None;
    }
    let detail = cs.insn_detail(insn).ok()?;
    let arch_detail = detail.arch_detail();
    let mips_detail = arch_detail.mips()?;
    let MipsOperand::Reg(reg) = mips_detail.operands().next()? else {
        return None;
    };
    let reg_num = capstone_reg_to_gpr_num(reg)?;
    let addr = known_addrs.get(reg_num)?;
    // Record the indirect jump for DOT generation
    if let Some(offset) = section.addr_to_offset(addr) {
        results.indirect_jump_targets.insert(current_offset, offset);
    }
    Some(addr)
}

/// Read the offsets of the cases in a jump table, without duplicates.
/// Returns None if the table or one of the cases is not in the section.
fn read_jump_table(section: &Section, jump_table: &JumpTable) -> Option<Vec<usize>> {
    let start = section.addr_to_offset(jump_table.table)?;
    let end = start.checked_add(jump_table.entries.checked_mul(4)?)?;
    let mut cases = section
        .data
        .get(start..end)?
        .as_chunks()
        .0
        .iter()
        .map(|&entry| {
            let addr = u32::from_be_bytes(entry);
            section
                .addr_to_offset(addr)
                .filter(|&offset| offset % 4 == 0 && offset < section.data.len())
        })
        .collect::<Option<Vec<_>>>()?;
    cases.sort_unstable();
    cases.dedup();
    Some(cases)
}

/// Process a resolved branch target: mark as function start or branch target
/// and enqueue for discovery.
#[expect(clippy::too_many_arguments)]
fn process_branch_target(
    cs: &Capstone,
    insn: &capstone::Insn,
    target_offset: usize,
    section: &mut Section,
    visited: &HashSet<usize>,
    queue: &mut VecDeque<(usize, RegisterTracker)>,
    pointers: &DevicePointers,
    regs: &RegisterTracker,
    results: &mut DiscoveryResults,
) {
    if is_call_instruction(cs, insn) {
        section.mark_function_start(target_offset);
        if !visited.contains(&target_offset) {
            queue.push_back((target_offset, RegisterTracker::default()));
        }
    } else {
        section.mark_branch_target(target_offset);
        if !visited.contains(&target_offset) {
            queue.push_back((target_offset, regs.clone()));
        } else {
            let mut path_regs = regs.clone();
            process_visited_target(
                cs,
                section,
                target_offset,
                pointers,
                &mut path_regs,
                results,
            );
        }
    }
}

/// Discover code regions in a section by following control flow
///
/// This function walks through the section's code, following branches and jumps,
/// to identify all reachable code. It also tracks LUI state to detect address
/// construction patterns (lui + addiu/ori/load/store).
pub fn discover_code(
    cs: &Capstone,
    section: &mut Section,
    funcs: &Functions,
    pointers: &DevicePointers,
    jump_tables: &JumpTables,
) {
    if section.shdr.is_data() {
        return;
    }

    // Queue stores (offset, register state) pairs
    let mut queue: VecDeque<(usize, RegisterTracker)> = VecDeque::new();
    let mut visited: HashSet<usize> = HashSet::new();

    // Accumulated results from code discovery
    let mut results = DiscoveryResults::default();

    init_code_discovery_queue(section, funcs, &mut queue);

    while let Some((offset, mut regs)) = queue.pop_front() {
        if visited.contains(&offset) {
            // Offset already visited, but we may have lui state that needs to be paired
            // with instructions at this offset.
            process_visited_target(cs, section, offset, pointers, &mut regs, &mut results);
            continue;
        }

        let code_end = get_code_end(section, offset);

        let mut current_offset = offset;
        while current_offset < code_end {
            let code_slice = &section.data[current_offset..code_end];
            let addr = section.offset_to_addr(current_offset);

            let Ok(insns) = cs.disasm_count(code_slice, addr.into(), 1) else {
                break;
            };

            let Some(insn) = insns.first() else { break };

            if !visited.insert(current_offset) {
                break;
            }
            section.mark_code(current_offset);

            // Process instruction for lui state tracking
            process_insn(cs, insn, current_offset, pointers, &mut regs, &mut results);

            if is_branch(cs, insn) {
                // Record this as a branch instruction for CFG construction
                section.mark_branch_instruction(current_offset);

                // For "branch likely" instructions, the delay slot is only executed if the
                // branch is taken. Save the register state to restore for the fall-through path.
                let branch_likely = is_branch_likely(insn);
                let saved_regs = branch_likely.then(|| regs.clone());

                // Process delay slot first - it always executes before the branch is completed,
                // so the lui_state at the branch target should include the delay slot's effect
                let delay_slot_offset = current_offset + 4;
                if delay_slot_offset < section.data.len() {
                    section.mark_code(delay_slot_offset);
                    visited.insert(delay_slot_offset);
                    process_delay_slot(
                        cs,
                        section,
                        current_offset,
                        pointers,
                        &mut regs,
                        &mut results,
                    );
                }

                // Resolve target address: immediate target or indirect via known register
                let target_addr = get_branch_target(cs, insn).or_else(|| {
                    resolve_jr_target(
                        cs,
                        insn,
                        current_offset,
                        &regs.known_addrs,
                        section,
                        &mut results,
                    )
                });

                if let Some(target) = target_addr
                    && let Some(target_offset) = section.addr_to_offset(target)
                {
                    process_branch_target(
                        cs,
                        insn,
                        target_offset,
                        section,
                        &visited,
                        &mut queue,
                        pointers,
                        &regs,
                        &mut results,
                    );
                }

                // Follow every case of a switch statement
                if insn_is(insn, MipsInsn::MIPS_INS_JR)
                    && let Some(jump_table) = jump_tables.get(addr)
                    && let Some(cases) = read_jump_table(section, jump_table)
                {
                    for &case in &cases {
                        process_branch_target(
                            cs,
                            insn,
                            case,
                            section,
                            &visited,
                            &mut queue,
                            pointers,
                            &regs,
                            &mut results,
                        );
                    }
                    results.jump_table_targets.insert(current_offset, cases);
                }

                // For branch likely, restore the register state for the fall-through path
                // since the delay slot is not executed when the branch is not taken
                if let Some(saved) = saved_regs {
                    regs = saved;
                }

                if is_call_instruction(cs, insn) {
                    regs.clear_caller_saved();
                }

                if is_unconditional_branch(insn) {
                    // Mark function end if this is a jr instruction
                    if is_function_end(insn) {
                        let end_offset = current_offset + 8; // After delay slot
                        section.mark_function_end(end_offset);
                    }
                    break;
                }

                // For conditional branches, skip past the delay slot to continue fall-through
                current_offset += 8;
                continue;
            }

            current_offset += 4;
        }
    }

    // Store results in section
    section.discovery = results;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mips::create_capstone;
    use crate::shdr::{SECTION_TYPE_CODE, Shdr};

    const LUI_T0: u32 = 0x3c088105; // lui $t0, 0x8105
    const ADDIU_T0: u32 = 0x25081000; // addiu $t0, $t0, 0x1000
    const ADDU_T0_T1_T2: u32 = 0x012a4021; // addu $t0, $t1, $t2
    const ADDU_T0_T0_T2: u32 = 0x010a4021; // addu $t0, $t0, $t2
    const LW_V0_4_T0: u32 = 0x8d020004; // lw $v0, 4($t0)
    const BEQZL_V0_2: u32 = 0x50400002; // beqzl $v0, 2 instructions after the delay slot
    const JR_RA: u32 = 0x03e00008;
    const NOP: u32 = 0;

    const DEVICE: u32 = 0xb600_0000;
    const LUI_T0_VAR: u32 = 0x3c088106; // lui $t0, 0x8106
    const LW_T0_VAR: u32 = 0x8d080a88; // lw $t0, 0xa88($t0)
    const SW_8_T0: u32 = 0xad000008; // sw $zero, 8($t0)

    /// Discover `code` and return the known accesses, keyed by instruction index.
    fn known_accesses(code: &[u32]) -> Vec<(usize, (u32, i64))> {
        accesses_with_pointers(code, &DevicePointers::default())
    }

    /// The same, with a variable at 0x81060a88 that points to a device.
    fn device_accesses(code: &[u32]) -> Vec<(usize, (u32, i64))> {
        let pointers = DevicePointers {
            variables: [(0x8106_0a88, DEVICE)].into(),
            bases: [DEVICE].into(),
            ..Default::default()
        };
        accesses_with_pointers(code, &pointers)
    }

    fn accesses_with_pointers(code: &[u32], pointers: &DevicePointers) -> Vec<(usize, (u32, i64))> {
        let section = discover(code, pointers, &JumpTables::default());
        let mut accesses: Vec<_> = section
            .discovery
            .known_addr_accesses
            .iter()
            .map(|(&offset, &access)| ((offset - SHDR_SIZE) / 4, access))
            .collect();
        accesses.sort_unstable();
        accesses
    }

    /// Run code discovery on a section that contains `code`.
    fn discover(code: &[u32], pointers: &DevicePointers, jump_tables: &JumpTables) -> Section {
        let mut data = vec![0; SHDR_SIZE];
        data.extend(code.iter().flat_map(|insn| insn.to_be_bytes()));
        data.extend([0; 4]); // checksum
        let shdr = Shdr {
            magic: 0,
            section_len: data.len() as u32,
            name_len: 0,
            version_len: 0,
            section_type: SECTION_TYPE_CODE,
            name: String::new(),
            version: String::new(),
            checksum: 0,
            offset: 0,
        };
        let mut section = Section::new(shdr, data, 0xbfc0_0000);
        discover_code(
            &create_capstone().unwrap(),
            &mut section,
            &Functions::default(),
            pointers,
            jump_tables,
        );
        section
    }

    #[test]
    fn test_overwritten_register_has_no_known_address() {
        let code = [
            LUI_T0,
            ADDIU_T0,
            LW_V0_4_T0,
            ADDU_T0_T1_T2,
            LW_V0_4_T0,
            JR_RA,
            NOP,
        ];
        assert_eq!(known_accesses(&code), [(2, (0x8105_1000, 4))]);
    }

    #[test]
    fn test_indexed_register_has_no_known_address() {
        let code = [LUI_T0, ADDIU_T0, ADDU_T0_T0_T2, LW_V0_4_T0, JR_RA, NOP];
        assert_eq!(known_accesses(&code), []);
    }

    #[test]
    fn test_register_overwritten_by_other_address() {
        let code = [
            LUI_T0, ADDIU_T0, 0x3c098106, // lui $t1, 0x8106
            0x25280000, // addiu $t0, $t1, 0
            LW_V0_4_T0, JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), []);
    }

    #[test]
    fn test_branch_likely_delay_slot_does_not_affect_fall_through() {
        let code = [
            LUI_T0,
            ADDIU_T0,
            BEQZL_V0_2,
            ADDU_T0_T1_T2,
            LW_V0_4_T0,
            JR_RA,
            NOP,
        ];
        assert_eq!(known_accesses(&code), [(4, (0x8105_1000, 4))]);
    }

    #[test]
    fn test_known_address_across_branch_and_call() {
        // The access is reached through a branch, after a call that may overwrite $t0
        let code = [
            LUI_T0, ADDIU_T0, 0x10400003, // beqz $v0, to the load
            NOP, 0x0c000000, // jal
            NOP, LW_V0_4_T0, JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), [(6, (0x8105_1000, 4))]);

        let mut after_call = code;
        after_call[2] = NOP;
        assert_eq!(known_accesses(&after_call), []);
    }

    #[test]
    fn test_known_address_saved_on_stack() {
        let mut code = [
            LUI_T0, ADDIU_T0, 0xafa80010, // sw $t0, 0x10($sp)
            0x8fa40010, // lw $a0, 0x10($sp)
            0x8c820008, // lw $v0, 8($a0)
            JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), [(4, (0x8105_1000, 8))]);

        code[3] = 0x93a40010; // lbu $a0, 0x10($sp)
        assert_eq!(known_accesses(&code), []);
    }

    #[test]
    fn test_stack_slot_of_another_size() {
        // A load of the upper half of a saved doubleword
        let code = [
            LUI_T0, ADDIU_T0, 0xffa80010, // sd $t0, 0x10($sp)
            0x8fa40010, // lw $a0, 0x10($sp)
            0x8c820008, // lw $v0, 8($a0)
            JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), []);

        // A store that overlaps the saved word
        let code = [
            LUI_T0, ADDIU_T0, 0xafa80014, // sw $t0, 0x14($sp)
            0xffa00010, // sd $zero, 0x10($sp)
            0x8fa40014, // lw $a0, 0x14($sp)
            0x8c820008, // lw $v0, 8($a0)
            JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), []);
    }

    #[test]
    fn test_new_stack_pointer_has_no_saved_addresses() {
        let code = [
            LUI_T0, ADDIU_T0, 0xafa80010, // sw $t0, 0x10($sp)
            0x03c0e825, // move $sp, $fp
            0x8fa40010, // lw $a0, 0x10($sp)
            0x8c820008, // lw $v0, 8($a0)
            JR_RA, NOP,
        ];
        assert_eq!(known_accesses(&code), []);
    }

    #[test]
    fn test_device_pointer_from_variable() {
        let code = [LUI_T0_VAR, LW_T0_VAR, SW_8_T0, JR_RA, NOP];
        assert_eq!(device_accesses(&code), [(2, (DEVICE, 8))]);
    }

    #[test]
    fn test_device_pointer_with_high_offset() {
        let code = [
            LUI_T0_VAR, LW_T0_VAR, 0x3c090001, // lui $t1, 1
            0x01094821, // addu $t1, $t0, $t1
            0xad200004, // sw $zero, 4($t1)
            JR_RA, NOP,
        ];
        assert_eq!(device_accesses(&code), [(4, (DEVICE, 0x10004))]);
    }

    #[test]
    fn test_indexed_device_pointer_has_no_known_address() {
        let code = [
            LUI_T0_VAR, LW_T0_VAR, 0x010a4021, // addu $t0, $t0, $t2
            SW_8_T0, JR_RA, NOP,
        ];
        assert_eq!(device_accesses(&code), []);
    }

    #[test]
    fn test_partial_load_of_device_pointer() {
        let code = [
            LUI_T0_VAR, 0x91080a88, // lbu $t0, 0xa88($t0)
            SW_8_T0, JR_RA, NOP,
        ];
        assert_eq!(device_accesses(&code), []);
    }

    #[test]
    fn test_lui_replaces_high_offset() {
        let code = [
            LUI_T0_VAR, LW_T0_VAR, 0x3c090001, // lui $t1, 1
            0x01094821, // addu $t1, $t0, $t1
            0x3c098105, // lui $t1, 0x8105
            0xad200004, // sw $zero, 4($t1)
            JR_RA, NOP,
        ];
        assert_eq!(device_accesses(&code), []);
    }

    #[test]
    fn test_kseg1_address_replaces_high_offset() {
        let code = [
            LUI_T0_VAR, LW_T0_VAR, 0x3c090001, // lui $t1, 1
            0x01094821, // addu $t1, $t0, $t1
            0x3c0a8105, // lui $t2, 0x8105
            0x254a1000, // addiu $t2, $t2, 0x1000
            0x3c0ba000, // lui $t3, 0xa000
            0x016a4825, // or $t1, $t3, $t2
            0xad200004, // sw $zero, 4($t1)
            JR_RA, NOP,
        ];
        assert_eq!(device_accesses(&code), [(8, (0x8105_1000, 4))]);
    }

    const CODE_ADDR: u32 = 0xbfc0_0000 + SHDR_SIZE as u32;

    /// Discover a switch statement with a table of the given entries.
    fn discover_switch(table: [u32; 3], entries: usize) -> Section {
        let code = [
            0x01000008, // jr $t0
            NOP, JR_RA, // first case
            NOP, JR_RA, // second case
            NOP, table[0], table[1], table[2],
        ];
        let mut jump_tables = JumpTables::default();
        let table = CODE_ADDR + 24;
        jump_tables.insert(CODE_ADDR, JumpTable { table, entries });
        discover(&code, &DevicePointers::default(), &jump_tables)
    }

    #[test]
    fn test_jump_table_cases_are_branch_targets() {
        let section = discover_switch([CODE_ADDR + 16, CODE_ADDR + 8, CODE_ADDR + 16], 3);
        let cases = vec![SHDR_SIZE + 8, SHDR_SIZE + 16];
        for case in &cases {
            assert!(section.control_flow.branch_targets.contains(case));
            assert!(!section.control_flow.function_starts.contains(case));
        }
        assert_eq!(
            section.discovery.jump_table_targets,
            [(SHDR_SIZE, cases)].into()
        );
    }

    #[test]
    fn test_invalid_jump_table_is_not_used() {
        // A case outside the section, a misaligned one, and a table that is too long
        for (case, entries) in [(0x8000_0000, 3), (CODE_ADDR + 10, 3), (CODE_ADDR + 8, 100)] {
            let section = discover_switch([CODE_ADDR + 8, CODE_ADDR + 16, case], entries);
            assert!(section.discovery.jump_table_targets.is_empty());
        }
    }
}
