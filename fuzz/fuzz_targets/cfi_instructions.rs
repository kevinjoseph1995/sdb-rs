#![no_main]

//! Fuzzes the CFI interpreter that stack unwinding runs: the bytecode in a
//! CIE and an FDE that builds one row of the unwind table.
//!
//! `cfi_eh_frame` reaches the same code through a whole ELF file, but only
//! while the mutated file still holds a parseable index, CIE and FDE. Here
//! the input is the instruction stream itself plus the CIE fields that scale
//! it, wrapped in the smallest ELF the unwinder will load, so every mutation
//! lands on the interpreter. The instructions go in a real `.eh_frame`,
//! because `DW_CFA_set_loc` resolves a pointer against that section.

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;

/// The encoding the CIE announces for its FDE's addresses and for
/// `DW_CFA_set_loc`. `Absptr` is the DWARF default, `PcRelSdata4` what gcc
/// and clang emit.
#[derive(Arbitrary, Debug)]
enum PointerEncoding {
    Absptr,
    PcRelSdata4,
}

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    /// Scales every `DW_CFA_advance_loc*` delta.
    code_alignment_factor: u64,
    /// Scales the offset of the factored rules, such as `DW_CFA_offset`.
    data_alignment_factor: i64,
    encoding: PointerEncoding,
    /// The CIE's initial instructions: the defaults every row starts from.
    initial_instructions: &'a [u8],
    /// The FDE's instructions, run row by row up to the address unwound.
    instructions: &'a [u8],
}

// Addresses for the sections the unwinder resolves pointers against.
const TEXT_ADDRESS: u64 = 0x1000;
const GOT_PLT_ADDRESS: u64 = 0x2000;
const EH_FRAME_ADDRESS: u64 = 0x3000;
const EH_FRAME_HDR_ADDRESS: u64 = 0x4000;
/// The one function the FDE covers, at the start of `.text`.
const FUNCTION_ADDRESS: u64 = TEXT_ADDRESS;
const FUNCTION_SIZE: u64 = 0x100;

fn uleb128(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            return out.push(byte);
        }
        out.push(byte | 0x80);
    }
}

fn sleb128(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value as u8) & 0x7f;
        value >>= 7;
        let sign_set = byte & 0x40 != 0;
        if (value == 0 && !sign_set) || (value == -1 && sign_set) {
            return out.push(byte);
        }
        out.push(byte | 0x80);
    }
}

/// Appends an address field. `field_address` is the address the field itself
/// will have, which a pc-relative encoding is measured from; pass 0 for a
/// value that is a length rather than an address.
fn push_pointer(out: &mut Vec<u8>, encoding: &PointerEncoding, field_address: u64, value: u64) {
    match encoding {
        PointerEncoding::Absptr => out.extend_from_slice(&value.to_le_bytes()),
        PointerEncoding::PcRelSdata4 => {
            let delta = value.wrapping_sub(field_address) as i64 as i32;
            out.extend_from_slice(&delta.to_le_bytes());
        }
    }
}

/// Builds `.eh_frame`: one CIE, one FDE covering the function, terminator.
/// Returns the section and the FDE's offset within it.
fn build_eh_frame(input: &Input) -> (Vec<u8>, usize) {
    // Everything after the record's length field.
    let mut cie = Vec::new();
    // Zero marks a CIE, where an FDE holds its CIE pointer.
    cie.extend_from_slice(&0u32.to_le_bytes());
    // Version 1, then "zR": the augmentation data carries the encoding.
    cie.push(1);
    cie.extend_from_slice(b"zR\0");
    uleb128(&mut cie, input.code_alignment_factor);
    sleb128(&mut cie, input.data_alignment_factor);
    // The return address column. The unwinder requires rip, DWARF 16.
    cie.push(16);
    // One byte of augmentation data follows.
    uleb128(&mut cie, 1);
    cie.push(match input.encoding {
        PointerEncoding::Absptr => 0x00,
        // DW_EH_PE_pcrel | DW_EH_PE_sdata4
        PointerEncoding::PcRelSdata4 => 0x1b,
    });
    cie.extend_from_slice(input.initial_instructions);

    let mut section = Vec::new();
    section.extend_from_slice(&(cie.len() as u32).to_le_bytes());
    section.extend_from_slice(&cie);

    let fde_offset = section.len();
    let mut fde = Vec::new();
    // The CIE pointer counts back from its own position, which follows the
    // length field, to the CIE at the start of the section.
    fde.extend_from_slice(&((fde_offset + 4) as u32).to_le_bytes());
    push_pointer(
        &mut fde,
        &input.encoding,
        // Where the field being written lands: past the length and pointer.
        EH_FRAME_ADDRESS + fde_offset as u64 + 8,
        FUNCTION_ADDRESS,
    );
    push_pointer(&mut fde, &input.encoding, 0, FUNCTION_SIZE);
    // The CIE has an augmentation string, so the FDE carries augmentation
    // data. There is none to carry.
    uleb128(&mut fde, 0);
    fde.extend_from_slice(input.instructions);

    section.extend_from_slice(&(fde.len() as u32).to_le_bytes());
    section.extend_from_slice(&fde);
    // A zero length ends the section.
    section.extend_from_slice(&0u32.to_le_bytes());
    (section, fde_offset)
}

/// Builds `.eh_frame_hdr`: the index from function address to FDE, holding
/// the one row for the one FDE.
fn build_eh_frame_hdr(fde_offset: usize) -> Vec<u8> {
    let mut hdr = vec![
        // The only defined version.
        1, // DW_EH_PE_udata4 for the .eh_frame pointer and the FDE count.
        0x03, 0x03,
        // DW_EH_PE_datarel | DW_EH_PE_sdata4 for the table: each value is an
        // offset from the start of this section.
        0x3b,
    ];
    hdr.extend_from_slice(&(EH_FRAME_ADDRESS as u32).to_le_bytes());
    hdr.extend_from_slice(&1u32.to_le_bytes());
    let row = |address: u64| address.wrapping_sub(EH_FRAME_HDR_ADDRESS) as i64 as i32;
    hdr.extend_from_slice(&row(FUNCTION_ADDRESS).to_le_bytes());
    hdr.extend_from_slice(&row(EH_FRAME_ADDRESS + fde_offset as u64).to_le_bytes());
    hdr
}

/// Wraps the two CFI sections in an ELF64 executable with just enough of a
/// section table for `Elf::new` to load it. `.text` and `.got.plt` are there
/// for their addresses alone, so they have no contents.
fn build_elf(eh_frame: &[u8], eh_frame_hdr: &[u8]) -> Vec<u8> {
    const HEADER_SIZE: u64 = 64;
    const PROGBITS: u32 = 1;
    const STRTAB: u32 = 3;

    let mut names = vec![0u8];
    let mut name = |text: &str| {
        let offset = names.len() as u32;
        names.extend_from_slice(text.as_bytes());
        names.push(0);
        offset
    };
    let (shstrtab, eh_frame_name) = (name(".shstrtab"), name(".eh_frame"));
    let eh_frame_hdr_name = name(".eh_frame_hdr");
    let (text, got_plt) = (name(".text"), name(".got.plt"));

    let names_offset = HEADER_SIZE;
    let eh_frame_offset = names_offset + names.len() as u64;
    let eh_frame_hdr_offset = eh_frame_offset + eh_frame.len() as u64;
    let section_headers_offset = eh_frame_hdr_offset + eh_frame_hdr.len() as u64;

    let mut out = Vec::new();
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F']);
    // 64-bit, little-endian, version 1, System V ABI, then padding.
    out.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    // e_type ET_EXEC, e_machine EM_X86_64, e_version
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&62u16.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    // e_entry, e_phoff, e_shoff, e_flags
    out.extend_from_slice(&FUNCTION_ADDRESS.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&section_headers_offset.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    // e_ehsize, e_phentsize, e_phnum
    out.extend_from_slice(&(HEADER_SIZE as u16).to_le_bytes());
    out.extend_from_slice(&56u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    // e_shentsize, e_shnum, e_shstrndx: the string table is section 1.
    out.extend_from_slice(&64u16.to_le_bytes());
    out.extend_from_slice(&6u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    debug_assert_eq!(out.len() as u64, HEADER_SIZE);

    out.extend_from_slice(&names);
    out.extend_from_slice(eh_frame);
    out.extend_from_slice(eh_frame_hdr);

    // (sh_name, sh_type, sh_addr, sh_offset, sh_size), the null section first.
    let headers = [
        (0, 0, 0, 0, 0),
        (shstrtab, STRTAB, 0, names_offset, names.len() as u64),
        (
            eh_frame_name,
            PROGBITS,
            EH_FRAME_ADDRESS,
            eh_frame_offset,
            eh_frame.len() as u64,
        ),
        (
            eh_frame_hdr_name,
            PROGBITS,
            EH_FRAME_HDR_ADDRESS,
            eh_frame_hdr_offset,
            eh_frame_hdr.len() as u64,
        ),
        (text, PROGBITS, TEXT_ADDRESS, 0, 0),
        (got_plt, PROGBITS, GOT_PLT_ADDRESS, 0, 0),
    ];
    for (name, section_type, address, offset, size) in headers {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&section_type.to_le_bytes());
        // sh_flags, then sh_addr, sh_offset, sh_size
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&address.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        // sh_link and sh_info, then sh_addralign and sh_entsize
        out.extend_from_slice(&[0u8; 8]);
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
    }
    out
}

// `Elf::new` mmaps a path, so the ELF goes through a file. /dev/shm keeps it
// in memory; the pid keeps parallel fuzz jobs apart.
fn scratch_path() -> PathBuf {
    PathBuf::from(format!(
        "/dev/shm/sdb_fuzz_cfi_instr_{}",
        std::process::id()
    ))
}

fuzz_target!(|input: Input| {
    let (eh_frame, fde_offset) = build_eh_frame(&input);
    let elf = build_elf(&eh_frame, &build_eh_frame_hdr(fde_offset));
    let path = scratch_path();
    if std::fs::write(&path, &elf).is_err() {
        return;
    }
    let _ = libsdb::dwarf::fuzz_api::walk_cfi(&path);
});
