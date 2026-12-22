#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::PathBuf;

// Drives the stack unwinder over a whole ELF file: the `.eh_frame_hdr` index,
// every CIE and FDE in `.eh_frame`, and the CFI interpreter. Seed the corpus
// with real binaries (`fuzz/seed.sh`); reaching the interpreter needs a
// section that parses. `cfi_instructions` builds the section itself instead.
//
// Same file-backed approach as elf_parse, because `Elf::new` mmaps a path.
fn scratch_path() -> PathBuf {
    PathBuf::from(format!("/dev/shm/sdb_fuzz_cfi_{}", std::process::id()))
}

fuzz_target!(|data: &[u8]| {
    let path = scratch_path();
    if std::fs::write(&path, data).is_err() {
        return;
    }
    let _ = libsdb::dwarf::fuzz_api::walk_cfi(&path);
});
