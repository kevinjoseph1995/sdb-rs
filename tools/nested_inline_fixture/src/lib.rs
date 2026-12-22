//! A program with nested inlined calls: `scratch_ears` is inlined into
//! `pet_cat`, which is inlined into `find_happiness`. Both inlined functions
//! begin at the same address. In `step_test_fixture`, `pet_cat` is a real call.
//!
//! `main.cpp` is `test/targets/step.cpp` from the `sdb` repository of
//! "Building a Debugger", unmodified.

/// Absolute path to the compiled C++ fixture executable.
///
/// The path is baked in at build time by `build.rs` via `NESTED_INLINE_FIXTURE_BIN`.
pub fn fixture_path() -> &'static str {
    env!("NESTED_INLINE_FIXTURE_BIN")
}
