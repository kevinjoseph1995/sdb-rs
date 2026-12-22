/////////////////////////////////////////
use std::{ffi::CString, path::PathBuf};
/////////////////////////////////////////
use nix::sys::{signal::Signal, wait::WaitStatus};
/////////////////////////////////////////
use libsdb::{
    address::FileAddress, address::VirtAddress, language::SourceLanguage, target::Target,
};
/////////////////////////////////////////

// These tests drive `Target::step_in` / `step_over` / `step_out` against the
// `dwarf_fixture` binary (see `tools/dwarf_fixture`), which is compiled at
// `-O0` with DWARF line info, so calls stay real calls (nothing inlined) and
// every source line maps predictably to machine instructions.
//
// `entry_b` calls `sum_b` exactly once at the top level; `sum_b` then
// recurses over a 3-node linked list. That shape is what makes it a good
// fixture for stepping: a step-over of the `sum_b` call must skip the entire
// recursive call tree, not just one frame.

fn launch_fixture() -> Target {
    let path = PathBuf::from(dwarf_fixture::fixture_path());
    Target::launch(&path, None, true, None).expect("Failed to launch dwarf_fixture target")
}

fn function_range(target: &Target, name: &str) -> (VirtAddress, VirtAddress) {
    let dwarf = target
        .state
        .dwarf
        .as_ref()
        .expect("fixture binary should carry DWARF info");
    let func = dwarf
        .find_functions(name)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("function `{name}` not found in fixture binary"));
    let low = func
        .low_pc()
        .expect("missing low_pc")
        .to_virt_address()
        .expect("low_pc not mapped into the running process");
    let high = func
        .high_pc()
        .expect("missing high_pc")
        .to_virt_address()
        .expect("high_pc not mapped into the running process");
    (low, high)
}

fn range_contains(range: (VirtAddress, VirtAddress), addr: VirtAddress) -> bool {
    addr >= range.0 && addr < range.1
}

/// Runs the process to `entry_b`'s first instruction via a temporary
/// breakpoint, asserting the stop looks like a normal breakpoint hit.
fn run_to_entry_b(target: &mut Target, entry_b_low_pc: VirtAddress) {
    let reason = target
        .process
        .run_until_address(entry_b_low_pc)
        .expect("failed to run to entry_b");
    assert!(matches!(
        reason.wait_status,
        WaitStatus::Stopped(_, Signal::SIGTRAP)
    ));
}

/// Calls `step_in` until the PC lands inside `range`, returning that PC.
fn step_in_until_in_range(target: &mut Target, range: (VirtAddress, VirtAddress)) -> VirtAddress {
    for steps_taken in 0.. {
        assert!(steps_taken < 200, "step_in never reached the target range");
        let reason = target.step_in().expect("step_in failed");
        assert!(
            reason.is_step(),
            "step_in stopped for an unexpected reason: {:?}",
            reason.wait_status
        );
        let pc = target.process.get_pc().expect("failed to get pc");
        if range_contains(range, pc) {
            return pc;
        }
    }
    unreachable!()
}

#[test]
fn test_step_over_does_not_descend_into_callee() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");
    let sum_b_range = function_range(&target, "sum_b");
    run_to_entry_b(&mut target, entry_b_range.0);
    // Move past entry_b's prologue first: a real function breakpoint (as
    // opposed to the raw low_pc used above) never lands exactly on it, and
    // stepping over from the bare low_pc is an untested edge case upstream
    // doesn't guard against either.
    target.step_in().expect("step_in past the prologue failed");

    // Step line-by-line through entry_b until it returns. At no point should
    // the PC land inside sum_b's address range, even though entry_b's one
    // call to sum_b recurses three levels deep.
    for steps_taken in 0.. {
        assert!(
            steps_taken < 200,
            "step_over did not leave entry_b within a reasonable number of steps"
        );
        let reason = target.step_over().expect("step_over failed");
        assert!(
            reason.is_step(),
            "step_over stopped for an unexpected reason: {:?}",
            reason.wait_status
        );
        let pc = target.process.get_pc().expect("failed to get pc");
        assert!(
            !range_contains(sum_b_range, pc),
            "step_over landed inside sum_b at {pc}"
        );
        if !range_contains(entry_b_range, pc) {
            break;
        }
    }
}

#[test]
fn test_step_in_enters_callee_past_prologue() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");
    let sum_b_range = function_range(&target, "sum_b");
    run_to_entry_b(&mut target, entry_b_range.0);

    let pc = step_in_until_in_range(&mut target, sum_b_range);

    // step_in skips the prologue when it lands on a function's first
    // instruction, so we should be past sum_b's low_pc, not sitting on it.
    assert_ne!(
        pc, sum_b_range.0,
        "step_in should have skipped sum_b's prologue"
    );
}

#[test]
fn test_step_out_returns_to_caller() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");
    let sum_b_range = function_range(&target, "sum_b");
    run_to_entry_b(&mut target, entry_b_range.0);

    // Step into sum_b's outermost invocation before testing step_out from
    // inside it.
    step_in_until_in_range(&mut target, sum_b_range);

    let reason = target.step_out().expect("step_out failed");
    assert!(
        reason.is_step(),
        "step_out stopped for an unexpected reason: {:?}",
        reason.wait_status
    );
    let pc = target.process.get_pc().expect("failed to get pc");
    assert!(
        !range_contains(sum_b_range, pc),
        "step_out should have left sum_b, landed at {pc}"
    );
    assert!(
        range_contains(entry_b_range, pc),
        "step_out should have returned into entry_b, landed at {pc}"
    );
}

// --- Target::set_function_breakpoint ------------------------------------------
//
// These tests drive `Target::set_function_breakpoint` end to end: they resume
// the real inferior and check it actually traps where the breakpoint claims
// to live, rather than just inspecting the `Breakpoint`/`BreakpointSite`
// bookkeeping. Expected addresses/ranges are derived independently (straight
// from DWARF low_pc/high_pc, or from the raw ELF symbol table), never by
// re-running the same line-table-walking logic `set_function_breakpoint`
// itself uses to pick a site address.

/// Resumes the process and waits for its next stop, asserting that stop was a
/// real breakpoint trap (`SIGTRAP`), and returns the PC it landed on.
fn expect_breakpoint_hit(target: &mut Target) -> VirtAddress {
    target
        .process
        .resume_process()
        .expect("failed to resume process");
    let reason = target
        .process
        .wait_on_signal(None)
        .expect("failed to wait for process");
    assert!(
        matches!(reason.wait_status, WaitStatus::Stopped(_, Signal::SIGTRAP)),
        "expected the process to stop on a breakpoint, got {:?}",
        reason.wait_status
    );
    target.process.get_pc().expect("failed to get pc")
}

#[test]
fn function_breakpoint_stops_past_the_prologue() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");

    let (id, prologue_skipped) = target
        .set_function_breakpoint("entry_b")
        .expect("set_function_breakpoint should find entry_b via DWARF");
    assert!(
        prologue_skipped,
        "DWARF is present, so the prologue should be reported as skipped"
    );

    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(
        addresses.len(),
        1,
        "entry_b has exactly one definition, so the function breakpoint should plant exactly one site, got {addresses:?}"
    );
    let planted = addresses[0];
    assert!(
        range_contains(entry_b_range, planted),
        "breakpoint at {planted} lands outside entry_b's own address range {entry_b_range:?}"
    );
    assert_ne!(
        planted, entry_b_range.0,
        "function breakpoint should skip the prologue, not land on entry_b's very first instruction"
    );

    let pc = expect_breakpoint_hit(&mut target);
    assert_eq!(
        pc, planted,
        "process should have stopped exactly at the address the function breakpoint planted"
    );
    assert!(
        target
            .is_breakpoint_enabled(id)
            .expect("breakpoint should exist"),
        "a freshly-set breakpoint should be enabled by default"
    );
}

#[test]
fn function_breakpoint_fires_once_per_recursive_call_then_lets_the_process_finish() {
    let mut target = launch_fixture();
    let sum_b_range = function_range(&target, "sum_b");

    let (id, _) = target
        .set_function_breakpoint("sum_b")
        .expect("set_function_breakpoint should find sum_b via DWARF");
    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(addresses.len(), 1, "got {addresses:?}");
    let planted = addresses[0];

    // entry_b builds a 3-node list and calls `sum_b(&head)`; sum_b recurses
    // once per node (head, mid, tail) and once more on the NULL base case at
    // the end of the list, so the breakpoint should fire exactly 4 times.
    for call_number in 1..=4 {
        let pc = expect_breakpoint_hit(&mut target);
        assert_eq!(
            pc, planted,
            "call #{call_number}: breakpoint hit at an unexpected address"
        );
        assert!(
            range_contains(sum_b_range, pc),
            "call #{call_number}: PC {pc} is outside sum_b's address range {sum_b_range:?}"
        );
    }

    // Nothing else in the program should stop the process now, so it should
    // simply run to completion. If sum_b's recursion depth were miscounted
    // (e.g. the breakpoint missed the NULL base case, or fired an extra
    // time), this would instead hit the breakpoint a 5th time or hang.
    target
        .process
        .resume_process()
        .expect("failed to resume process");
    let reason = target
        .process
        .wait_on_signal(None)
        .expect("failed to wait for process");
    assert!(
        matches!(reason.wait_status, WaitStatus::Exited(_, _)),
        "expected the process to run to completion after the 4th sum_b call, got {:?}",
        reason.wait_status
    );
}

#[test]
fn function_breakpoint_falls_back_to_elf_symbol_table_without_dwarf() {
    let path = PathBuf::from(no_debug_fixture::no_debug_fixture_path());
    let mut target =
        Target::launch(&path, None, true, None).expect("failed to launch no_debug fixture");
    assert!(
        target.state.dwarf.is_none(),
        "no_debug fixture should carry no DWARF info"
    );

    // Ground truth for where `add` should land, read straight out of the ELF
    // symbol table rather than through anything `set_function_breakpoint`
    // itself uses to compute the address.
    let add_name = CString::new("add").unwrap();
    let add_symbol = target
        .state
        .elf
        .get_symbols_with_name(&add_name)
        .into_iter()
        .next()
        .expect("no_debug fixture's .symtab should still contain `add`");
    let expected_address = FileAddress::new(&target.state.elf, add_symbol.st_value as usize)
        .to_virt_address()
        .expect("`add`'s file address should map into the running process");

    let (id, prologue_skipped) = target
        .set_function_breakpoint("add")
        .expect("set_function_breakpoint should fall back to the ELF symbol table without DWARF");
    assert!(
        !prologue_skipped,
        "without DWARF there's no prologue to skip, so this should be reported as not skipped"
    );
    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(addresses.len(), 1, "got {addresses:?}");
    assert_eq!(
        addresses[0], expected_address,
        "without DWARF there is no prologue to skip, so the breakpoint should land exactly on the symbol's address"
    );

    let pc = expect_breakpoint_hit(&mut target);
    assert_eq!(pc, expected_address);
}

#[test]
fn function_breakpoint_on_unknown_name_does_not_silently_succeed() {
    let mut target = launch_fixture();

    let result = target.set_function_breakpoint("this_function_does_not_exist_anywhere");

    // Every other by-name/by-id lookup on `Target` (remove/enable/disable/
    // breakpoint_addresses/is_breakpoint_enabled) fails loudly when the thing
    // it was asked for doesn't exist. A function name matching neither DWARF
    // nor the ELF symbol table should follow the same contract rather than
    // quietly registering a breakpoint that can never fire.
    assert!(
        result.is_err(),
        "setting a breakpoint on a nonexistent function should return an error, got {result:?}"
    );
}

#[test]
fn duplicate_function_breakpoints_on_the_same_function_are_independently_functional() {
    let mut target = launch_fixture();

    let (id1, _) = target
        .set_function_breakpoint("entry_a")
        .expect("first set_function_breakpoint failed");
    let (id2, _) = target
        .set_function_breakpoint("entry_a")
        .expect("second set_function_breakpoint failed");
    assert_ne!(id1, id2, "each call should mint a distinct breakpoint ID");

    let addresses2 = target
        .breakpoint_addresses(id2)
        .expect("second breakpoint should be registered");
    assert!(
        !addresses2.is_empty(),
        "a second function breakpoint set on the same function ended up with no backing \
         breakpoint site at all, so it can never fire, be queried, or be removed independently \
         of the first one"
    );

    // Disabling the first breakpoint on entry_a should not silently disable
    // the second, independently-requested breakpoint at the same address.
    target
        .disable_breakpoint(id1)
        .expect("failed to disable id1");
    assert!(
        target.is_breakpoint_enabled(id2).expect("id2 should exist"),
        "id2 should still report itself enabled after only id1 was disabled"
    );

    let pc = expect_breakpoint_hit(&mut target);
    assert_eq!(
        pc, addresses2[0],
        "id2's breakpoint on entry_a should still fire even though id1 (at the same address) was disabled"
    );
}

#[test]
fn function_breakpoint_error_suggests_close_matches_on_typo() {
    let mut target = launch_fixture();

    let err = target
        .set_function_breakpoint("entri_a") // typo for `entry_a`
        .expect_err("typo'd function name should still fail to resolve");

    let message = err.to_string();
    assert!(
        message.contains("entry_a"),
        "expected a suggestion mentioning `entry_a` in the error, got: {message}"
    );
}

#[test]
fn function_breakpoint_error_has_no_suggestions_for_nonsense_name() {
    let mut target = launch_fixture();

    let err = target
        .set_function_breakpoint("this_function_does_not_exist_anywhere")
        .expect_err("nonexistent function name should fail to resolve");

    let message = err.to_string();
    assert!(
        !message.contains("Did you mean"),
        "a name with no plausible match shouldn't suggest anything, got: {message}"
    );
}

#[test]
fn all_function_names_includes_dwarf_indexed_functions() {
    let target = launch_fixture();

    let names = target.all_function_names();

    for expected in ["entry_a", "compute_a", "add_a", "entry_b", "sum_b"] {
        assert!(
            names.iter().any(|n| n == expected),
            "expected `{expected}` in all_function_names(), got {names:?}"
        );
    }
}

// --- Target::set_line_breakpoint ------------------------------------------
//
// Mirrors the `set_function_breakpoint` tests above: drive the real inferior
// and check it actually traps where the breakpoint claims to live. Expected
// ranges come from `function_range` (straight DWARF low_pc/high_pc), never
// from `set_line_breakpoint` itself.
//
// `lib_b.c` (see `tools/dwarf_fixture/src/lib_b.c`):
//   35: static long sum_b(struct node_b *n) {
//   36:     if (!n) return 0;
//   37:     return (long)n->value + sum_b(n->next);
//   38: }
//   40: long entry_b(void) {
//   ...
//   46:     return sink_b;
//   47: }
//
// At -O0, gcc emits more than one line-table row for some of these lines
// (e.g. lines 36/37/45 get split across several statement boundaries that
// all still carry that line number), which would make an exact hit count
// dependent on the compiler's statement-splitting rather than the program's
// control flow. Lines 38 (sum_b's shared epilogue) and 46 (a single plain
// statement) each map to exactly one row, so the tests below stick to those
// where an exact count matters.

#[test]
fn line_breakpoint_on_function_declaration_line_skips_the_prologue() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");

    let id = target
        .set_line_breakpoint(&PathBuf::from("lib_b.c"), 40)
        .expect("set_line_breakpoint should find entry_b's declaration line via DWARF");

    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(
        addresses.len(),
        1,
        "entry_b's declaration line has a single line-table row, got {addresses:?}"
    );
    let planted = addresses[0];
    assert!(
        range_contains(entry_b_range, planted),
        "breakpoint at {planted} lands outside entry_b's own address range {entry_b_range:?}"
    );
    assert_ne!(
        planted, entry_b_range.0,
        "a line breakpoint on a function's entry line should skip the prologue, not land on \
         its very first instruction"
    );

    let pc = expect_breakpoint_hit(&mut target);
    assert_eq!(
        pc, planted,
        "process should have stopped exactly at the address the line breakpoint planted"
    );
}

#[test]
fn line_breakpoint_on_ordinary_line_fires_once() {
    let mut target = launch_fixture();
    let entry_b_range = function_range(&target, "entry_b");

    // Line 46 (`return sink_b;`) is a single plain statement, well past the
    // prologue: no function starts here, and it maps to exactly one
    // line-table row, so the site should sit exactly on it without any
    // prologue-skip adjustment.
    let id = target
        .set_line_breakpoint(&PathBuf::from("lib_b.c"), 46)
        .expect("set_line_breakpoint should find line 46 via DWARF");

    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(addresses.len(), 1, "got {addresses:?}");
    let planted = addresses[0];
    assert!(
        range_contains(entry_b_range, planted),
        "breakpoint at {planted} lands outside entry_b's own address range {entry_b_range:?}"
    );

    let pc = expect_breakpoint_hit(&mut target);
    assert_eq!(pc, planted);

    // entry_b is only called once at the top level, so this line should
    // only ever be hit once; the process should then run to completion.
    target
        .process
        .resume_process()
        .expect("failed to resume process");
    let reason = target
        .process
        .wait_on_signal(None)
        .expect("failed to wait for process");
    assert!(
        matches!(reason.wait_status, WaitStatus::Exited(_, _)),
        "expected the process to run to completion after the single hit on line 46, got {:?}",
        reason.wait_status
    );
}

#[test]
fn line_breakpoint_inside_recursive_function_fires_once_per_call() {
    let mut target = launch_fixture();
    let sum_b_range = function_range(&target, "sum_b");

    // Line 38 is sum_b's closing brace: at -O0 both the base-case `return 0;`
    // and the recursive-case return converge on this single shared epilogue
    // row, so — mirroring `function_breakpoint_fires_once_per_recursive_call`
    // above — it's hit exactly once per invocation: 4 times (head, mid,
    // tail, and the final NULL base case).
    let id = target
        .set_line_breakpoint(&PathBuf::from("lib_b.c"), 38)
        .expect("set_line_breakpoint should find line 38 via DWARF");

    let addresses = target
        .breakpoint_addresses(id)
        .expect("breakpoint should be registered");
    assert_eq!(addresses.len(), 1, "got {addresses:?}");
    let planted = addresses[0];
    assert!(range_contains(sum_b_range, planted));

    for call_number in 1..=4 {
        let pc = expect_breakpoint_hit(&mut target);
        assert_eq!(
            pc, planted,
            "call #{call_number}: breakpoint hit at an unexpected address"
        );
    }

    target
        .process
        .resume_process()
        .expect("failed to resume process");
    let reason = target
        .process
        .wait_on_signal(None)
        .expect("failed to wait for process");
    assert!(
        matches!(reason.wait_status, WaitStatus::Exited(_, _)),
        "expected the process to run to completion after the 4th call, got {:?}",
        reason.wait_status
    );
}

#[test]
fn line_breakpoint_on_unknown_location_does_not_silently_succeed() {
    let mut target = launch_fixture();

    let result = target.set_line_breakpoint(&PathBuf::from("lib_b.c"), 99999);

    assert!(
        result.is_err(),
        "setting a breakpoint on a nonexistent line should return an error, got {result:?}"
    );
}

#[test]
fn line_breakpoint_description_reports_path_and_line() {
    let mut target = launch_fixture();

    let id = target
        .set_line_breakpoint(&PathBuf::from("lib_b.c"), 45)
        .expect("set_line_breakpoint should find line 45 via DWARF");

    let bp = target
        .find_breakpoint(id)
        .expect("breakpoint should be registered");
    let description = bp.description();
    assert!(
        description.contains("lib_b.c") && description.contains("45"),
        "expected description to mention the file and line, got: {description}"
    );
}

// --- Target::language_at / function_signature_at ---------------------------------

#[test]
fn language_at_reports_c_for_the_c_fixture() {
    let target = launch_fixture();
    let (low, _) = function_range(&target, "entry_b");
    assert_eq!(target.language_at(low), Some(SourceLanguage::C));
}

#[test]
fn function_signature_demangles_rust_symbols_without_the_hash() {
    let path = PathBuf::from(
        test_binary::build_test_binary("hello_sdb", &PathBuf::from_iter(["..", "tools"]))
            .expect("failed to build hello_sdb"),
    );
    let target = Target::launch(&path, None, true, None).expect("failed to launch hello_sdb");
    let (low, _) = function_range(&target, "main");
    assert_eq!(target.language_at(low), Some(SourceLanguage::Rust));
    assert_eq!(
        target.function_signature_at(low).as_deref(),
        Some("hello_sdb::main")
    );
}

#[test]
fn function_name_at_address_reads_the_name_out_of_dwarf() {
    let target = launch_fixture();
    let (low, high) = function_range(&target, "entry_b");
    assert_eq!(
        target.function_name_at_address(low).as_deref(),
        Some("entry_b")
    );
    // Any address in the body, not just the entry, names the same function.
    let middle = VirtAddress::new((low.get() + high.get()) / 2);
    assert_eq!(
        target.function_name_at_address(middle).as_deref(),
        Some("entry_b")
    );
}

#[test]
fn function_name_at_address_falls_back_to_the_elf_symbol_table_without_dwarf() {
    let path = PathBuf::from(no_debug_fixture::no_debug_fixture_path());
    let target =
        Target::launch(&path, None, true, None).expect("failed to launch no_debug fixture");
    assert!(
        target.state.dwarf.is_none(),
        "no_debug fixture should carry no DWARF info"
    );

    let add_name = CString::new("add").unwrap();
    let add_symbol = target
        .state
        .elf
        .get_symbols_with_name(&add_name)
        .into_iter()
        .next()
        .expect("no_debug fixture's .symtab should still contain `add`");
    let add_address = FileAddress::new(&target.state.elf, add_symbol.st_value as usize)
        .to_virt_address()
        .expect("`add`'s file address should map into the running process");

    assert_eq!(
        target.function_name_at_address(add_address).as_deref(),
        Some("add")
    );
}

#[test]
fn function_name_at_address_is_none_outside_the_executable() {
    let target = launch_fixture();
    // Address 0 is in no ELF section, so it is in no function either.
    assert_eq!(target.function_name_at_address(VirtAddress::new(0)), None);
}

/// Launches the stepping fixture and runs to the entry of `function`.
fn launch_step_fixture_at(function: &str) -> Target {
    launch_at(step_test_fixture::fixture_path(), function)
}

/// Launches the executable at `path` and runs to the entry of `function`.
fn launch_at(path: &str, function: &str) -> Target {
    let path = PathBuf::from(path);
    let mut target = Target::launch(&path, None, true, None).expect("failed to launch");
    target
        .set_function_breakpoint(function)
        .expect("failed to set breakpoint");
    target.process.resume_process().expect("failed to resume");
    target.process.wait_on_signal(None).expect("failed to wait");
    target
}

/// The name a backtrace shows for each visible frame: the concrete function
/// containing the frame's report address, plus the inlined function's own name
/// for an inlined frame. This is what `print_backtrace` in the `sdb` binary
/// prints, so these two tests pin down the content of a backtrace.
fn frame_names(target: &Target) -> Vec<(String, Option<String>)> {
    target
        .state
        .stack
        .frames()
        .iter()
        .map(|frame| {
            let name = target
                .function_name_at_address(frame.backtrace_report_address())
                .expect("every frame's report address should be inside a function");
            let inlined_name = frame.is_inlined().then(|| {
                target
                    .state
                    .dwarf
                    .as_ref()
                    .expect("fixture should carry DWARF info")
                    .die_at(frame.function())
                    .expect("frame's function DIE should resolve")
                    .name()
                    .expect("an inlined subroutine should have a name")
            });
            (name, inlined_name)
        })
        .collect()
}

fn expected_frame_names(frames: &[(&str, Option<&str>)]) -> Vec<(String, Option<String>)> {
    frames
        .iter()
        .map(|&(name, inlined)| (name.to_string(), inlined.map(str::to_string)))
        .collect()
}

#[test]
fn frame_report_addresses_name_the_functions_on_the_call_stack() {
    let target = launch_step_fixture_at("pet_cat");
    // `scratch_ears` is inlined into `pet_cat` and begins at the PC, so it is
    // hidden and does not appear. `main`'s caller is in libc, where the
    // unwind stops.
    assert_eq!(
        frame_names(&target),
        expected_frame_names(&[("pet_cat", None), ("find_happiness", None), ("main", None),])
    );
}

#[test]
fn inlined_frames_name_both_the_inlined_call_and_the_function_holding_it() {
    let mut target = launch_step_fixture_at("nested_inline_scenario");
    // `outer`, `middle` and `inner` are inlined into `nested_inline_scenario`
    // and all begin at the same address, so at the entry they are all hidden.
    // Each step in reveals one of them without running the inferior.
    for _ in 0..3 {
        target.step_in().expect("step_in failed");
    }
    assert_eq!(
        frame_names(&target),
        expected_frame_names(&[
            // Every inlined frame reports the concrete function it was
            // inlined into. Its own name is what tells them apart.
            ("nested_inline_scenario", Some("inner")),
            ("nested_inline_scenario", Some("middle")),
            ("nested_inline_scenario", Some("outer")),
            ("nested_inline_scenario", None),
            ("main", None),
        ])
    );
}

/// The name of each visible frame's own function, innermost first. An inlined
/// frame gives the inlined function's name.
fn frame_function_names(target: &Target) -> Vec<String> {
    let dwarf = target
        .state
        .dwarf
        .as_ref()
        .expect("fixture should carry DWARF info");
    target
        .state
        .stack
        .frames()
        .iter()
        .map(|frame| {
            dwarf
                .die_at(frame.function())
                .expect("frame's function DIE should resolve")
                .name()
                .expect("frame's function should have a name")
        })
        .collect()
}

#[test]
fn stack_unwinds_from_an_inlined_function_through_its_callers() {
    // The breakpoint is on the inlined function itself, not on `pet_cat`.
    let mut target = launch_step_fixture_at("scratch_ears");
    let stop_pc = target.process.get_pc().expect("failed to get pc");
    let expected = ["scratch_ears", "pet_cat", "find_happiness", "main"];
    // The stop is on the first instruction of `scratch_ears`, so its frame
    // starts out hidden.
    assert_eq!(frame_function_names(&target), expected[1..]);

    // The first step reveals the inlined frame without moving the PC.
    target.step_in().expect("step_in into scratch_ears failed");
    assert_eq!(target.process.get_pc().unwrap(), stop_pc);
    assert_eq!(frame_function_names(&target), expected);

    // Now run one instruction, so the stack is unwound again from a PC inside
    // the body of `scratch_ears`. This is not a second `step_in`, because that
    // ends in `puts@plt`, where there are no frames. See the ignored test
    // `step_in_on_a_line_that_only_calls_code_without_debug_info_stays_in_source`.
    target
        .process
        .step_instruction()
        .expect("step_instruction failed");
    assert_ne!(target.process.get_pc().unwrap(), stop_pc);
    assert_eq!(frame_function_names(&target), expected);
}

/// `scratch_ears` is inlined into `pet_cat`, which is inlined into
/// `find_happiness`.
#[test]
fn stack_unwinds_through_nested_inlined_functions() {
    let mut target = launch_at(nested_inline_fixture::fixture_path(), "scratch_ears");
    let stop_pc = target.process.get_pc().expect("failed to get pc");
    // `pet_cat` and `scratch_ears` both begin at the PC, so both are hidden
    // at first. Each step in reveals one of them without moving the PC.
    target.step_in().expect("step_in into pet_cat failed");
    target.step_in().expect("step_in into scratch_ears failed");
    assert_eq!(target.process.get_pc().unwrap(), stop_pc);
    // Compare the whole list, so that a missing frame fails the test too.
    assert_eq!(
        frame_function_names(&target),
        ["scratch_ears", "pet_cat", "find_happiness", "main"]
    );
}
