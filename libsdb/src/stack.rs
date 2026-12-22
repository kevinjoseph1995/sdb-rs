//! The call stack of the stopped inferior, as the debugger presents it.
//!
//! A backtrace is a list of frames. Frame 0 is the innermost: the function
//! the program is running in. Each later frame is the caller of the one
//! before it. The list is built by unwinding the physical stack with CFI
//! from `.eh_frame`, and every physical frame expands into one frame per
//! level of inlining at its PC. Inlined frames have no stack memory of their
//! own, so they share the registers of the physical frame they live in.
//!
//! For example, the program below is stopped in `bar`:
//!
//! ```text
//! _start -> main -> foo -> bar
//!
//! 0  bar     innermost, where the PC is
//! 1  foo     called bar
//! 2  main    called foo
//! 3  _start  outermost
//! ```
//!
//! With glibc there are also libc frames between `main` and `_start`.
//!
//! If `baz` is inlined into `bar` and the PC is inside `baz`, frame 0 is
//! `baz` and frame 1 is `bar`. Both use the same registers. The other frames
//! move up by one.
//!
//! Inlined calls also change what "current function" means. When the PC sits
//! on the first instruction of one or more inlined calls, the program is
//! inside them by address but has not entered them by source. `Stack` hides
//! those innermost frames. Their count is the *inline height*. Stepping in
//! moves into one of them by lowering the inline height, without running the
//! inferior. In the example, if the PC is on the first instruction of `baz`,
//! the inline height is 1 and the visible frames start at `bar`.
//!
//! The user can also select a frame other than the innermost visible one with
//! `up` and `down`. `up` moves toward `_start` and `down` moves toward `bar`.
//! Commands that read registers or variables use the selected frame.

use crate::address::FileAddress;
use crate::address::VirtAddress;
use crate::dwarf::Die;
use crate::dwarf::DiePayload;
use crate::dwarf::DieRef;
use crate::dwarf::Dwarf;
use crate::dwarf::SourceLocation;
use crate::dwarf_constants::DwTag;
use crate::process::Process;
use crate::process::Registers;
use crate::register_info::RegisterId;
use crate::register_info::RegisterValue;
use crate::target::TargetState;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use std::cell::Cell;
use std::cell::Ref;
use std::cell::RefCell;

/// The frames of the stopped inferior and which of them the user has
/// selected.
///
/// Indices into the full frame list run from 0 (innermost) outwards. The
/// first `inline_height` frames are hidden, so the innermost visible frame is
/// at index `inline_height`. `current_frame` never points at a hidden frame.
///
/// All state uses interior mutability because `Stack` lives in `TargetState`,
/// which is shared behind an `Rc`.
#[derive(Default)]
pub struct Stack {
    /// Number of innermost inlined frames whose call starts at the PC and
    /// which the program has not entered yet. These frames are hidden.
    inline_height: Cell<u32>,
    /// Index into the full frame list of the frame the user has selected.
    /// Always at least `inline_height`.
    current_frame: Cell<usize>,
    /// The full frame list, innermost first. `None` until the first unwind.
    frames: RefCell<Option<Vec<StackFrame>>>,
}

/// One logical frame. A physical frame that contains inlined calls expands
/// into several of these, which share the same registers.
///
/// This holds no borrow of `Dwarf`. The function is stored as a [`DieRef`]
/// and resolved with `Dwarf::die_at` when needed.
pub struct StackFrame {
    /// Registers as they were while this frame ran. For frame 0 these are the
    /// live registers. For callers they are rebuilt by the unwinder.
    registers: Registers,
    /// Address shown for this frame in a backtrace. For a caller this is the
    /// return address minus one, so it falls inside the call instruction and
    /// maps to the line of the call.
    backtrace_report_address: VirtAddress,
    /// The `DW_TAG_subprogram` or `DW_TAG_inlined_subroutine` DIE.
    function: DieRef,
    /// True if `function` is an inlined subroutine.
    is_inlined: bool,
    /// Source line this frame is stopped at. `None` if the debug info does not
    /// give one.
    location: Option<SourceLocation>,
}

impl StackFrame {
    /// The `DW_TAG_subprogram` or `DW_TAG_inlined_subroutine` DIE of this
    /// frame's function. Resolve it with `Dwarf::die_at`.
    pub fn function(&self) -> DieRef {
        self.function
    }

    /// Where this frame is stopped in the source: the line the PC is on for
    /// frame 0, and the line of the call it is waiting on for every other
    /// frame. `None` when the debug info gives no line.
    ///
    /// The file is relative to a compile unit's line table; pass this and
    /// [`StackFrame::function`] to `Dwarf::source_location_file` for a path.
    pub fn location(&self) -> Option<&SourceLocation> {
        self.location.as_ref()
    }

    /// The address to show for this frame in a backtrace.
    ///
    /// Frame 0 reports the start of the line the PC is on. Every other frame
    /// reports where the call it is waiting on begins: the start of the line
    /// that holds the call for a physical frame, and the first instruction of
    /// the inlined code for an inlined one. None of these is the exact resume
    /// point, which is on the frame's registers instead.
    pub fn backtrace_report_address(&self) -> VirtAddress {
        self.backtrace_report_address
    }

    /// True if this frame is a `DW_TAG_inlined_subroutine`: a call the
    /// compiler inlined, which owns no stack memory of its own and shares the
    /// registers of the physical frame it sits in.
    pub fn is_inlined(&self) -> bool {
        self.is_inlined
    }

    /// Registers as they were while this frame ran. For frame 0 these are the
    /// live registers; for a caller they are the unwinder's reconstruction.
    pub fn registers(&self) -> &Registers {
        &self.registers
    }
}

impl Stack {
    /// Creates an empty stack: no frames loaded and an inline height of 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Rebuilds the frame list for the current stop and selects the innermost
    /// visible frame. Called on every stop.
    ///
    /// The walk ends at the first PC that is outside the main executable or
    /// has no DWARF function. The list is empty if the current PC is one.
    ///
    /// Fails if a frame's CFI is missing or malformed, or if a saved register
    /// cannot be read. The frames found before the failure are kept.
    pub fn unwind(&self, state: &TargetState, process: &Process) -> Result<()> {
        // Drop the previous stop's frames first, so that nothing stale is left
        // if a step below fails.
        *self.frames.borrow_mut() = Some(Vec::new());
        self.inline_height.set(0);
        self.current_frame.set(0);

        let mut virt_pc = process.get_pc()?;
        // Outside the main executable, for example in libc.
        let Some(mut file_pc) = virt_pc.to_file_address(&state.elf) else {
            return Ok(());
        };
        self.reset_inline_height(state, file_pc);
        self.current_frame.set(self.inline_height.get() as usize);

        let Some(dwarf) = &state.dwarf else {
            return Ok(());
        };
        let mut regs = process.get_registers().clone();
        while virt_pc.get() != 0 {
            let inline_stack = dwarf.inline_stack_at_address(file_pc);
            // No DWARF function covers this PC, so there is nothing to name
            // the frame after: `StackFrame::function` is not optional, and
            // `create_base_frame` reads the innermost function off the end of
            // this stack. Stop here rather than fail.
            //
            // This is the PC landing in the executable's own code that was
            // built without debug info: CRT startup such as `_start`, a PLT
            // stub, or a translation unit compiled without `-g`. A PC in a
            // shared library does not reach this point, because
            // `to_file_address` below already rejects it.
            //
            // Usually that is the outermost frame anyway, so the backtrace
            // ends where a user would expect. It truncates in the rarer case
            // where code without debug info sits in the middle of the chain
            // and calls back into code that has it, even though `.eh_frame`
            // would likely have the CFI to unwind through it.
            //
            // TODO: revisit this once shared libraries are supported. The
            // `to_file_address` check currently ends the walk at the first PC
            // outside the executable, which hides most of this. Resolving a
            // PC against every loaded ELF makes this break the main guard, and
            // it would fire on ordinary frames such as libc's
            // `__libc_start_call_main`. Unwinding through them needs an
            // unnamed frame: `StackFrame::function` would become optional,
            // with a fallback for the report address and the location.
            if inline_stack.is_empty() {
                break;
            }

            // This also sets the CFA on `regs`, so it runs before the frames
            // copy them. The error is held back until the frames are stored.
            let caller_regs = dwarf.cfi().unwind(process, file_pc, &mut regs);
            {
                let mut frames = self.frames.borrow_mut();
                let frames = frames.get_or_insert_default();
                frames.push(Self::create_base_frame(
                    dwarf,
                    &regs,
                    &inline_stack,
                    file_pc,
                )?);
                Self::create_inline_stack_frames(frames, &regs, inline_stack)?;
            }
            regs = caller_regs.context("Failed to unwind stack frame")?;

            // CFI marks the return address undefined in the outermost frame,
            // with `DW_CFA_undefined` on the return-address column. Reading an
            // undefined register fails, so without this the `?` below would
            // report a normal end of stack as a failed unwind.
            //
            // Nothing reaches this today on a dynamically linked glibc target.
            // `main`'s caller is `__libc_start_call_main` in libc, so the
            // `to_file_address` check ends the walk at that boundary first, and
            // `_start`, the one frame in the executable whose CFI marks rip
            // undefined, has no DWARF and would hit the `is_empty` break above.
            // It does fire on a static target, or on `-nostartfiles` with an
            // entry point built with `-g`.
            //
            // Once shared libraries are supported and those two breaks
            // stop firing first, this becomes the condition that actually ends
            // the walk. See the note above.
            if regs.is_undefined(RegisterId::rip) {
                break;
            }
            let RegisterValue::U64(return_address) = regs.get_register_value(RegisterId::rip)?
            else {
                bail!("Unexpected register value type for rip");
            };
            // The return address is the instruction after the call. Step back
            // one byte to land inside the call itself.
            let Some(call_address) = (return_address as usize).checked_sub(1) else {
                break;
            };
            virt_pc = VirtAddress::new(call_address);
            file_pc = match virt_pc.to_file_address(&state.elf) {
                Some(file_pc) => file_pc,
                None => break,
            };
        }
        Ok(())
    }

    /// Builds the frame for the innermost entry of `inline_stack`: the last
    /// one, which is the function the PC is in by source.
    ///
    /// Of the frames a physical frame expands into, this is the only one
    /// stopped at `pc`, so it is the only one whose address and source line
    /// come from the line table. [`Stack::create_inline_stack_frames`] builds
    /// the other entries, which are stopped at the inlined call each contains
    /// and read their address and line off the callee DIE instead.
    ///
    /// `is_inlined` follows from the length. Index 0 is the concrete
    /// `DW_TAG_subprogram` and every entry past it is a
    /// `DW_TAG_inlined_subroutine`, so the last entry is inlined unless it is
    /// also the first.
    ///
    /// Returns an error if `inline_stack` is empty, if the line table cannot be
    /// read, or if the frame's address is in no ELF section. `Stack::unwind`
    /// rules out the empty case before calling.
    fn create_base_frame(
        dwarf: &Dwarf,
        regs: &Registers,
        inline_stack: &[DiePayload<'_>],
        pc: FileAddress<'_>,
    ) -> Result<StackFrame> {
        let function = inline_stack.last().context("Inline stack is empty")?;
        let line_entry = dwarf.get_line_entry_at_address(pc)?.map(|(entry, _)| entry);
        // Report the start of the line rather than `pc` itself.
        //
        // `pc` is the real program counter only in frame 0. For a caller it is
        // the return address minus one, so it lands inside the call
        // instruction: near enough to find the right line, but an interior
        // byte of a multi-byte instruction rather than an address a user could
        // look up. A 5-byte `call` at 0x1140..0x1145 gives `pc` of 0x1144.
        // Snapping to the first address of the covering line row turns that
        // back into a real boundary, and keeps this field and `location`
        // describing the same statement, since both come from `line_entry`.
        //
        // gdb reports the raw return address for caller frames instead. The
        // exact resume point is still on the frame's `registers`, so choosing
        // the line start here loses nothing.
        //
        // With no covering row there is nothing better to report than `pc`.
        let report_address = line_entry.as_ref().map_or(pc, |entry| entry.address());
        Ok(StackFrame {
            registers: regs.clone(),
            backtrace_report_address: report_address
                .to_virt_address()
                .context("Frame address is outside every ELF section")?,
            function: function.die_ref(),
            is_inlined: inline_stack.len() > 1,
            location: line_entry.and_then(|entry| entry.source_location()),
        })
    }

    /// Appends a frame for every entry of `inline_stack` except the innermost,
    /// innermost first. [`Stack::create_base_frame`] builds that last entry,
    /// so between them the two cover each entry once. Adds nothing when there
    /// is no inlining, because the stack then holds only the concrete
    /// function: the iterator below is empty after the first `next`.
    ///
    /// None of these frames is stopped at the PC. Each sits at a call the
    /// compiler inlined: the frame for entry `i` is stopped at the call to
    /// entry `i + 1`, and takes its address and source line from that callee
    /// DIE. `low_pc` is where the inlined code begins, which is the call site,
    /// and `Die::source_location` reads `DW_AT_call_file` and
    /// `DW_AT_call_line` for an inlined subroutine. The line table is never
    /// consulted, which is why this needs no `Dwarf`.
    ///
    /// The walk runs innermost to outermost and carries the entry one level in
    /// as `callee`. That is why `inline_stack` is taken by value: each DIE has
    /// to be owned so it can be wrapped in a `Die` and queried after the entry
    /// outside it has been reached.
    ///
    /// `is_inlined` is false only for entry 0, the concrete subprogram. It is
    /// the one frame here that owns machine code.
    ///
    /// Returns an error if an inlined subroutine has no `low_pc`, or if its
    /// address is in no ELF section. A missing call site is not an error, since
    /// those attributes are optional in DWARF; the frame gets no location.
    fn create_inline_stack_frames(
        frames: &mut Vec<StackFrame>,
        regs: &Registers,
        inline_stack: Vec<DiePayload<'_>>,
    ) -> Result<()> {
        // Outermost first, so the entry at index 0 is the concrete function.
        let mut functions = inline_stack.into_iter().enumerate().rev();
        let Some((_, mut callee)) = functions.next() else {
            return Ok(());
        };
        for (depth, function) in functions {
            let function_ref = function.die_ref();
            let callee_die = Die::NonNull(std::mem::replace(&mut callee, function));
            frames.push(StackFrame {
                registers: regs.clone(),
                backtrace_report_address: callee_die
                    .low_pc()?
                    .to_virt_address()
                    .context("Inlined call is outside every ELF section")?,
                function: function_ref,
                is_inlined: depth > 0,
                // For an inlined subroutine this is the call site. It is
                // optional in DWARF.
                location: callee_die.source_location().ok(),
            });
        }
        Ok(())
    }

    /// Selects the caller of the current frame.
    ///
    /// Fails if the current frame is the outermost one, or if no frames are
    /// loaded.
    pub fn up(&self) -> Result<()> {
        let frame_count = self.frames.borrow().as_ref().map_or(0, Vec::len);
        let next = self.current_frame.get() + 1;
        if next >= frame_count {
            bail!("Already at the outermost frame");
        }
        self.current_frame.set(next);
        Ok(())
    }

    /// Selects the frame that the current frame called.
    ///
    /// Fails if the current frame is the innermost visible one. Hidden inline
    /// frames cannot be selected.
    pub fn down(&self) -> Result<()> {
        let current = self.current_frame.get();
        if current <= self.inline_height.get() as usize {
            bail!("Already at the innermost frame");
        }
        self.current_frame.set(current - 1);
        Ok(())
    }

    /// Index of the current frame within [`Stack::frames`]. 0 is the
    /// innermost visible frame.
    pub fn current_frame_index(&self) -> usize {
        self.current_frame.get() - self.inline_height.get() as usize
    }

    /// The visible frames, innermost first. The hidden inline frames are left
    /// out. Empty if no frames are loaded.
    ///
    /// The result borrows the frame list. Drop it before the next stop.
    pub fn frames(&self) -> Ref<'_, [StackFrame]> {
        Ref::map(self.frames.borrow(), |frames| {
            let frames = frames.as_deref().unwrap_or_default();
            let skip = (self.inline_height.get() as usize).min(frames.len());
            &frames[skip..]
        })
    }

    /// The frame the user has selected, or `None` when no frames are loaded.
    /// This is the frame every command reports on, so it is what the stop
    /// report and `up`/`down` show.
    ///
    /// The result borrows the frame list. Drop it before the next stop.
    pub fn current_frame(&self) -> Option<Ref<'_, StackFrame>> {
        Ref::filter_map(self.frames.borrow(), |frames| {
            frames.as_deref()?.get(self.current_frame.get())
        })
        .ok()
    }

    /// Registers of the selected frame, or `None` when no frames are loaded.
    ///
    /// Use this rather than [`Stack::regs`] wherever the stack may be empty,
    /// which it is whenever the PC is outside the main executable or the
    /// target has no DWARF.
    ///
    /// The result borrows the frame list. Drop it before the next stop.
    pub fn current_registers(&self) -> Option<Ref<'_, Registers>> {
        Ref::filter_map(self.frames.borrow(), |frames| {
            frames
                .as_deref()?
                .get(self.current_frame.get())
                .map(|frame| &frame.registers)
        })
        .ok()
    }

    /// Registers of the selected frame.
    ///
    /// Panics if no frames are loaded.
    pub fn regs(&self) -> Ref<'_, Registers> {
        Ref::map(self.frames.borrow(), |frames| {
            let frames = frames.as_deref().expect("frames have not been loaded");
            &frames[self.current_frame.get()].registers
        })
    }

    /// Number of hidden inline frames. See [`Stack::reset_inline_height`].
    pub fn get_inline_height(&self) -> u32 {
        self.inline_height.get()
    }

    /// Recomputes the inline height for `pc`, the current PC.
    ///
    /// The inline height is the number of inlined calls, counted from the
    /// innermost outwards, whose `low_pc` equals the PC. The PC is on their
    /// first instruction, so the program has not logically entered them yet.
    ///
    /// Only inlined subroutines count. The concrete function sits at the
    /// bottom of the inline stack, and the PC equals its `low_pc` whenever the
    /// program stops on its entry instruction. That frame is real and has been
    /// entered, so it is never hidden.
    fn reset_inline_height(&self, state: &TargetState, pc: FileAddress<'_>) {
        let stack = self.inline_stack_at_address(state, pc);

        let height = stack
            .iter()
            .rev()
            .take_while(|entry| {
                entry.tag() == Some(DwTag::InlinedSubroutine)
                    && entry.low_pc().ok().as_ref() == Some(&pc)
            })
            .count() as u32;
        self.inline_height.set(height);
    }

    /// Steps into the next hidden inlined call without running the inferior.
    /// The new innermost visible frame becomes the selected frame.
    ///
    /// Panics if the inline height is 0.
    pub fn simulate_inlined_step_in(&self) {
        let old_height = self.inline_height.get();
        assert!(
            old_height > 0,
            "Precondition of simulate_inlined_step_in not met"
        );
        let new_height = old_height - 1;
        self.inline_height.set(new_height);
        self.current_frame.set(new_height as usize);
    }

    /// The DIEs of the functions that contain the current PC, outermost
    /// first: the concrete function, then each level of inlined subroutine.
    /// Hidden inline frames are included.
    ///
    /// Empty if the target has no DWARF.
    pub fn inline_stack_at_pc<'elf>(
        &self,
        state: &'elf TargetState,
        process: &Process,
    ) -> Result<Vec<DiePayload<'elf>>> {
        let pc = state
            .get_pc_file_address(process)
            .context("Failed to get PC")?;
        Ok(self.inline_stack_at_address(state, pc))
    }

    /// Like [`Stack::inline_stack_at_pc`], for any file address.
    fn inline_stack_at_address<'elf>(
        &self,
        state: &'elf TargetState,
        pc: FileAddress<'_>,
    ) -> Vec<DiePayload<'elf>> {
        match &state.dwarf {
            Some(dwarf) => dwarf.inline_stack_at_address(pc),
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Target;
    use std::path::PathBuf;

    fn launch_at(function: &str) -> Target {
        let path = PathBuf::from(step_test_fixture::fixture_path());
        let mut target = Target::launch(&path, None, true, None).expect("failed to launch");
        target
            .set_function_breakpoint(function)
            .expect("failed to set breakpoint");
        target.process.resume_process().expect("failed to resume");
        target.process.wait_on_signal(None).expect("failed to wait");
        target
    }

    /// (function name, is_inlined) for every frame, hidden ones included.
    fn all_frames(target: &Target) -> Vec<(String, bool)> {
        let dwarf = target.state.dwarf.as_ref().unwrap();
        let frames = target.state.stack.frames.borrow();
        frames
            .as_deref()
            .unwrap()
            .iter()
            .map(|frame| {
                let name = dwarf.die_at(frame.function).unwrap().name().unwrap();
                (name, frame.is_inlined)
            })
            .collect()
    }

    fn expected(frames: &[(&str, bool)]) -> Vec<(String, bool)> {
        frames.iter().map(|&(n, i)| (n.to_string(), i)).collect()
    }

    /// The text of the source line the selected frame reports, trimmed. This
    /// is the line a caller such as the TUI shows for that frame, resolved the
    /// same way: file from the frame's compile unit, line from its location.
    ///
    /// Comparing the text rather than the number keeps the test readable and
    /// survives edits to the fixture above the lines it checks.
    fn selected_frame_line(target: &Target) -> String {
        let dwarf = target.state.dwarf.as_ref().expect("fixture has no DWARF");
        let frame = target
            .state
            .stack
            .current_frame()
            .expect("no frame is selected");
        let location = frame.location().expect("selected frame has no location");
        let file = dwarf
            .source_location_file(frame.function(), location)
            .expect("failed to resolve the frame's source file");
        let source = std::fs::read_to_string(file.path()).expect("failed to read fixture source");
        source
            .lines()
            .nth(location.line() as usize - 1)
            .expect("reported line is past the end of the file")
            .trim()
            .to_string()
    }

    #[test]
    fn the_selected_frame_reports_the_line_it_is_stopped_at() {
        let target = launch_at("pet_cat");
        let stack = &target.state.stack;
        // `scratch_ears` is inlined into `pet_cat` and begins at the PC, so it
        // is hidden and `pet_cat` is the innermost visible frame, stopped at
        // the call the PC has reached by address but not by source.
        assert_eq!(selected_frame_line(&target), "scratch_ears();");
        // Each caller is stopped at its call, not at the PC.
        stack.up().unwrap();
        assert_eq!(selected_frame_line(&target), "pet_cat();");
        stack.up().unwrap();
        assert_eq!(selected_frame_line(&target), "find_happiness();");
        // `main`'s caller is in libc, where the walk stops.
        assert!(stack.up().is_err());
        stack.down().unwrap();
        assert_eq!(selected_frame_line(&target), "pet_cat();");
    }

    #[test]
    fn unwind_walks_physical_and_inlined_frames() {
        let target = launch_at("pet_cat");
        assert_eq!(
            all_frames(&target),
            expected(&[
                ("scratch_ears", true),
                ("pet_cat", false),
                ("find_happiness", false),
                ("main", false),
            ])
        );
        let stack = &target.state.stack;
        // `scratch_ears` starts at the PC, so it is hidden.
        assert_eq!(stack.frames().len(), 3);
        assert_eq!(stack.current_frame_index(), 0);
        let frames = stack.frames.borrow();
        for frame in frames.as_deref().unwrap() {
            assert!(frame.location.is_some());
        }
    }

    #[test]
    fn unwind_orders_nested_inlined_frames_innermost_first() {
        let target = launch_at("nested_inline_scenario");
        assert_eq!(
            all_frames(&target),
            expected(&[
                ("inner", true),
                ("middle", true),
                ("outer", true),
                ("nested_inline_scenario", false),
                ("main", false),
            ])
        );
        assert_eq!(target.state.stack.frames().len(), 2);
    }

    #[test]
    fn unwound_registers_match_the_caller_after_step_out() {
        let read = |regs: &Registers, id| match regs.get_register_value(id).unwrap() {
            RegisterValue::U64(value) => value,
            other => panic!("unexpected register value {other:?}"),
        };
        let ids = [RegisterId::rip, RegisterId::rsp, RegisterId::rbp];

        let mut target = launch_at("pet_cat");
        // The caller of the innermost visible frame, which is where `step_out`
        // lands. Selecting it is the only way to read its registers, so put
        // the selection back before stepping: `step_out` leaves the selected
        // frame, not always the innermost one.
        target.state.stack.up().unwrap();
        let unwound = ids.map(|id| read(&target.state.stack.regs(), id));
        target.state.stack.down().unwrap();
        target.step_out().expect("step_out failed");
        let live = ids.map(|id| read(target.process.get_registers(), id));
        assert_eq!(unwound, live);
    }

    #[test]
    fn current_registers_is_none_without_frames() {
        // Before the first unwind.
        let stack = Stack::new();
        assert!(stack.current_registers().is_none());
        // After an unwind that found no frame, which is what happens when the
        // PC is outside the main executable or the target has no DWARF.
        *stack.frames.borrow_mut() = Some(Vec::new());
        assert!(stack.current_registers().is_none());
    }

    #[test]
    fn current_registers_follows_the_selected_frame() {
        let target = launch_at("pet_cat");
        let stack = &target.state.stack;
        let selected_rip = || match stack
            .current_registers()
            .expect("no frames are loaded")
            .get_register_value(RegisterId::rip)
            .unwrap()
        {
            RegisterValue::U64(value) => value,
            other => panic!("unexpected register value {other:?}"),
        };
        let innermost = selected_rip();
        stack.up().unwrap();
        assert_ne!(selected_rip(), innermost);
        stack.down().unwrap();
        assert_eq!(selected_rip(), innermost);
    }
}
