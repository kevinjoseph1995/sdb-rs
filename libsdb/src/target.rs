use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::rc::{Rc, Weak};

use crate::address::FileAddress;
use crate::disassembler;
use crate::dwarf::{Die, LineTableEntry};
use crate::dwarf_constants::{DwAt, DwTag};
use crate::elf::Elf64_Sym;
use crate::language::SourceLanguage;
use crate::process::{BreakpointId, StopPointId, StopReason, TrapType};
use crate::register_info::{RegisterId, RegisterValue};
use crate::stack::Stack;
use crate::{address::VirtAddress, dwarf::Dwarf, elf::Elf, process::Process};
use anyhow::{Context, Result, anyhow};
use libc::AT_ENTRY;
use nix::sys::signal::Signal;
use nix::sys::wait::WaitStatus;

struct FunctionSearchResult<'dw> {
    dwarf_functions: Vec<Die<'dw>>,
    elf_functions: Vec<(Weak<Elf>, Elf64_Sym)>,
}

enum BreakpointMetadata {
    Function { name: String },
    Line { path: PathBuf, line: usize },
    Address { address: VirtAddress },
}

/// A user-requested breakpoint, e.g. "stop at address X" or (in the future)
/// "stop at line 5 of foo.cpp". A breakpoint is realized by one or more
/// [`crate::process::BreakpointSite`]s, the actual trap-planted addresses in
/// the inferior; today an address breakpoint always has exactly one.
pub struct Breakpoint {
    id: BreakpointId,
    is_hardware: bool,
    /// Whether the user wants this breakpoint armed. Tracked independently of
    /// the underlying sites' own enabled state because two `Breakpoint`s can
    /// share a site (e.g. two function breakpoints resolving to the same
    /// address) and must be independently enable/disable-able: a site stays
    /// physically armed as long as *any* `Breakpoint` referencing it wants it
    /// enabled.
    enabled: bool,
    /// IDs of the breakpoint sites in `Process::breakpoint_sites` that implement this breakpoint.
    site_ids: Vec<StopPointId>,
    metadata: BreakpointMetadata,
}

pub struct TargetState {
    pub elf: Rc<Elf>,
    /// DWARF debug info, or `None` for a binary without a `.debug_info` section.
    pub dwarf: Option<Dwarf>,
    pub stack: Stack,
}

pub struct Target {
    pub process: Process,
    pub state: Rc<TargetState>,
    breakpoints: Vec<Breakpoint>,
}

/// Borrow-free identity of the line-table entry covering a PC, used to detect
/// when single-stepping has crossed onto a different source line.
#[derive(Clone, Copy)]
struct LineSnapshot {
    /// (address, file_index, line, column, discriminator) — the fields that
    /// distinguish one line-table row from another.
    line: (usize, u64, u64, u64, u64),
    /// Whether this row is an `end_sequence` marker (no real source line).
    end_sequence: bool,
}

/// Case-sensitive Levenshtein (edit) distance between two strings, used to rank
/// "did you mean" suggestions when a requested function name doesn't exist.
/// Single-row DP over bytes (function names are effectively ASCII) to keep this
/// to one allocation per call instead of the usual two-row/two-buffer version.
fn levenshtein_distance(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, &a_byte) in a.iter().enumerate() {
        let mut diagonal = row[0]; // row[j] before this iteration overwrites it
        row[0] = i + 1;
        for (j, &b_byte) in b.iter().enumerate() {
            let up_left = std::mem::replace(&mut diagonal, row[j + 1]);
            row[j + 1] = if a_byte == b_byte {
                up_left
            } else {
                1 + up_left.min(row[j]).min(row[j + 1])
            };
        }
    }
    row[b.len()]
}

/// Resolves a bare executable name against `PATH`, mirroring the lookup rules
/// `execvp(3)` (and gdb) use: a path containing a `/` is used as-is, otherwise
/// each directory in `PATH` is searched for an executable file with that name.
fn resolve_executable_path(path: &Path) -> Result<PathBuf> {
    if path.to_string_lossy().contains('/') {
        return Ok(path.to_path_buf());
    }
    // Like execvp(3), fall back to a default search path when PATH isn't set.
    let path_var = std::env::var_os("PATH").unwrap_or_else(|| "/bin:/usr/bin".into());
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(path);
        if is_executable_file(&candidate) {
            return Ok(candidate);
        }
    }
    Err(anyhow!(
        "Could not find executable '{}' in PATH",
        path.display()
    ))
}

fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

/// `#` formatting drops the trailing `::h<hash>` from legacy Rust symbols.
fn demangle_rust(name: &str) -> Option<String> {
    rustc_demangle::try_demangle(name)
        .ok()
        .map(|demangled| format!("{demangled:#}"))
}

fn demangle_cpp(name: &str) -> Option<String> {
    cpp_demangle::Symbol::new(name).ok()?.demangle().ok()
}

fn get_next_breakpoint_id() -> BreakpointId {
    static NEXT_ID: std::sync::Mutex<BreakpointId> = std::sync::Mutex::new(0);
    let mut id = NEXT_ID.lock().unwrap();
    let next_id = *id;
    *id += 1;
    next_id
}

impl Target {
    pub fn launch(
        executable_path: &Path,
        args: Option<String>,
        debug_process_being_launched: bool,
        stdout_replacement: Option<std::os::fd::OwnedFd>,
    ) -> Result<Self> {
        let executable_path = &resolve_executable_path(executable_path)?;
        let mut process = Process::launch(
            executable_path,
            args,
            debug_process_being_launched,
            stdout_replacement,
        )?;
        let (elf, dwarf) = Self::load(&process, executable_path)?;
        let state = Rc::new(TargetState {
            elf,
            dwarf,
            stack: Stack::new(),
        });
        process.target_state = Rc::downgrade(&state);
        Ok(Target {
            process,
            state,
            breakpoints: Vec::new(),
        })
    }

    pub fn attach(pid: crate::Pid) -> Result<Self> {
        // https://docs.kernel.org/filesystems/proc.html
        // exe: Link to the executable of this process
        let executable_path = PathBuf::from_iter(["/proc", &pid.to_string(), "exe"]);
        let mut process = Process::attach(pid)?;
        let (elf, dwarf) = Self::load(&process, &executable_path)?;
        let state = Rc::new(TargetState {
            elf,
            dwarf,
            stack: Stack::new(),
        });
        process.target_state = Rc::downgrade(&state);
        Ok(Target {
            process,
            state,
            breakpoints: Vec::new(),
        })
    }

    /// Loads the executable's ELF (with load bias applied) and its DWARF info, if any.
    fn load(process: &Process, path: &Path) -> Result<(Rc<Elf>, Option<Dwarf>)> {
        let elf = Rc::new(Self::create_loaded_elf(process, path)?);
        let dwarf = Dwarf::new(Rc::clone(&elf))?;
        Ok((elf, dwarf))
    }

    fn create_loaded_elf(process: &Process, path: &Path) -> Result<Elf> {
        /*
        1. process.get_auxv() — reads the kernel's auxiliary vector for the process (from /proc/{pid}/auxv). This is a key-value table the kernel fills in at process startup with facts like the actual entry
        point address.
        2. Elf::new(path) — parses the ELF file from disk. At this point it only knows the static (file-relative) addresses — it doesn't know where the OS actually loaded it.
        3. auxv.get(&AT_ENTRY) — retrieves AT_ENTRY, which is the runtime virtual address of the program's entry point after the loader placed it in memory.
        4. Computing the load bias:
        load_bias = AT_ENTRY (runtime) − e_entry (from ELF header)
          - e_entry is the entry point address recorded in the ELF file — for a PIE binary this is a small offset from 0, not an absolute address.
          - AT_ENTRY is where that entry point actually landed in the process's address space.
          - The difference is the load bias — how far ASLR shifted the binary from where it thought it would live.
        5. elf.notify_loaded(load_bias) — stores the load bias in the Elf struct so it can later translate any symbol/section address from the file into the correct runtime virtual address (by adding the bias).
               */
        let auxv = process.get_auxv()?;
        let mut elf = Elf::new(path)?;
        let at_entry_value = auxv
            .get(&(AT_ENTRY as i32))
            .context("Failed to get entry address")?;
        elf.notify_loaded(VirtAddress::new(
            (at_entry_value - elf.header.e_entry)
                .try_into()
                .context("create_loaded_elf offset calculation underflow")?,
        ));
        return Ok(elf);
    }

    /// Snapshots the line-table entry covering the current PC into an owned,
    /// borrow-free value, so callers can compare across `&mut self` steps.
    /// `None` when the PC has no covering line entry (the end iterator).
    fn line_snapshot_at_pc(&self) -> Result<Option<LineSnapshot>> {
        Ok(self.line_entry_at_pc()?.map(|entry| LineSnapshot {
            line: (
                entry.address().get(),
                entry.file_index(),
                entry.line(),
                entry.column(),
                entry.discriminator(),
            ),
            end_sequence: entry.end_sequence(),
        }))
    }

    /// Source-level stepping needs line information for the starting PC.
    /// Checking before the first step means a failure leaves the inferior
    /// where it was, instead of erroring after it has already moved.
    fn origin_line_snapshot(&self) -> Result<Option<LineSnapshot>> {
        if self.state.dwarf.is_none() {
            return Err(anyhow!(
                "Can't step by source line: the target has no debug info"
            ));
        }
        self.process
            .get_pc()?
            .to_file_address(&self.state.elf)
            .ok_or(anyhow!(
                "Can't step by source line: the PC is outside the main executable"
            ))?;
        self.line_snapshot_at_pc()
    }

    /// Step in:
    /// The basic idea behind the step in operation is to step through single machine instructions until
    /// the program counter lands on an instruction that belongs to a different line of source code from the
    /// one at which it began. When the program counter arrives at a new source line, it might have entered a
    /// new function. In that case, we also skip over the prologue of that function, which sets up the stack
    pub fn step_in(&mut self) -> Result<StopReason> {
        let stack = &self.state.stack;
        if stack.get_inline_height() > 0 {
            stack.simulate_inlined_step_in();
            return Ok(StopReason {
                wait_status: WaitStatus::Stopped(self.process.pid, Signal::SIGTRAP),
                trap_type: Some(crate::process::TrapType::SingleStep),
                syscall_info: None,
            });
        }
        // Single-step until we reach a different source line. `origin` is the
        // line covering the starting PC; we keep stepping while the PC stays on
        // that line or lands on an `end_sequence` row (which carries no real
        // line), and stop once it has no covering line at all.
        let origin = self.origin_line_snapshot()?;
        loop {
            // Unlike step-over, step-in descends into callees, so every
            // iteration is a plain single-instruction step — there is no target
            // address to run over. Frame the result the same way step-over does:
            // a clean step is `Continue`, anything else is `Break`.
            let reason = self.process.step_instruction()?;
            let outcome = if reason.is_step() {
                ControlFlow::Continue(reason)
            } else {
                ControlFlow::Break(reason)
            };

            // A `Break` means the inferior stopped for something other than the
            // clean step we intended; surface that reason immediately.
            match outcome {
                ControlFlow::Break(reason) => return Ok(reason),
                ControlFlow::Continue(_) => {}
            }

            let Some(current) = self.line_snapshot_at_pc()? else {
                break;
            };
            if Some(current.line) != origin.map(|o| o.line) && !current.end_sequence {
                break;
            }
        }
        // We are now at a different line of source code.
        let pc = self
            .process
            .get_pc()?
            .to_file_address(&self.state.elf)
            .ok_or(anyhow!("Failed to get PC as file address"))?;
        let dwarf = self
            .state
            .dwarf
            .as_ref()
            .ok_or(anyhow!("Failed to get dwarf handle"))?;

        // If we've stepped to the very start of a function, we've stepped into
        // it. Skip its prologue by running to the next line-table entry (the
        // first instruction past the stack-setup code).
        let prologue_skip_target = match dwarf.function_containing_address(pc) {
            Some(func_die) if func_die.low_pc()? == pc => {
                match dwarf.get_line_entry_at_address(pc)? {
                    // The iterator is positioned just after the covering entry,
                    // so its first item is the first post-prologue line.
                    Some((_entry, mut after)) => match after.next() {
                        Some(next) => next?.address().to_virt_address(),
                        None => None,
                    },
                    None => None,
                }
            }
            _ => None,
        };
        if let Some(target) = prologue_skip_target {
            return self.process.run_until_address(target);
        }

        Ok(StopReason {
            wait_status: WaitStatus::Stopped(self.process.pid, Signal::SIGTRAP),
            trap_type: Some(TrapType::SingleStep),
            syscall_info: None,
        })
    }

    /// Run the inferior forward until it reaches `target`, treating arrival
    /// there as one clean "unit" of a step-over.
    ///
    /// Returns `Continue(reason)` when the process single-stepped cleanly to
    /// `target` (the step-over loop should keep going), or `Break(reason)` when
    /// it stopped for any other reason — a breakpoint, a signal, an exit, or
    /// landing somewhere other than `target`. In the `Break` case the step-over
    /// is over and `reason` should be handed back to the caller verbatim.
    ///
    /// Arriving at `target` is not on its own enough. A recursive function
    /// reaches the same address once per active frame, so a callee of the
    /// frame being stepped in returns to the address we are waiting at. The
    /// stack pointer tells the two apart: x86-64 stacks grow down, so a deeper
    /// frame's `rsp` is below the one we started with. The run repeats until
    /// the stack is no deeper than it was.
    ///
    /// `step_out` does this by frame count instead. Here the stack pointer is
    /// the better measure: a step-over crosses in and out of inlined code,
    /// which changes how many frames the unwinder reports without the physical
    /// stack moving at all.
    fn run_over_to(&mut self, target: VirtAddress) -> Result<ControlFlow<StopReason, StopReason>> {
        let start_stack_pointer = self.stack_pointer()?;
        loop {
            let reason = self.process.run_until_address(target)?;
            if !reason.is_step() || self.process.get_pc()? != target {
                return Ok(ControlFlow::Break(reason));
            }
            if self.stack_pointer()? >= start_stack_pointer {
                return Ok(ControlFlow::Continue(reason));
            }
        }
    }

    /// The inferior's stack pointer, which identifies the frame it is stopped
    /// in: a deeper frame's is lower.
    fn stack_pointer(&self) -> Result<u64> {
        let RegisterValue::U64(stack_pointer) = self
            .process
            .get_registers()
            .get_register_value(RegisterId::rsp)?
        else {
            return Err(anyhow!("Unexpected register value type for rsp"));
        };
        Ok(stack_pointer)
    }

    /// Step over one source line.
    ///
    /// Like step-in, we advance one machine instruction at a time until the PC
    /// lands on a different source line — but we never descend into callees.
    /// Two things get stepped *over* rather than into:
    ///
    ///   * a `call` instruction, by running to the address of the instruction
    ///     that follows it (where the call will return to), and
    ///   * an inlined function whose body begins at the current PC, by running
    ///     to that inline frame's end (its high PC).
    ///
    /// Anything else is a plain single-instruction step. If the inferior stops
    /// for a reason other than a clean step to where we aimed, we abandon the
    /// step-over and return that stop reason unchanged.
    pub fn step_over(&mut self) -> Result<StopReason> {
        // The line covering the starting PC; we keep stepping until we leave it.
        let origin = self.origin_line_snapshot()?;
        loop {
            let outcome = if self.state.stack.get_inline_height() > 0 {
                // The PC sits at the start of an inlined function, so skip its
                // whole body by running to the frame's return address (its high
                // PC). `inline_height` is how many inline frames deep the
                // virtual PC is, so the frame to skip is that many entries up
                // from the innermost one on the stack.
                let inline_stack = self
                    .state
                    .stack
                    .inline_stack_at_pc(&self.state, &self.process)?;
                let frame_to_skip = &inline_stack
                    [inline_stack.len() - self.state.stack.get_inline_height() as usize];
                let return_address = frame_to_skip.high_pc()?.to_virt_address().ok_or(anyhow!(
                    "Failed to get virt_address of return address of inlined function"
                ))?;
                self.run_over_to(return_address)?
            } else {
                // Disassemble the next two instructions: the one about to run,
                // and the one after it (a `call`'s return site). Only reached
                // when not at an inline-frame start, matching the original
                // guard order.
                let instructions = disassembler::disassemble(&self.process, 2, None)?;
                if instructions.len() == 2 && instructions[0].text.starts_with("call") {
                    // Step over the callee by running to the return site.
                    self.run_over_to(instructions[1].address)?
                } else {
                    // An ordinary instruction: just single-step it. There is no
                    // target address to check, so any non-step stop ends here.
                    let reason = self.process.step_instruction()?;
                    if reason.is_step() {
                        ControlFlow::Continue(reason)
                    } else {
                        ControlFlow::Break(reason)
                    }
                }
            };

            // A `Break` means the inferior stopped for something other than the
            // clean step we intended; surface that reason immediately.
            let reason = match outcome {
                ControlFlow::Break(reason) => return Ok(reason),
                ControlFlow::Continue(reason) => reason,
            };

            // Finished once the PC reaches a genuinely different source line. An
            // `end_sequence` row carries no real line, so we step past it, and a
            // PC with no covering line entry at all also ends the walk.
            match self.line_snapshot_at_pc()? {
                None => return Ok(reason),
                Some(current)
                    if Some(current.line) != origin.map(|o| o.line) && !current.end_sequence =>
                {
                    return Ok(reason);
                }
                Some(_) => {}
            }
        }
    }

    /// Run the inferior until the function the selected frame is in returns.
    ///
    /// An inlined frame has no return address of its own. Its code ends at its
    /// high PC, so running there leaves it.
    ///
    /// A physical frame resumes at the `rip` the unwinder rebuilt for its
    /// caller. That address is right wherever the PC is, a function's entry
    /// instruction included, where `rbp` still holds the caller's frame
    /// pointer.
    ///
    /// One run to that address is not always enough. Every active frame of a
    /// recursive function shares a return address, so the first stop there can
    /// be a deeper frame returning into the frame we are leaving. The run
    /// repeats until the stack is shorter than it was. Any other stop - a
    /// breakpoint, a signal, an exit - ends the step and is reported as it is.
    pub fn step_out(&mut self) -> Result<StopReason> {
        let stack = &self.state.stack;
        let inline_stack = stack.inline_stack_at_pc(&self.state, &self.process)?;
        let has_inline_frames = inline_stack.len() > 1;
        // Short-circuits before the `- 1` below, which would otherwise
        // underflow when `inline_stack` is empty (e.g. no DWARF info at all).
        let is_at_inline_frame =
            has_inline_frames && stack.get_inline_height() < (inline_stack.len() - 1) as u32;
        if is_at_inline_frame {
            let current_frame =
                &inline_stack[inline_stack.len() - stack.get_inline_height() as usize - 1];
            let return_address = current_frame
                .high_pc()?
                .to_virt_address()
                .ok_or(anyhow!("Failed to get return address"))?;
            return self.process.run_until_address(return_address);
        }

        // Where the caller resumes, and how deep the stack is now. The borrow
        // of the frame list ends with this block: resuming the inferior
        // unwinds again, which takes the list mutably.
        let caller = {
            let frames = stack.frames();
            match frames.get(stack.current_frame_index() + 1) {
                Some(caller) => {
                    let RegisterValue::U64(return_address) =
                        caller.registers().get_register_value(RegisterId::rip)?
                    else {
                        return Err(anyhow!("Unexpected register value type for rip"));
                    };
                    Some((VirtAddress::new(return_address as usize), frames.len()))
                }
                // The unwinder has no caller for the selected frame: either it
                // found no frames at all, or that frame is the outermost one
                // it reached.
                None => None,
            }
        };
        let Some((return_address, frame_count)) = caller else {
            return self.step_out_via_frame_pointer();
        };

        loop {
            let reason = self.process.run_until_address(return_address)?;
            // Stopped for something other than arriving at the return address.
            if !reason.is_step() {
                return Ok(reason);
            }
            // A frame is gone, so this stop is in the caller rather than in a
            // deeper frame of a recursive function returning to the same
            // address.
            if self.state.stack.frames().len() < frame_count {
                return Ok(reason);
            }
        }
    }

    /// Run the inferior until the current function returns, taking the return
    /// address from the frame pointer: the `push rbp` of a standard prologue
    /// leaves it at `rbp + 8`.
    ///
    /// This is the fallback for a stop the unwinder cannot walk: a binary with
    /// no debug info, a PC outside the main executable, or the outermost frame
    /// of a backtrace that ended at one of those. It holds only where the
    /// current function has already set `rbp` up, so not on its first
    /// instructions, and only in code the compiler built with a frame pointer.
    /// It also ignores which frame the user has selected.
    fn step_out_via_frame_pointer(&mut self) -> Result<StopReason> {
        let RegisterValue::U64(frame_pointer) = self
            .process
            .get_registers()
            .get_register_value(RegisterId::rbp)?
        else {
            return Err(anyhow!("Unexpected register value type for rbp"));
        };
        let saved = frame_pointer
            .checked_add(8)
            .context("Frame pointer is at the top of the address space")?;
        let bytes = self
            .process
            .read_memory(VirtAddress::new(saved as usize), 8)?;
        let return_address = u64::from_le_bytes(
            bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow!("Short read of the saved return address"))?,
        );
        self.process
            .run_until_address(VirtAddress::new(return_address as usize))
    }

    pub fn line_entry_at_pc(&self) -> Result<Option<LineTableEntry<'_>>> {
        // No debug info, or a PC outside the main ELF (e.g. in a shared
        // library), just means there is no line entry to report.
        let Some(dwarf) = self.state.dwarf.as_ref() else {
            return Ok(None);
        };
        let Some(pc) = self.process.get_pc()?.to_file_address(&self.state.elf) else {
            return Ok(None);
        };

        if let Some((entry, _iterator)) = dwarf.get_line_entry_at_address(pc)? {
            return Ok(Some(entry));
        }
        return Ok(None);
    }

    pub fn breakpoints(&self) -> &[Breakpoint] {
        &self.breakpoints
    }

    pub fn find_breakpoint(&self, id: BreakpointId) -> Option<&Breakpoint> {
        self.breakpoints.iter().find(|bp| bp.id == id)
    }

    /// Sets a new breakpoint at `address`, planting a single breakpoint site
    /// there, and returns the new breakpoint's ID.
    pub fn set_address_breakpoint(
        &mut self,
        address: VirtAddress,
        is_hardware: bool,
    ) -> Result<BreakpointId> {
        let id = get_next_breakpoint_id();
        let site_id = self
            .process
            .create_breakpoint_site(address, true, is_hardware, Some(id))?
            .id();
        self.breakpoints.push(Breakpoint {
            id,
            is_hardware,
            enabled: true,
            site_ids: vec![site_id],
            metadata: BreakpointMetadata::Address { address },
        });
        Ok(id)
    }

    /// All known function names in the target binary, combining DWARF debug info
    /// (unmangled by construction) and the ELF symbol table (both mangled and,
    /// where demangling succeeded, demangled forms), deduplicated. Intended for
    /// completion/suggestion purposes.
    pub fn all_function_names(&self) -> Vec<String> {
        let mut names: std::collections::HashSet<String> = std::collections::HashSet::new();
        if let Some(dwarf) = &self.state.dwarf {
            names.extend(dwarf.function_names().map(String::from));
        }
        names.extend(
            self.state
                .elf
                .function_names()
                .filter_map(|n| n.to_str().ok().map(String::from)),
        );
        names.into_iter().collect()
    }

    /// Ranks all known function names by edit distance to `query` and returns the
    /// closest ones, for "did you mean" suggestions on a failed lookup. Names too
    /// far from `query` to plausibly be a typo are excluded.
    fn suggest_function_names(&self, query: &str, max_suggestions: usize) -> Vec<String> {
        let max_distance = (query.chars().count() / 2).max(2);
        // Score borrowed names directly (no `all_function_names()` dedup/copy) so
        // only the handful actually returned get allocated as owned `String`s.
        let dwarf_names = self.state.dwarf.iter().flat_map(|d| d.function_names());
        let elf_names = self
            .state
            .elf
            .function_names()
            .filter_map(|n| n.to_str().ok());
        let mut scored: Vec<(usize, &str)> = dwarf_names
            .chain(elf_names)
            .map(|name| (levenshtein_distance(query, name), name))
            .filter(|(distance, _)| *distance <= max_distance)
            .collect();
        scored.sort();
        scored.dedup_by(|a, b| a.1 == b.1); // dwarf/elf can index the same name twice
        scored
            .into_iter()
            .take(max_suggestions)
            .map(|(_, name)| name.to_string())
            .collect()
    }

    /// Sets a breakpoint on `function_name`, returning the new breakpoint's ID
    /// alongside whether its site skips the function's prologue.
    ///
    /// The prologue is skipped when DWARF line info is available to find the
    /// first post-prologue line. Without DWARF, the site falls back to the
    /// raw ELF symbol address (the function's very first instruction) — the
    /// caller may want to warn that the breakpoint will trip before the
    /// stack/argument setup code has run, unlike e.g. GDB, which analyzes the
    /// prologue's instructions to skip it even without debug info.
    pub fn set_function_breakpoint(&mut self, function_name: &str) -> Result<(BreakpointId, bool)> {
        let is_hardware = false;
        let found = Self::find_functions(&self.state, function_name)?;

        if found.dwarf_functions.is_empty() && found.elf_functions.is_empty() {
            let suggestions = self.suggest_function_names(function_name, 3);
            return Err(if suggestions.is_empty() {
                anyhow!(
                    "No function named '{function_name}' found in DWARF or the ELF symbol table"
                )
            } else {
                anyhow!(
                    "No function named '{function_name}' found in DWARF or the ELF symbol table. Did you mean: {}?",
                    suggestions.join(", ")
                )
            });
        }

        let prologue_skipped = !found.dwarf_functions.is_empty();
        let mut load_addresses = Vec::new();
        if !found.dwarf_functions.is_empty() {
            let dwarf = self
                .state
                .dwarf
                .as_ref()
                .ok_or(anyhow!("Failed to get dwarf handle"))?;
            for die in found.dwarf_functions {
                let Ok(low_pc) = die.low_pc() else {
                    continue;
                };
                // For an inlined subroutine, break at its start; otherwise skip
                // the prologue by breaking at the first line-table row after it.
                let file_address = if die.tag() == Some(DwTag::InlinedSubroutine) {
                    low_pc
                } else {
                    match dwarf.get_line_entry_at_address(low_pc)? {
                        Some((_entry, mut after)) => match after.next() {
                            Some(next) => next?.address(),
                            None => continue,
                        },
                        None => continue,
                    }
                };
                if let Some(load_address) = file_address.to_virt_address() {
                    load_addresses.push(load_address);
                }
            }
        } else {
            for (elf, sym) in found.elf_functions {
                let elf = elf.upgrade().ok_or(anyhow!("Elf handle no longer alive"))?;
                let file_address = FileAddress::new(&elf, sym.st_value as usize);
                if let Some(load_address) = file_address.to_virt_address() {
                    load_addresses.push(load_address);
                }
            }
        }

        let id = get_next_breakpoint_id();
        let mut site_ids = Vec::new();
        for load_address in load_addresses {
            // Two breakpoints (e.g. two independent `set_function_breakpoint`
            // calls on the same function) can resolve to the same address; a
            // process-level site can only be planted once per address, so
            // share the existing site rather than dropping this breakpoint's
            // claim on it.
            let site_id = match self
                .process
                .breakpoint_sites
                .iter()
                .find(|site| site.virtual_address() == load_address)
            {
                Some(existing) => existing.id(),
                None => self
                    .process
                    .create_breakpoint_site(load_address, true, is_hardware, Some(id))?
                    .id(),
            };
            site_ids.push(site_id);
        }

        if site_ids.is_empty() {
            return Err(anyhow!(
                "Could not resolve a load address for function '{function_name}'"
            ));
        }

        self.breakpoints.push(Breakpoint {
            id,
            is_hardware,
            enabled: true,
            site_ids,
            metadata: BreakpointMetadata::Function {
                name: function_name.to_string(),
            },
        });
        Ok((id, prologue_skipped))
    }

    /// Sets a breakpoint on `filepath:line_number`, planting a site at every
    /// line-table row matching that source location (there can be more than
    /// one, e.g. a line reached from multiple inlined call sites).
    ///
    /// A row that starts a function (no surrounding inline stack, and its
    /// address is exactly the function's `low_pc`) has its prologue skipped,
    /// the same way [`Target::set_function_breakpoint`] does.
    pub fn set_line_breakpoint(
        &mut self,
        filepath: &Path,
        line_number: usize,
    ) -> Result<BreakpointId> {
        let is_hardware = false;
        let dwarf = self
            .state
            .dwarf
            .as_ref()
            .ok_or(anyhow!("Failed to get dwarf handle"))?;

        let entries = dwarf.get_entries_by_line(filepath, line_number)?;
        if entries.is_empty() {
            return Err(anyhow!(
                "No line entries found for {}:{}",
                filepath.display(),
                line_number
            ));
        }

        let mut load_addresses = Vec::new();
        for entry in entries {
            let inline_stack = dwarf.inline_stack_at_address(entry.address());
            let no_inline_stack = inline_stack.len() == 1;
            let should_skip_prologue = no_inline_stack
                && (inline_stack[0].get_attr(DwAt::Ranges).is_some()
                    || inline_stack[0].get_attr(DwAt::LowPc).is_some())
                && inline_stack[0].low_pc()? == entry.address();

            let file_address = if should_skip_prologue {
                match dwarf.get_line_entry_at_address(entry.address())? {
                    // The iterator is positioned just after the covering
                    // entry, so its first item is the first post-prologue row.
                    Some((_entry, mut after)) => match after.next() {
                        Some(next) => next?.address(),
                        None => entry.address(),
                    },
                    None => entry.address(),
                }
            } else {
                entry.address()
            };

            if let Some(load_address) = file_address.to_virt_address() {
                load_addresses.push(load_address);
            }
        }

        if load_addresses.is_empty() {
            return Err(anyhow!(
                "Could not resolve a load address for {}:{}",
                filepath.display(),
                line_number
            ));
        }

        let id = get_next_breakpoint_id();
        let mut site_ids = Vec::new();
        for load_address in load_addresses {
            // Two entries (e.g. a line reached from two inlined call sites, or
            // two line-table rows for the same line that both skip their
            // prologue to the same post-prologue row) can resolve to the same
            // address; a process-level site can only be planted once per
            // address, so share the existing site rather than erroring out.
            let site_id = match self
                .process
                .breakpoint_sites
                .iter()
                .find(|site| site.virtual_address() == load_address)
            {
                Some(existing) => existing.id(),
                None => self
                    .process
                    .create_breakpoint_site(load_address, true, is_hardware, Some(id))?
                    .id(),
            };
            // Only record each site once against this breakpoint, even if
            // multiple entries resolved to it above.
            if !site_ids.contains(&site_id) {
                site_ids.push(site_id);
            }
        }

        self.breakpoints.push(Breakpoint {
            id,
            is_hardware,
            enabled: true,
            site_ids,
            metadata: BreakpointMetadata::Line {
                path: filepath.to_path_buf(),
                line: line_number,
            },
        });
        Ok(id)
    }

    pub fn remove_breakpoint(&mut self, id: BreakpointId) -> Result<()> {
        let position = self
            .breakpoints
            .iter()
            .position(|bp| bp.id == id)
            .ok_or_else(|| anyhow!("Breakpoint with ID {} not found", id))?;
        let site_ids = self.breakpoints[position].site_ids.clone();
        self.breakpoints.remove(position);
        for site_id in site_ids {
            // A site can be shared with another breakpoint (e.g. two function
            // breakpoints resolving to the same address); only tear it down
            // once nothing else references it.
            if !self.site_in_use(site_id) {
                self.process.remove_breakpoint_by_id(site_id)?;
            }
        }
        Ok(())
    }

    pub fn enable_breakpoint(&mut self, id: BreakpointId) -> Result<()> {
        let position = self
            .breakpoints
            .iter()
            .position(|bp| bp.id == id)
            .ok_or_else(|| anyhow!("Breakpoint with ID {} not found", id))?;
        self.breakpoints[position].enabled = true;
        for site_id in self.breakpoints[position].site_ids.clone() {
            self.process.enable_breakpoint_by_id(site_id)?;
        }
        Ok(())
    }

    pub fn disable_breakpoint(&mut self, id: BreakpointId) -> Result<()> {
        let position = self
            .breakpoints
            .iter()
            .position(|bp| bp.id == id)
            .ok_or_else(|| anyhow!("Breakpoint with ID {} not found", id))?;
        self.breakpoints[position].enabled = false;
        for site_id in self.breakpoints[position].site_ids.clone() {
            // Leave the underlying site armed if some other, still-enabled
            // breakpoint also depends on it.
            if !self.site_wanted_enabled_by_other(site_id, id) {
                self.process.disable_breakpoint_by_id(site_id)?;
            }
        }
        Ok(())
    }

    /// Whether the user has this breakpoint enabled. Tracked independently of
    /// the underlying sites' state since a site can be shared with another,
    /// independently enabled/disabled breakpoint.
    pub fn is_breakpoint_enabled(&self, id: BreakpointId) -> Result<bool> {
        let bp = self
            .find_breakpoint(id)
            .ok_or_else(|| anyhow!("Breakpoint with ID {} not found", id))?;
        Ok(bp.enabled)
    }

    fn site_in_use(&self, site_id: StopPointId) -> bool {
        self.breakpoints
            .iter()
            .any(|bp| bp.site_ids.contains(&site_id))
    }

    fn site_wanted_enabled_by_other(&self, site_id: StopPointId, excluding: BreakpointId) -> bool {
        self.breakpoints
            .iter()
            .any(|bp| bp.id != excluding && bp.enabled && bp.site_ids.contains(&site_id))
    }

    /// The virtual address of each site backing `id`.
    pub fn breakpoint_addresses(&self, id: BreakpointId) -> Result<Vec<VirtAddress>> {
        let bp = self
            .find_breakpoint(id)
            .ok_or_else(|| anyhow!("Breakpoint with ID {} not found", id))?;
        Ok(self.addresses_of(bp))
    }

    /// The virtual address of each site backing `bp`. Prefer this over
    /// [`Target::breakpoint_addresses`] when the caller already holds a
    /// `&Breakpoint` (e.g. from iterating [`Target::breakpoints`]), to skip
    /// re-scanning `self.breakpoints` for the ID.
    pub fn addresses_of(&self, bp: &Breakpoint) -> Vec<VirtAddress> {
        bp.site_ids
            .iter()
            .filter_map(|site_id| {
                self.process
                    .breakpoint_sites
                    .iter()
                    .find(|s| s.id() == *site_id)
                    .map(|s| s.virtual_address())
            })
            .collect()
    }

    /// The source language of the code at `address`, per the DWARF compile unit
    /// containing it. `None` without DWARF, or if no compile unit covers it.
    pub fn language_at(&self, address: VirtAddress) -> Option<SourceLanguage> {
        let file_address = address.to_file_address(&self.state.elf)?;
        self.state.dwarf.as_ref()?.language_at_address(file_address)
    }

    /// The demangled name of the function symbol containing `address`, e.g.
    /// `print_type(int)` for a C++ overload, or `None` if no symbol covers it.
    /// Demangling follows the source language at `address`; other languages
    /// (and code without DWARF) keep the raw symbol name.
    pub fn function_signature_at(&self, address: VirtAddress) -> Option<String> {
        let file_address = address.to_file_address(&self.state.elf)?;
        let symbol = self.state.elf.get_symbol_containing_address(file_address)?;
        let name = self
            .state
            .elf
            .get_string(symbol.st_name as usize)?
            .to_str()
            .ok()?;
        let demangled = match self.language_at(address) {
            Some(SourceLanguage::Cpp) => demangle_cpp(name),
            Some(SourceLanguage::Rust) => demangle_rust(name),
            _ => None,
        };
        Some(demangled.unwrap_or_else(|| name.to_string()))
    }

    /// The plain name of the function containing `address`, e.g. `pet_cat`.
    /// `None` if nothing names it.
    ///
    /// DWARF comes first: the `DW_AT_name` of the `DW_TAG_subprogram` whose
    /// ranges cover `address`. That names a function the symbol table may
    /// not, such as a `static` one, and it is the name as written in the
    /// source rather than a mangled symbol. Without DWARF for the address,
    /// this falls back to the ELF symbol table, taking the name of the
    /// `STT_FUNC` symbol that contains it.
    ///
    /// Inlined calls are not considered. The DWARF lookup matches only
    /// concrete subprograms, so an address inside inlined code is named after
    /// the function the code was inlined into. Use
    /// [`crate::stack::StackFrame::function`] where the inlined name is
    /// wanted.
    ///
    /// Unlike [`Target::function_signature_at`] this is the bare name with no
    /// parameter list, and it is not demangled.
    pub fn function_name_at_address(&self, address: VirtAddress) -> Option<String> {
        let file_address = address.to_file_address(&self.state.elf)?;
        let dwarf_name = self
            .state
            .dwarf
            .as_ref()
            .and_then(|dwarf| dwarf.function_containing_address(file_address))
            .and_then(|function| function.name());
        if let Some(name) = dwarf_name {
            return Some(name);
        }
        let symbol = self.state.elf.get_symbol_containing_address(file_address)?;
        // The low nibble of `st_info` is the symbol type. Anything but a
        // function (a data object, a section, a file) does not name one.
        if symbol.st_info & 0xf != elf::abi::STT_FUNC {
            return None;
        }
        Some(
            self.state
                .elf
                .get_string(symbol.st_name as usize)?
                .to_str()
                .ok()?
                .to_string(),
        )
    }

    /// Takes `&TargetState` rather than `&self` so that, at call sites, the
    /// returned `Die`s (which borrow from `state.dwarf`) don't lock down the
    /// whole `Target` — callers still need `&mut self.process` afterwards to
    /// plant breakpoint sites at the addresses found here.
    fn find_functions<'dw>(
        state: &'dw TargetState,
        name: &str,
    ) -> Result<FunctionSearchResult<'dw>> {
        let dwarf_found = state
            .dwarf
            .as_ref()
            .map(|dwarf| dwarf.find_functions(name))
            .unwrap_or_default();

        if dwarf_found.is_empty() {
            let name = std::ffi::CString::new(name).context("Function name contains a nul byte")?;
            let elf_functions = state
                .elf
                .get_symbols_with_name(&name)
                .into_iter()
                .map(|sym| (Rc::downgrade(&state.elf), *sym))
                .collect();
            Ok(FunctionSearchResult {
                dwarf_functions: Vec::new(),
                elf_functions,
            })
        } else {
            Ok(FunctionSearchResult {
                dwarf_functions: dwarf_found,
                elf_functions: Vec::new(),
            })
        }
    }
}

impl TargetState {
    pub fn get_pc_file_address(&self, process: &Process) -> Result<FileAddress<'_>> {
        let virt_address = process.get_pc()?;
        virt_address
            .to_file_address(&self.elf)
            .ok_or(anyhow!("Failed to convert virt_address to file_address"))
    }

    pub fn notify_stop(&self, process: &Process, _reason: &StopReason) -> Result<()> {
        self.stack.unwind(self, process)
    }
}

impl Breakpoint {
    pub fn id(&self) -> BreakpointId {
        self.id
    }

    pub fn is_function_breakpoint(&self) -> bool {
        matches!(self.metadata, BreakpointMetadata::Function { .. })
    }

    pub fn is_hardware(&self) -> bool {
        self.is_hardware
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn site_ids(&self) -> &[StopPointId] {
        &self.site_ids
    }

    /// Human-readable description of what this breakpoint was set on, e.g.
    /// `function 'main'`, `foo.cpp:10`, or `address 0x1234`.
    pub fn description(&self) -> String {
        match &self.metadata {
            BreakpointMetadata::Function { name } => format!("function '{}'", name),
            BreakpointMetadata::Line { path, line } => format!("{}:{}", path.display(), line),
            BreakpointMetadata::Address { address } => format!("address {}", address),
        }
    }
}
