/////////////////////////////////////////
use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};
/////////////////////////////////////////
use anyhow::{Context, Result};
use colored::Colorize;
use nix::sys::signal::Signal;
use nix::sys::wait::WaitStatus;
use rustyline::{
    Config, Helper, completion::Completer, highlight::Highlighter, hint::Hinter,
    history::DefaultHistory, validate::Validator,
};
/////////////////////////////////////////
use crate::command::{
    self, Command, CommandCategory, disassemble_command::print_source,
    get_completions_with_function_names, get_description_for_help,
};
use libsdb::{
    Sysno,
    process::{HardwareStopPointId, StopReason},
    target::Target,
};
/////////////////////////////////////////

pub struct Application {
    history_file: PathBuf,
    loop_running: bool,
    target: Target,
}

struct CustomHelper {
    function_names: std::rc::Rc<ptrie::Trie<u8, String>>,
}

impl Validator for CustomHelper {}

impl Highlighter for CustomHelper {
    fn highlight_hint<'h>(&self, hint: &'h str) -> Cow<'h, str> {
        // Highlight the hint with ANSI color
        // Detect if the the terminal supports colors
        let colorized = hint.blue();
        Cow::Owned(colorized.to_string())
    }
}

impl Hinter for CustomHelper {
    type Hint = String;
    fn hint(&self, line: &str, _pos: usize, _ctx: &rustyline::Context<'_>) -> Option<Self::Hint> {
        let (parse_nodes, remaining_tokens) = crate::command::try_traverse_command_tree(line);
        if !remaining_tokens.is_empty() {
            // If there are remaining tokens, we can't provide a hint
            return None;
        }
        if let Some(last_char) = line.chars().last() {
            if !last_char.is_whitespace() {
                // If the last character is not whitespace, we can't provide a hint
                return None;
            }
        }
        let last_node = match parse_nodes.last() {
            Some(n) => n,
            None => return None,
        };
        // Option hinting
        if last_node.metadata.options.len() > 0 {
            // This command has options, so we can provide a hint
            let specified_options = &last_node.parsed_options;
            return Some(
                last_node
                    .metadata
                    .options
                    .iter()
                    .filter(|option| {
                        // Filter out options that are already specified
                        !specified_options
                            .iter()
                            .any(|(option_name, _)| option.aliases.contains(&option_name.as_str()))
                    })
                    .map(|option| option.hint)
                    .collect::<Vec<_>>()
                    .join(" | "),
            );
        }
        // If the command itself has any hint, return that
        if let Some(hint_list) = last_node.metadata.hint {
            if remaining_tokens.len() < hint_list.len() && line.ends_with(char::is_whitespace) {
                return Some(hint_list[remaining_tokens.len()..].join(" ").to_string());
            }
        }
        // Subcommand hinting
        if last_node.metadata.subcommands.len() > 0 {
            // This command has subcommands, so we can provide a hint
            return Some(
                last_node
                    .metadata
                    .subcommands
                    .iter()
                    .map(|subcommand| subcommand.name)
                    .collect::<Vec<_>>()
                    .join(" | "),
            );
        }
        return None;
    }
}

impl Completer for CustomHelper {
    type Candidate = String;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &rustyline::Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Self::Candidate>)> {
        let candidates = get_completions_with_function_names(line, &self.function_names);
        let white_space_pos = line[..pos].rfind(char::is_whitespace);
        if let Some(white_space_pos) = white_space_pos {
            return Ok((white_space_pos + 1, candidates));
        } else {
            return Ok((0, candidates));
        }
    }
}

impl Helper for CustomHelper {}

impl Application {
    pub fn new(target: Target) -> Self {
        Self {
            history_file: {
                match dirs::cache_dir() {
                    Some(cache_dir) => cache_dir.join(".sdb_history"),
                    None => PathBuf::from(".").join(".sdb_history"),
                }
            },
            target,
            loop_running: true,
        }
    }

    fn handle_help_command(&mut self, command: Command) -> Result<()> {
        let description = get_description_for_help(&command)?;
        println!("{}", description);
        Ok(())
    }

    // https://elixir.bootlin.com/linux/v4.5/source/include/uapi/linux/elf.h#L131
    // #define ELF_ST_TYPE(x) (((unsigned int) x) & 0xf)
    fn get_function_name_at(&self, pc: libsdb::address::VirtAddress) -> Result<Option<String>> {
        let file_addr = pc
            .to_file_address(&self.target.state.elf)
            .ok_or_else(|| anyhow::anyhow!("Failed to convert to file address"))?;
        self.target
            .state
            .elf
            .get_symbol_at_address(file_addr)
            .filter(|sym| sym.st_info & 0xf == elf::abi::STT_FUNC)
            .map(|sym| -> Result<String> {
                Ok(self
                    .target
                    .state
                    .elf
                    .get_string(sym.st_name as usize)
                    .context("Failed to get symbol name")?
                    .to_str()?
                    .to_string())
            })
            .transpose()
    }

    fn handle_stop_reason(&self, stop_reason: StopReason) -> Result<()> {
        match stop_reason.wait_status {
            WaitStatus::Exited(_, exit_status) => {
                println!("Process exited with status: {}", exit_status);
            }
            WaitStatus::Stopped(_, Signal::SIGTRAP) => {
                let pc = self.target.process.get_pc()?;
                let func_info = self
                    .get_function_name_at(pc)?
                    .map(|name| format!(" in {name}"))
                    .unwrap_or_default();

                match stop_reason.trap_type {
                    Some(libsdb::process::TrapType::SoftwareBreakpoint) => {
                        println!(
                            "Process stopped at software breakpoint{}. rip={}",
                            func_info, pc
                        );
                    }
                    Some(libsdb::process::TrapType::HardwareBreakpoint) => {
                        if let HardwareStopPointId::WatchpointId(id) =
                            self.target.process.get_current_hardware_stoppoint()?
                        {
                            let wp = self
                                .target
                                .process
                                .watchpoints
                                .iter()
                                .find(|wp| wp.id() == id)
                                .expect("Watchpoint not found");
                            println!(
                                "Process stopped at hardware watchpoint{}. rip={}, data={:#x}, previous_data={:#x}",
                                func_info,
                                pc,
                                wp.get_data().unwrap_or(0),
                                wp.get_previous_data().unwrap_or(0)
                            );
                        } else {
                            println!(
                                "Process stopped at hardware breakpoint{}. rip={}",
                                func_info, pc
                            );
                        }
                    }
                    Some(libsdb::process::TrapType::SingleStep) => {
                        println!("Single step{}", func_info);
                    }
                    Some(libsdb::process::TrapType::Syscall) => {
                        let Some(info) = stop_reason.syscall_info else {
                            println!("Process stopped at syscall (no info available)");
                            return Ok(());
                        };
                        let syscall = Sysno::from(info.number as i32);
                        if info.entry {
                            let libsdb::process::SyscallMetadata::EntryArgs(args) = info.metadata
                            else {
                                panic!("Expected EntryArgs metadata on syscall entry")
                            };
                            let formatted_args = args
                                .iter()
                                .map(|a| format!("0x{:x}", a))
                                .collect::<Vec<_>>()
                                .join(", ");
                            println!(
                                "Process stopped at syscall entry: {} (number={}) with args: ({})",
                                syscall, info.number, formatted_args
                            );
                        } else {
                            let libsdb::process::SyscallMetadata::ExitReturnValue(retval) =
                                info.metadata
                            else {
                                panic!("Expected ExitReturnValue metadata on syscall exit")
                            };
                            println!(
                                "Process stopped at syscall exit: {} (number={}) with return value: {}",
                                syscall, info.number, retval
                            );
                        }
                    }
                    _ => println!("Process stopped at unknown trap type."),
                }
            }
            WaitStatus::Stopped(_, signal) => {
                println!("Process stopped by signal: {}", signal);
            }
            WaitStatus::Signaled(_, signal, _) => {
                println!("Process terminated by signal: {}", signal);
            }
            WaitStatus::Continued(_pid) => {
                println!("Process continued.");
            }
            WaitStatus::StillAlive => {
                println!("Process is still alive.");
            }
            _ => {
                println!("Unhandled wait status: {:?}", stop_reason.wait_status);
            }
        }
        if self.target.process.get_state() == libsdb::process::ProcessHandleState::Stopped {
            self.print_code_location()?;
        }
        Ok(())
    }

    /// Shows where the selected frame is: the source around its line, or a
    /// disassembly of the current instruction when there is no source for it.
    ///
    /// A failure to resolve the source is reported and then treated as "no
    /// source", so this falls back to disassembly rather than failing. That
    /// keeps a stop report from failing just because the debug info is thin.
    /// An error here means the fallback itself could not be printed.
    fn print_code_location(&self) -> Result<()> {
        let location = match self.selected_frame_source() {
            Ok(location) => location,
            Err(error) => {
                println!("Could not resolve source location: {error:#}");
                None
            }
        };
        match location {
            Some((path, line)) => print_source(path, line, 3),
            None => command::disassemble_command::print_disassembly(
                &self.target.process,
                1,
                self.target.process.get_pc().ok(),
            ),
        }
    }

    /// The source file and line to show for the selected frame, or `None` when
    /// it has no source line.
    ///
    /// This reads the frame rather than the PC, so `up` and `down` move the
    /// display: only frame 0 sits at the PC, and every other frame sits at the
    /// call it is waiting on. The frame list also already accounts for
    /// inlining. Its hidden inline frames are the calls the PC has reached by
    /// address but not by source, and the innermost visible frame is stopped
    /// at the first of those calls, so its location is the call site rather
    /// than the line table's row for the PC.
    fn selected_frame_source(&self) -> Result<Option<(&Path, usize)>> {
        let state = &self.target.state;
        // Copy what is needed out of the frame, so the borrow of the frame
        // list ends here rather than being held across the lookup below.
        let Some((function, location)) = state.stack.current_frame().and_then(|frame| {
            let location = *frame.location()?;
            Some((frame.function(), location))
        }) else {
            return Ok(None);
        };
        // Line 0 marks compiler-generated code with no source line.
        if location.line() == 0 {
            return Ok(None);
        }
        let file = state
            .dwarf
            .as_ref()
            .and_then(|dwarf| dwarf.source_location_file(function, &location))
            .context("Failed to resolve source file for the selected frame")?;
        Ok(Some((file.path(), location.line() as usize)))
    }

    /// Prints the call stack, innermost visible frame first, marking the
    /// selected frame with `*`:
    ///
    /// ```text
    /// *[0]: 0x401146 pet_cat [inlined] scratch_ears
    ///  [1]: 0x40115a find_happiness
    ///  [2]: 0x401171 main
    /// ```
    ///
    /// The address is the frame's backtrace report address, so frame 0 shows
    /// the line the PC is on and every caller shows the call it is waiting on.
    /// The name is the concrete function containing that address; an inlined
    /// frame also shows the inlined function's own name, which is the one
    /// written at the call site in the source.
    ///
    /// The hidden inline frames are left out, as are frames past the end of
    /// the unwind: the walk stops at the first PC outside the executable, so
    /// a backtrace usually ends at `main` rather than at `_start`.
    ///
    /// Addresses are yellow and function names green, matching the
    /// disassembly and source listings. The selected frame's marker and name
    /// are bold. `colored` leaves text plain when stdout is not a terminal or
    /// `NO_COLOR` is set, so a piped or redirected backtrace carries no escape
    /// codes.
    fn print_backtrace(&self) -> Result<()> {
        if self.target.process.get_state() != libsdb::process::ProcessHandleState::Stopped {
            println!("The process is not stopped, so it has no call stack.");
            return Ok(());
        }
        let stack = &self.target.state.stack;
        let frames = stack.frames();
        if frames.is_empty() {
            println!("No stack frames: the program counter is outside the executable's code.");
            return Ok(());
        }
        let selected = stack.current_frame_index();
        for (index, frame) in frames.iter().enumerate() {
            let address = frame.backtrace_report_address();
            let name = self
                .target
                .function_name_at_address(address)
                .unwrap_or_else(|| "<unknown>".to_string());
            let is_selected = index == selected;
            // Bold is what sets the selected frame apart, so `*` reads as the
            // marker it is even where the terminal's green and bright green
            // look alike.
            let paint_name = |name: &str| {
                if is_selected {
                    name.green().bold()
                } else {
                    name.green()
                }
            };
            let marker = if is_selected {
                "*".bold()
            } else {
                " ".normal()
            };
            let mut line = format!(
                "{marker}[{index}]: {} {}",
                address.to_string().yellow(),
                paint_name(&name)
            );
            if frame.is_inlined() {
                // `function_name_at_address` names the concrete function the
                // call was inlined into, which is the same for every frame of
                // this physical frame. The DIE carries the inlined function's
                // own name, which is what distinguishes them.
                let inlined_name = self
                    .target
                    .state
                    .dwarf
                    .as_ref()
                    .and_then(|dwarf| dwarf.die_at(frame.function()).ok())
                    .and_then(|die| die.name())
                    .unwrap_or_else(|| "<unknown>".to_string());
                line += &format!(" {} {}", "[inlined]".magenta(), paint_name(&inlined_name));
            }
            println!("{line}");
        }
        Ok(())
    }

    fn handle_command(&mut self, command: Command) -> Result<()> {
        let last_in_chain = command
            .parsed_nodes
            .last()
            .expect("No command in parse chain");
        let category = last_in_chain
            .metadata
            .category
            .expect("Command category should always be present");
        match category {
            CommandCategory::Exit => {
                println!("Exiting the debugger.");
                self.loop_running = false;
                Ok(())
            }
            CommandCategory::Run | CommandCategory::Continue => {
                if self.target.process.get_state() == libsdb::process::ProcessHandleState::Exited {
                    println!("Process has exited. Restarting...");
                    self.target.process.restart_process()?;
                }
                self.target.process.resume_process().unwrap_or_else(|e| {
                    // Not a hard error, just print and continue
                    println!("Failed to resume process: {}", e);
                });
                let stop_reason = self.target.process.wait_on_signal(None)?;
                self.handle_stop_reason(stop_reason)?;
                Ok(())
            }
            CommandCategory::DumpChildOutput => {
                self.target
                    .process
                    .print_child_output()
                    .unwrap_or_else(|e| {
                        // Not a hard error, just print and continue
                        println!("Failed to print child output: {}", e);
                    });
                Ok(())
            }
            CommandCategory::Help => self.handle_help_command(command),
            CommandCategory::Register(cmd) => {
                cmd.handle_command(last_in_chain.metadata, command.args, &mut self.target)
            }
            CommandCategory::Breakpoint(cmd) => {
                cmd.handle_command(last_in_chain.metadata, command.args, &mut self.target)
            }
            CommandCategory::StepIn => {
                let stop_reason = self.target.step_in()?;
                self.handle_stop_reason(stop_reason)?;
                Ok(())
            }
            CommandCategory::Memory(cmd) => {
                cmd.handle_command(command.args, &mut self.target.process)
            }
            CommandCategory::Disassemble => {
                crate::command::disassemble_command::handle_command(&command, &self.target.process)
            }
            CommandCategory::Watchpoint(watchpoint_command_category) => watchpoint_command_category
                .handle_command(
                    &last_in_chain.metadata,
                    command.args,
                    &mut self.target.process,
                ),
            CommandCategory::Catchpoint(catchpoint_command_category) => {
                catchpoint_command_category.handle_command(command.args, &mut self.target.process)
            }
            CommandCategory::StepSingleInstruction => {
                let stop_reason = self.target.process.step_instruction()?;
                self.handle_stop_reason(stop_reason)?;
                Ok(())
            }
            CommandCategory::StepOver => {
                let stop_reason = self.target.step_over()?;
                self.handle_stop_reason(stop_reason)?;
                Ok(())
            }
            CommandCategory::StepOut => {
                let stop_reason = self.target.step_out()?;
                self.handle_stop_reason(stop_reason)?;
                Ok(())
            }
            CommandCategory::Up => {
                self.target.state.stack.up()?;
                self.print_code_location()?;
                Ok(())
            }
            CommandCategory::Down => {
                self.target.state.stack.down()?;
                self.print_code_location()?;
                Ok(())
            }
            CommandCategory::Backtrace => self.print_backtrace(),
        }
    }

    pub fn main_loop(&mut self) -> Result<()> {
        let mut function_names = ptrie::Trie::new();
        for name in self.target.all_function_names() {
            function_names.insert(name.bytes(), name.clone());
        }
        let function_names = std::rc::Rc::new(function_names);

        let mut rl = rustyline::Editor::<CustomHelper, DefaultHistory>::with_config(
            Config::builder().build(),
        )?;
        rl.set_helper(Some(CustomHelper { function_names }));
        if rl.load_history(&self.history_file).is_ok() {
            println!("History loaded from: {}", self.history_file.display());
        } else {
            println!("No history file found, starting fresh.");
        }
        let mut last_line = String::new();
        while self.loop_running {
            let readline = rl.readline("(sdb) ");
            match readline {
                Ok(mut line) => {
                    if line.trim().is_empty() {
                        // If the line is empty, use the last line. This is useful for repeating the last command by pressing Enter.
                        line = last_line;
                    }
                    rl.add_history_entry(line.as_str())?;
                    match crate::command::parse(&line) {
                        Ok(command) => {
                            if let Err(err) = self.handle_command(command) {
                                eprintln!("Error handling command: {}", err);
                            }
                        }
                        Err(err) => {
                            eprintln!("Error parsing command: {}", err);
                        }
                    }
                    last_line = line; // Store the last line for potential reuse
                }
                Err(rustyline::error::ReadlineError::Interrupted) => {
                    self.target.process.stop_process()?;
                }
                Err(rustyline::error::ReadlineError::Eof) => {
                    println!("Ctrl-D pressed, exiting...");
                    self.loop_running = false;
                }
                Err(err) => {
                    eprintln!("Error reading line: {}", err);
                    self.loop_running = false;
                }
            }
        }
        rl.save_history(&self.history_file)?;

        anyhow::Ok(())
    }
}
