/////////////////////////////////////////
use anyhow::Result;
/////////////////////////////////////////
use crate::command::CommandMetadata;
use libsdb::{
    process::Registers,
    register_info::{REGISTER_INFO_TABLE, RegisterInfo, RegisterValue, get_register_info_by_name},
    target::Target,
};
/////////////////////////////////////////

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegisterCommandCategory {
    Read,
    Write,
}

impl RegisterCommandCategory {
    /// Prints the registers of the frame the user has selected with `up` and
    /// `down`, which is the innermost one until they move.
    ///
    /// The live registers of the process are used instead when the stack holds
    /// no frames. That happens when the PC is outside the main executable or
    /// the target has no DWARF, where there is nothing to unwind but the
    /// registers are still worth showing.
    pub fn handle_register_read_command(
        &self,
        metadata: &CommandMetadata,
        args: Vec<String>,
        target: &Target,
    ) -> Result<()> {
        // Held in a local so that the borrow of the frame list outlives the
        // printing below.
        let frame_registers = target.state.stack.current_registers();
        let registers = match frame_registers.as_deref() {
            Some(registers) => registers,
            None => target.process.get_registers(),
        };
        if args.is_empty() || args[0] == "all" {
            // Print all registers
            REGISTER_INFO_TABLE.iter().for_each(|register_info| {
                println!("{}", describe_register(registers, register_info));
            });
            Ok(())
        } else if args.len() == 1 {
            // Print specific register
            let register_name = args[0].as_str();
            let register_info = match get_register_info_by_name(register_name) {
                Some(info) => info,
                None => {
                    return Err(anyhow::anyhow!(
                        "Register '{}' not found in the register table",
                        register_name
                    ));
                }
            };
            if registers.is_undefined(register_info.id) {
                // The unwinder knows this frame has no value for the register,
                // rather than the read having gone wrong.
                let frame = match frame_registers.as_ref() {
                    Some(_) => format!(" in frame {}", target.state.stack.current_frame_index()),
                    None => String::new(),
                };
                return Err(anyhow::anyhow!(
                    "Register '{}' is undefined{}",
                    register_info.name,
                    frame
                ));
            }
            let register_value = registers.get_register_value(register_info.id)?;
            println!("{}: {}", register_info.name, register_value);
            Ok(())
        } else {
            // Invalid command usage
            return Err(anyhow::anyhow!(
                "Invalid command usage {}",
                metadata.description
            ));
        }
    }

    pub fn handle_register_write_command(
        &self,
        metadata: &CommandMetadata,
        args: Vec<String>,
        target: &mut Target,
    ) -> Result<()> {
        if args.len() != 2 {
            return Err(anyhow::anyhow!(
                "Invalid command usage {}",
                metadata.description
            ));
        }
        let register_name = &args[0];
        let register_info = match get_register_info_by_name(register_name) {
            Some(info) => info,
            None => {
                return Err(anyhow::anyhow!(
                    "Register '{}' not found in the register table",
                    register_name
                ));
            }
        };
        let register_value = RegisterValue::parse(&args[1], register_info)?;
        target.process.write_register_value(
            register_info.id,
            register_value,
            libsdb::process::RegisterCommitStatus::CommitToInferior,
        )
    }
}

/// One `name: value` line for a register listing.
///
/// A register that cannot be read does not stop the listing. An undefined one
/// reads as `<undefined>`: the unwinder found a CFI rule saying this frame has
/// no value for it. Any other failure is reported in place, so the remaining
/// registers still print.
fn describe_register(registers: &Registers, register_info: &RegisterInfo) -> String {
    match registers.get_register_value(register_info.id) {
        Ok(value) => format!("{}: {}", register_info.name, value),
        Err(_) if registers.is_undefined(register_info.id) => {
            format!("{}: <undefined>", register_info.name)
        }
        Err(err) => format!("{}: <failed to read: {}>", register_info.name, err),
    }
}

impl RegisterCommandCategory {
    pub fn handle_command(
        &self,
        metadata: &CommandMetadata,
        args: Vec<String>,
        target: &mut Target,
    ) -> Result<()> {
        match self {
            RegisterCommandCategory::Read => {
                self.handle_register_read_command(metadata, args, target)
            }
            RegisterCommandCategory::Write => {
                self.handle_register_write_command(metadata, args, target)
            }
        }
    }
}
