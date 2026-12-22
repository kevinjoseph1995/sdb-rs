use crate::dwarf_constants::{DwAt, DwCfa, DwEhPe, DwForm, DwLne, DwLns, DwTag};
use crate::elf::Elf;
use crate::language::SourceLanguage;
use crate::process::{Process, Registers};
use crate::register_info::{
    RegisterId, RegisterValue, get_register_info, get_register_info_by_dwarf_id,
};
use crate::{
    address::{FileAddress, VirtAddress},
    cursor::Cursor,
};
use anyhow::{Context, Result, anyhow};
use nix::NixPath;
use num_enum::TryFromPrimitive;
use std::cell::RefCell;
use std::iter::Peekable;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::{collections::HashMap, ffi::CStr};

/// Size of the DWARF v4 compile unit header in DWARF32 format:
/// unit_length (4) + version (2) + debug_abbrev_offset (4) + address_size (1).
pub const COMPILE_UNIT_HEADER_SIZE: usize = 11;

// --- Top-level DWARF handle
pub struct Dwarf {
    elf: Rc<Elf>,
    /// The compile units parsed from `.debug_info`.
    ///
    /// `compile_units` and `line_tables` are always the same length, and
    /// entries at the same index are tied together: `line_tables[i]` is the
    /// line table for `compile_units[i]` (or `None` when that compile unit has
    /// no line program). This parallel-vector design deviates from the book,
    /// which nests the line table inside the compile unit, but it keeps the
    /// lifetimes easier to work with and reason about at the `Dwarf` level.
    compile_units: Vec<CompileUnit>,
    /// The line table for each compile unit, indexed in lockstep with
    /// `compile_units`. See the note on `compile_units`.
    line_tables: Vec<Option<LineTable>>,
    function_index: HashMap<String, Vec<IndexEntry>>,
    abbrev_table_cache: RefCell<HashMap<usize, Rc<AbbrevTable>>>,
    /// Call frame information from `.eh_frame_hdr` / `.eh_frame`.
    cfi: CallFrameInformation,
}

pub struct CompileUnit {
    abbrev_offset: usize,
    /// Start offset of this CU (including its header) within the .debug_info section.
    /// Used to resolve `DW_FORM_ref_addr` references that point into other CUs.
    debug_info_offset: usize,
    /// Range of this CU's DIE bytes within the `.debug_info` section, with the
    /// [`COMPILE_UNIT_HEADER_SIZE`]-byte header already stripped. All offsets stored
    /// in this module (DIE `position`/`next`, `attr_locations`) are indices into the
    /// slice this range resolves to (see [`Dwarf::cu_data`]).
    data_range: std::ops::Range<usize>,
}

/// A lifetime-free handle to a DIE: which CU it is in and where it starts.
///
/// Unlike [`Die`], this holds no borrow of [`Dwarf`], so it can be stored in
/// structures that live next to the `Dwarf` (such as the stack frames in
/// `TargetState`). Turn it back into a [`Die`] with [`Dwarf::die_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DieRef {
    /// Index into [`Dwarf::compile_units`] of the CU that owns the DIE.
    cu_index: usize,
    /// Offset of the DIE within that CU's `data`.
    offset: usize,
}

struct IndexEntry {
    /// Index into [`Dwarf::compile_units`] of the owning CU.
    cu_index: usize,
    /// Offset of the DIE within that CU's `data`.
    offset: usize,
}

// --- Debugging Information Entries
pub enum Die<'dw> {
    Null(
        usize, /* Offset of the start of this DIE within the CU's `data` */
    ),
    NonNull(DiePayload<'dw>),
}

pub struct DiePayload<'dw> {
    /// Offset of the start of this DIE within the CU's `data`.
    position: usize,
    /// Offset (within the CU's `data`) of either the next sibling or the
    /// first child of this DIE.
    next: usize,
    /// Index into [`Dwarf::compile_units`] of the CU that owns this Die.
    cu_index: usize,
    /// abbrev entry for this DIE
    abbrev: Rc<Abbrev>,
    /// Offsets within the CU's `data` where each attribute's value bytes live.
    attr_locations: Vec<usize>,
    /// Abbrev table
    abbrev_table: Rc<AbbrevTable>,
    /// Borrow of the owning Dwarf, for cross-CU references and abbrev lookups.
    dwarf: &'dw Dwarf,
}

pub struct DieChildrenIter<'dw> {
    cu_index: usize,
    abbrev_table: Rc<AbbrevTable>,
    current_offset: usize,
    done: bool,
    dwarf: &'dw Dwarf,
}

// --- Attributes

pub struct Attr<'dw> {
    form: u64,
    attr_type: u64,
    cu_index: usize,
    location_offset: usize, // Offset in the CU's `data`
    abbrev_table: Rc<AbbrevTable>,
    dwarf: &'dw Dwarf,
}

pub struct AttrSpec {
    attr: u64,
    form: u64,
}

// --- Abbreviations
pub struct Abbrev {
    code: u64,
    tag: u64,
    has_children: bool,
    attr_specs: Vec<AttrSpec>,
}

/// The .debug_abbrev section contains several abbreviation tables. Each compile
/// unit in the .debug_info section uses exactly one abbreviation table, but different
/// compile units may share the same table.
/// Maps byte offsets to another map, of integers to abbreviation entries.
pub type AbbrevTable = HashMap<u64 /* abbreviation code*/, Rc<Abbrev>>;

// --- Range list related types

pub struct RangeList<'elf> {
    elf: &'elf Elf,
    /// Offset of this range list within the `.debug_ranges` section.
    offset: usize,
    base_address: FileAddress<'elf>,
}

pub struct RangeListEntry<'elf> {
    low: FileAddress<'elf>,
    high: FileAddress<'elf>,
}

pub struct RangeListIterator<'elf> {
    elf: &'elf Elf,
    /// Offset of the range list within the `.debug_ranges` section.
    offset: usize,
    /// Position within the range list, relative to `offset`.
    position: usize,
    base_address: FileAddress<'elf>,
}

/// A place in the source: which file, and which line of it.
///
/// The file is an index into the `file_entries` of one compile unit's line
/// table, so turning it into a path needs that unit.
/// [`Dwarf::source_location_file`] does so, taking the unit from a [`DieRef`].
#[derive(Clone, Copy)]
pub struct SourceLocation {
    /// Index into LineTable::file_entries
    file_entry_index: usize,
    line: u64,
}

impl SourceLocation {
    /// The source line. Line 0 is DWARF's marker for generated code that
    /// belongs to no line of source.
    pub fn line(&self) -> u64 {
        self.line
    }
}

pub struct FileEntry {
    path: std::path::PathBuf,
    modification_time: usize,
    file_length: usize,
}

impl FileEntry {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn modification_time(&self) -> usize {
        self.modification_time
    }

    pub fn file_length(&self) -> usize {
        self.file_length
    }
}

struct LineTable {
    /// The range into .debug_line that stores the bytes of the stream of opcodes that follows the line-table header.
    data_range: std::ops::Range<usize>,
    default_is_statement: bool,
    /// The minimum value that special opcodes can add to the line register.
    line_base: i8,
    /// The range of values that special opcodes can add to the line register.
    line_range: u8,
    /// The number assigned to the first special opcode.
    opcode_base: u8,
    /// Retained after construction for debugging and future path-resolution
    /// needs; file paths (static and define_file) are already resolved into
    /// `file_entries`, so nothing reads these on the iteration path today.
    #[allow(dead_code)]
    include_directories: Vec<std::path::PathBuf>,
    /// The compilation directory (DW_AT_comp_dir of the owning CU's root DIE),
    /// used to resolve relative file paths — including those introduced by
    /// DW_LNE_define_file, which are collected up front at construction.
    #[allow(dead_code)]
    comp_dir: std::path::PathBuf,
    /// Static file list from the header followed by any files introduced by
    /// DW_LNE_define_file, appended in program order during construction so
    /// iteration can stay read-only.
    file_entries: Vec<FileEntry>,
}
#[derive(Clone)]
pub struct LineTableEntry<'elf> {
    /// Address of the machine instruction this row describes.
    address: FileAddress<'elf>,
    /// 1-based index into the line table's `file_entries` list identifying the
    /// source file. DWARF starts file numbering at 1.
    file_index: u64,
    /// Source line number (1-based; 0 means the instruction cannot be attributed
    /// to any source line).
    line: u64,
    /// Source column number (0 means the whole line / no column info).
    column: u64,
    /// Whether this row is a recommended breakpoint location (a statement boundary).
    is_stmt: bool,
    /// Whether this row starts a basic block.
    basic_block_start: bool,
    /// Whether this row is the end of a sequence of instructions, so `address` is
    /// the first byte past the sequence and the other fields carry no meaning.
    end_sequence: bool,
    /// Whether this row is a recommended breakpoint location just after a
    /// function's prologue.
    prologue_end: bool,
    /// Whether this row is a recommended breakpoint location just before a
    /// function's epilogue.
    epilogue_begin: bool,
    /// Discriminator distinguishing multiple blocks associated with the same
    /// source line.
    discriminator: u64,
    /// Resolved file entry for `file_index`, indexing into the owning
    /// [`LineTable::file_entries`].
    file_entry: Option<usize>,
}

struct LineTableIterator<'l, 'elf> {
    /// The table being iterated. Borrowed immutably: DW_LNE_define_file entries
    /// are collected once at construction, so iteration never mutates the table,
    /// and the emitted entries reference files by index into `file_entries`.
    line_table: &'l LineTable,
    /// The ELF owning the `.debug_line` bytes referenced by `line_table.data_range`.
    /// `LineTable` is stored owned inside `Dwarf`, so the iterator carries the
    /// `&Elf` instead, matching `RangeListIterator`.
    elf: &'elf Elf,
    // For the entire matrix entry to which it’s currently pointing
    current: LineTableEntry<'elf>,
    /// For the current state of the abstract machine registers
    registers: LineTableEntry<'elf>,
    /// A byte position inside the .debug_line section pointing to the data to parse next
    position: usize,
}

/// The parsed header of `.eh_frame_hdr`. Like `CompileUnit` and `LineTable`,
/// it stores offsets only; the section bytes are fetched from the `Elf` when needed.
#[derive(Clone, Copy)]
struct EhHdr {
    /// Offset of the binary search table within `.eh_frame_hdr`.
    search_table_offset: usize,
    /// Number of rows in the search table.
    count: usize,
    /// Pointer encoding used by every value in the search table.
    encoding: u8,
}

/// Call frame information, stored owned inside `Dwarf`. Methods take the
/// `&Elf` (or section bytes) they need as a parameter.
///
/// # The abstract unwind table
///
/// Conceptually, the CFI describes a table with one row per code address
/// range and one column per thing needed to unwind from that address:
///
/// | location | CFA        | rbx      | rbp      | ... | return address |
/// |----------|------------|----------|----------|-----|----------------|
/// | 0x1000   | rsp + 8    | same     | same     | ... | CFA - 8        |
/// | 0x1001   | rsp + 16   | same     | CFA - 16 | ... | CFA - 8        |
/// | 0x1004   | rbp + 16   | same     | CFA - 16 | ... | CFA - 8        |
///
/// The CFA column says how to compute the frame's CFA. Every other column
/// says how to recover that register's value in the caller: the same value,
/// a slot in memory relative to the CFA, or another register. Given a `pc`,
/// the row to use is the last one whose location is at or before it.
///
/// The table is never stored. A full table for every instruction would be
/// huge, and consecutive rows differ by only a rule or two. Instead, `.eh_frame`
/// holds a small instruction program for each function (the FDE), plus shared
/// defaults (the CIE). To get the row for a `pc`, `unwind` runs that program
/// from the start until the location passes `pc`. The `UnwindContext` is the
/// machine that runs it, and its `cfa_rule` and `register_rules` are the row
/// that the program has built up.
///
/// `.eh_frame_hdr` is a sorted index from function start address to FDE
/// offset. It lets us find the right FDE by binary search instead of
/// scanning `.eh_frame`.
pub(crate) struct CallFrameInformation {
    eh_hdr: EhHdr,
    /// Parsed CIEs keyed by their offset within `.eh_frame`.
    cie_cache: RefCell<HashMap<usize, Rc<CommonInformationEntry>>>,
}

struct CommonInformationEntry {
    /// Tunes the behavior of certain CFI instructions.
    code_alignment_factor: u64,
    /// Tunes the behavior of certain CFI instructions.
    data_alignment_factor: u64,
    fde_has_augmentation: bool,
    fde_pointer_encoding: u8,
    /// Range of the initial instructions within the `.eh_frame` section.
    instructions: Range<usize>,
}

/// A view of one FDE. It borrows from the ELF and is built on demand, never stored.
struct FrameDescriptionEntry<'e> {
    cie: Rc<CommonInformationEntry>,
    initial_location: FileAddress<'e>,
    address_range: u64,
    instruction_bytes: &'e [u8],
}

#[derive(Clone, Copy)]
enum CallFrameInformationRule {
    Undefined,
    Same,
    Offset(i64),
    ValOffset(i64),
    Register(u32),
}

/// How to compute the CFA (Canonical Frame Address) for a frame: the value
/// of DWARF register `reg` plus `offset`. For example, `rsp + 8` right after
/// a call, or `rbp + 16` once the frame pointer is set up. The CFA is the
/// stack pointer value in the caller before the call instruction ran.
/// `Offset` and `ValOffset` register rules are relative to it.
#[derive(Clone, Copy)]
struct CfaRegisterRule {
    /// DWARF register number, not the x86-64 hardware register number.
    reg: u32,
    offset: i64,
}

/// The state of the machine that runs CFI instructions. At any point it
/// holds one row of the unwind table plus what the instructions need to
/// modify that row.
///
/// `cfa_rule` and `register_rules` are the result. `execute_unwind_rules`
/// uses them to build the caller's registers. `cursor` and `location` track
/// progress through the instructions. `cie_register_rules` and
/// `register_rule_stack` exist only to support the restore and
/// remember/restore instructions.
struct UnwindContext<'elf> {
    /// The CFI instruction stream being executed. It starts over the CIE's
    /// initial instructions. Once those have run, `unwind` repoints it at the
    /// FDE's instructions.
    cursor: Cursor<'elf>,
    ///  The file address of the instruction to which a line of the table applies
    location: FileAddress<'elf>,
    /// The rule for computing the CFA.
    cfa_rule: CfaRegisterRule,
    /// The set of rules for restoring registers.
    register_rules: HashMap<u32, CallFrameInformationRule>,
    /// The set of rules for restoring registers that results
    /// from running only the instructions in the initial_instructions field of
    /// the linked CIE for this FDE. We need this to support an instruction that
    /// resets the register_rules field back to this state.
    cie_register_rules: HashMap<u32, CallFrameInformationRule>,
    ///  A stack of register and CFA rules that can be pushed
    /// to and popped from. We need this because certain instructions can save
    /// and restore the register_rules field using stack operations.
    register_rule_stack: Vec<(HashMap<u32, CallFrameInformationRule>, CfaRegisterRule)>,
}

// ===================================================================

// --- Dwarf ---

impl Dwarf {
    /// Parses the DWARF info for `elf`.
    ///
    /// Returns `Ok(None)` when the ELF has no `.debug_info` section (a stripped
    /// binary, or one built without debug info), and `Err` only when the section
    /// is present but cannot be parsed.
    pub fn new(elf: Rc<Elf>) -> Result<Option<Dwarf>> {
        let Some(compile_units) = Self::build_compile_units(&elf)? else {
            return Ok(None);
        };
        // Built after the `.debug_info` check so a stripped binary still
        // returns `Ok(None)`. A missing `.eh_frame_hdr` is an error, as in the
        // book. There is no linear-scan fallback over `.eh_frame`, so a binary
        // linked without `--eh-frame-hdr` fails to load here.
        let cfi = CallFrameInformation::new(&elf)?;
        let mut dwarf = Dwarf {
            elf,
            compile_units,
            line_tables: Vec::new(),
            function_index: HashMap::new(),
            abbrev_table_cache: RefCell::new(HashMap::new()),
            cfi,
        };

        dwarf.line_tables = dwarf.build_line_tables()?;
        // Build the function index eagerly. The walk only reads `compile_units`
        // and the abbrev cache, so the (empty) `function_index` is never observed
        // before it is assigned.
        dwarf.function_index = dwarf.build_function_index()?;
        Ok(Some(dwarf))
    }

    pub fn elf(&self) -> &Elf {
        &self.elf
    }

    pub(crate) fn cfi(&self) -> &CallFrameInformation {
        &self.cfi
    }

    pub fn compile_units(&self) -> &[CompileUnit] {
        &self.compile_units
    }

    /// The whole `.debug_info` section, resolved from the ELF on demand.
    fn debug_info(&self) -> &[u8] {
        self.elf
            .get_section_content_by_name(c".debug_info")
            .expect("`.debug_info` was present at construction")
    }

    /// Resolves a CU's DIE bytes (header stripped) within the `.debug_info` section.
    fn cu_data(&self, cu_index: usize) -> &[u8] {
        let range = self.compile_units[cu_index].data_range.clone();
        &self.debug_info()[range]
    }

    /// Parses the DIE that `die_ref` points at.
    pub fn die_at(&self, die_ref: DieRef) -> Result<Die<'_>> {
        let compile_unit = self
            .compile_units
            .get(die_ref.cu_index)
            .ok_or_else(|| anyhow!("DieRef has invalid CU index {}", die_ref.cu_index))?;
        let abbrev_table = self.get_abbrev_table(compile_unit.abbrev_offset)?;
        let cu_data = self.cu_data(die_ref.cu_index);
        if die_ref.offset >= cu_data.len() {
            return Err(anyhow!(
                "DieRef offset {:#x} is outside its compile unit",
                die_ref.offset
            ));
        }
        let mut cursor = Cursor::new(cu_data);
        cursor.increment_cursor_by(die_ref.offset);
        parse_die_raw(&mut cursor, self, die_ref.cu_index, abbrev_table)
    }

    fn get_abbrev_table(&self, offset: usize) -> Result<Rc<AbbrevTable>> {
        if let Some(table) = self.abbrev_table_cache.borrow().get(&offset) {
            return Ok(Rc::clone(table));
        }
        let table = Rc::new(parse_abbrev_table(&self.elf, offset)?);
        self.abbrev_table_cache
            .borrow_mut()
            .insert(offset, Rc::clone(&table));
        Ok(table)
    }

    pub fn root_of<'dw>(&'dw self, cu_index: usize) -> Result<Die<'dw>> {
        let table = self.get_abbrev_table(self.compile_units[cu_index].abbrev_offset)?;
        let mut cursor = Cursor::new(self.cu_data(cu_index));
        parse_die_raw(&mut cursor, self, cu_index, table)
    }

    pub fn compile_unit_containing_address(&self, address: FileAddress<'_>) -> Option<usize> {
        (0..self.compile_units.len()).find(|&cu_index| {
            self.root_of(cu_index)
                .expect("Failed to extract root DIE from compile unit")
                .contains(address)
        })
    }

    /// The source language of the compile unit containing `address`, from its
    /// root DIE's `DW_AT_language`.
    pub fn language_at_address(&self, address: FileAddress<'_>) -> Option<SourceLanguage> {
        let cu_index = self.compile_unit_containing_address(address)?;
        let code = self
            .root_of(cu_index)
            .ok()?
            .get_attr(DwAt::Language)?
            .as_int()
            .ok()?;
        Some(SourceLanguage::from_dw_lang(code))
    }

    pub fn function_containing_address<'dw>(
        &'dw self,
        address: FileAddress<'_>,
    ) -> Option<Die<'dw>> {
        let entries: Vec<(usize, usize)> = self
            .function_index
            .values()
            .flatten()
            .map(|e| (e.cu_index, e.offset))
            .collect();

        for (cu_index, offset) in entries {
            let abbrev_table = self
                .get_abbrev_table(self.compile_units[cu_index].abbrev_offset)
                .expect("Failed to get abbrev table");
            // Parse over the whole CU data (advancing the cursor to `offset`)
            // rather than a `[offset..]` sub-slice: the parsed DIE's
            // `attr_locations` must stay absolute within `cu_data` because
            // `Attr` accessors index back into the full slice.
            let mut cursor = Cursor::new(self.cu_data(cu_index));
            cursor.increment_cursor_by(offset);
            let die = parse_die_raw(&mut cursor, self, cu_index, abbrev_table)
                .expect("Failed to parse DIE");
            match (die.contains(address), &die) {
                (true, Die::NonNull(die_payload)) => {
                    if die_payload.tag() == Some(DwTag::Subprogram) {
                        return Some(die);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// All indexed function names (i.e. `DW_AT_name` of every `DW_TAG_subprogram`/
    /// `DW_TAG_inlined_subroutine` DIE with a low PC/range), for completion/suggestion purposes.
    pub fn function_names(&self) -> impl Iterator<Item = &str> {
        self.function_index.keys().map(String::as_str)
    }

    pub fn find_functions<'dw>(&'dw self, function_name: &str) -> Vec<Die<'dw>> {
        let entries: Vec<(usize, usize)> = match self.function_index.get(function_name) {
            Some(index_entries) => index_entries
                .iter()
                .map(|e| (e.cu_index, e.offset))
                .collect(),
            None => return Vec::new(),
        };

        entries
            .into_iter()
            .map(|(cu_index, offset)| {
                let abbrev_table = self
                    .get_abbrev_table(self.compile_units[cu_index].abbrev_offset)
                    .expect("Failed to get abbrev table");
                // Parse over the whole CU data (advancing the cursor to `offset`)
                // rather than a `[offset..]` sub-slice, so the DIE's
                // `attr_locations` stay absolute within `cu_data` — `Attr`
                // accessors index back into the full slice.
                let mut cursor = Cursor::new(self.cu_data(cu_index));
                cursor.increment_cursor_by(offset);
                parse_die_raw(&mut cursor, self, cu_index, abbrev_table)
                    .expect("Failed to parse DIE")
            })
            .collect()
    }

    /// Returns the line-table row covering `address`, together with an iterator
    /// positioned immediately after it. The iterator lets callers walk forward
    /// over nearby rows (for example, to skip a function prologue while
    /// stepping); it yields the trailing `end_sequence` row for the last real
    /// entry, so callers should check [`LineTableEntry::end_sequence`] as they go.
    #[allow(clippy::type_complexity)]
    pub fn get_line_entry_at_address<'dw, 'elf>(
        &'dw self,
        address: FileAddress<'elf>,
    ) -> Result<
        Option<(
            LineTableEntry<'elf>,
            impl Iterator<Item = Result<LineTableEntry<'elf>>> + 'dw,
        )>,
    >
    where
        'elf: 'dw,
    {
        let cu_index = match self.compile_unit_containing_address(address) {
            Some(cu_index) => cu_index,
            None => return Ok(None),
        };
        let line_table = match &self.line_tables[cu_index] {
            Some(line_table) => line_table,
            None => return Ok(None),
        };
        line_table.get_entry_by_address(address)
    }

    /// Iterates the rows of `cu_index`'s line-number program, mirroring
    /// `root_of(cu_index)`. Returns `None` when that compile unit has no line
    /// program. The rows borrow `self` (both the `.debug_line` bytes and the
    /// `&Elf` anchoring each row's `FileAddress` come from here), so resolve a
    /// row's source file with [`Dwarf::line_table_file`].
    pub fn lines(
        &self,
        cu_index: usize,
    ) -> Option<impl Iterator<Item = Result<LineTableEntry<'_>>> + '_> {
        Some(self.line_tables[cu_index].as_ref()?.iter(&self.elf))
    }

    /// All line-table rows, across every compile unit, that cover `line` of
    /// `path`. Used to resolve a user-requested `file:line` breakpoint, which
    /// may match several rows (e.g. a line reached from more than one inlined
    /// call site).
    pub fn get_entries_by_line(&self, path: &Path, line: usize) -> Result<Vec<LineTableEntry<'_>>> {
        let mut entries = Vec::new();
        for cu_index in 0..self.compile_units.len() {
            if let Some(line_table) = &self.line_tables[cu_index] {
                entries.extend(line_table.get_entries_by_line(path, line, &self.elf)?);
            }
        }
        Ok(entries)
    }

    /// Resolves a row's [`LineTableEntry::file_entry`] index to the file it
    /// names within `cu_index`'s line table. Returns `None` when the CU has no
    /// line program or the index is out of range.
    pub fn line_table_file(&self, cu_index: usize, file_index: usize) -> Option<&FileEntry> {
        self.line_tables[cu_index]
            .as_ref()?
            .file_entries
            .get(file_index)
    }

    /// Resolves a line-table row to the file it names, using the compile unit
    /// that contains the row's address.
    pub fn line_entry_file(&self, entry: &LineTableEntry<'_>) -> Option<&FileEntry> {
        let cu_index = self.compile_unit_containing_address(entry.address())?;
        self.line_table_file(cu_index, entry.file_entry()?)
    }

    /// Resolves a [`SourceLocation`] to the file it names.
    ///
    /// A location's file index is relative to one compile unit's line table,
    /// and `die` supplies that unit: pass a DIE from the CU the location came
    /// from. For a stack frame that is the frame's own function, whichever way
    /// the location was built. The line table consulted for a frame's PC is
    /// that of the CU containing the PC, and an inlined subroutine, whose
    /// `DW_AT_call_file` gives the location of an inlined frame, lives in the
    /// CU of the function it is inlined into.
    ///
    /// Returns `None` if that CU has no line program, or if the index is out
    /// of its range.
    pub fn source_location_file(
        &self,
        die: DieRef,
        location: &SourceLocation,
    ) -> Option<&FileEntry> {
        self.line_table_file(die.cu_index, location.file_entry_index)
    }

    fn build_function_index(&self) -> Result<HashMap<String, Vec<IndexEntry>>> {
        let mut index = HashMap::new();
        for cu_index in 0..self.compile_units.len() {
            let die = self.root_of(cu_index)?;
            Self::index_die(die, &mut index, 0)?;
        }
        Ok(index)
    }

    /// Parses the compile units from the `.debug_info` section.
    ///
    /// Returns `Ok(None)` when the ELF has no `.debug_info` section.
    fn build_compile_units(elf: &Elf) -> Result<Option<Vec<CompileUnit>>> {
        let debug_info_bytes = match elf.get_section_content_by_name(c".debug_info") {
            Some(debug_info_bytes) => debug_info_bytes,
            None => return Ok(None),
        };
        Ok(Some(parse_compile_units(debug_info_bytes)?))
    }

    fn build_line_tables(&self) -> Result<Vec<Option<LineTable>>> {
        let debug_line_bytes = match self.elf.get_section_content_by_name(c".debug_line") {
            Some(debug_line_bytes) => debug_line_bytes,
            // No `.debug_line` section: keep the parallel-vector invariant by
            // giving every compile unit a `None` line table rather than
            // discarding the rest of the DWARF wholesale.
            None => return Ok((0..self.compile_units.len()).map(|_| None).collect()),
        };

        let line_tables = self
            .compile_units
            .iter()
            .enumerate()
            .map(|(cu_index, _compile_unit)| {
                self.build_line_table_for_compile_unit(cu_index, debug_line_bytes)
            })
            .collect::<Result<Vec<_>>>()?; // Will short circuit and return an error early if build_line_table_for_compile_unit fails even once

        assert!(line_tables.len() == self.compile_units.len());
        Ok(line_tables)
    }

    fn cstr_to_pathbuf_unix(c_str: &CStr) -> PathBuf {
        let os_str =
            <std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(c_str.to_bytes());
        PathBuf::from(os_str) // Correct way to instantiate an owned PathBuf
    }

    fn build_line_table_for_compile_unit(
        &self,
        cu_index: usize,
        debug_line_bytes: &[u8],
    ) -> Result<Option<LineTable>> {
        let root_die_payload = match self.root_of(cu_index)? {
            Die::Null(_) => return Err(anyhow!("Expected non-null DIE")),
            Die::NonNull(die_payload) => die_payload,
        };

        let attr = match root_die_payload.get_attr(DwAt::StmtList) {
            Some(attr) => attr,
            None => return Ok(None),
        };
        let section_offset = attr.as_section_offset()? as usize;

        let mut cursor = Cursor::new(&debug_line_bytes[section_offset..]);

        // unit_length (uint32_t) The byte size of the line number information for this compile unit,
        // not including the unit_length field itself.
        let size: usize = cursor.read_u32()? as usize;
        let end: usize = cursor.position() + size;

        if cursor.read_u16()? != 4 {
            return Err(anyhow!("Only DWARF 4 is supported"));
        }

        let _header_length = cursor.read_u32()?;

        let minimum_instruction_length = cursor.read_u8()?;
        if minimum_instruction_length != 1 {
            return Err(anyhow!("Invalid minimum instruction length"));
        }

        let maximum_operations_per_instruction = cursor.read_u8()?;
        if maximum_operations_per_instruction != 1 {
            return Err(anyhow!("Invalid maximum operations per instruction"));
        }

        let default_is_statement: bool = cursor.read_u8()? > 0;
        let line_base: i8 = cursor.read_i8()?;
        let line_range: u8 = cursor.read_u8()?;
        if line_range == 0 {
            // Used as a divisor when advancing the address/line registers.
            return Err(anyhow!("line_range must be non-zero"));
        }
        let opcode_base: u8 = cursor.read_u8()?;
        if opcode_base == 0 {
            return Err(anyhow!("opcode_base must be >= 1"));
        }

        const EXPECTED_OPCODE_LENGTHS: &'static [u8; 12] = &[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];

        if (opcode_base as usize - 1) > EXPECTED_OPCODE_LENGTHS.len() {
            return Err(anyhow!("Invalid value for op_code_base"));
        }

        for i in 0..(opcode_base - 1) as usize {
            if cursor.read_u8()? != EXPECTED_OPCODE_LENGTHS[i] {
                return Err(anyhow!("Unexpected opcode length"));
            }
        }

        // Next we parse the include directories
        let compilation_dir = Self::cstr_to_pathbuf_unix(
            root_die_payload
                .get_attr(DwAt::CompDir)
                .ok_or(anyhow!("Root does not contain DwAt::CompDir"))?
                .as_string()?,
        );

        // Read null-terminated directory entries until the empty string terminator,
        // resolving each relative path against the compilation directory.
        let include_directories =
            std::iter::from_fn(
                || match cursor.read_string().map(Self::cstr_to_pathbuf_unix) {
                    Ok(dir) if dir.is_empty() => None, // Terminate the iteration, we hit a null byte
                    other => Some(other),
                },
            )
            .map(|dir| {
                dir.map(|dir| {
                    if dir.is_absolute() {
                        dir
                    } else {
                        compilation_dir.join(dir)
                    }
                })
            })
            .collect::<Result<Vec<PathBuf>>>()?;

        // Read null-terminated file entries until the null-byte terminator.
        let mut file_entries = std::iter::from_fn(|| match cursor.peek() {
            0 => None, // Terminate the iteration, we hit the null byte
            _ => Some(Self::parse_line_table_file(
                &mut cursor,
                &compilation_dir,
                &include_directories,
            )),
        })
        .collect::<Result<Vec<FileEntry>>>()?;

        // Consume the null byte that terminates the file-name list; the cursor now
        // points at the first byte of the opcode stream. Cursor positions are
        // relative to `section_offset`, so shift by it to index the whole section.
        cursor.increment_cursor_by(1);
        let data_range = (section_offset + cursor.position())..(section_offset + end);

        // Append any files introduced mid-program by DW_LNE_define_file, in
        // program order, so the whole file list is known before iteration and
        // iteration can borrow the table immutably.
        file_entries.extend(Self::collect_define_file_entries(
            &debug_line_bytes[data_range.clone()],
            opcode_base,
            &compilation_dir,
            &include_directories,
        )?);

        Ok(Some(LineTable {
            data_range,
            default_is_statement,
            line_base,
            line_range,
            opcode_base,
            include_directories,
            comp_dir: compilation_dir,
            file_entries,
        }))
    }

    /// Scans a line-number program's opcode stream for `DW_LNE_define_file`
    /// entries, resolving each against `comp_dir`/`include_directories`, and
    /// returns them in program order.
    ///
    /// This is a byte-layout-only walk: it advances past every opcode's operands
    /// without running the abstract machine, since only the inline file
    /// definitions matter here. Register values never affect operand sizes, so
    /// nothing else needs to be tracked.
    fn collect_define_file_entries(
        program: &[u8],
        opcode_base: u8,
        comp_dir: &Path,
        include_directories: &Vec<PathBuf>,
    ) -> Result<Vec<FileEntry>> {
        let mut cursor = Cursor::new(program);
        let mut files = Vec::new();
        while !cursor.is_at_end() {
            let opcode = cursor.read_u8()?;
            if opcode == 0 {
                // Extended opcode: <ULEB length><sub-opcode><operands...>. The
                // length spans the sub-opcode byte and its operands, so it bounds
                // the skip regardless of whether we decode the payload.
                let length = cursor.uleb128()? as usize;
                let payload_start = cursor.position();
                // Tolerate unknown/vendor sub-opcodes: the length prefix bounds
                // the skip, so we only need to decode DW_LNE_define_file.
                if let Ok(DwLne::DefineFile) = DwLne::try_from(cursor.read_u8()?) {
                    files.push(Self::parse_line_table_file(
                        &mut cursor,
                        comp_dir,
                        include_directories,
                    )?);
                }
                let payload_end = payload_start
                    .checked_add(length)
                    .filter(|&end| end >= cursor.position())
                    .ok_or_else(|| anyhow!("Extended opcode length is shorter than its payload"))?;
                cursor.increment_cursor_by(payload_end - cursor.position());
            } else if opcode < opcode_base {
                // Standard opcode: skip its operands by type, mirroring the
                // abstract machine's consumption in `execute_instruction`.
                match DwLns::try_from(opcode)? {
                    DwLns::AdvancePc | DwLns::SetFile | DwLns::SetColumn | DwLns::SetIsa => {
                        cursor.uleb128()?;
                    }
                    DwLns::AdvanceLine => {
                        cursor.sleb128()?;
                    }
                    DwLns::FixedAdvancePc => {
                        cursor.read_u16()?;
                    }
                    DwLns::Copy
                    | DwLns::NegateStmt
                    | DwLns::SetBasicBlock
                    | DwLns::ConstAddPc
                    | DwLns::SetPrologueEnd
                    | DwLns::SetEpilogueBegin => {}
                }
            }
            // Special opcodes (>= opcode_base) carry no operands.
        }
        Ok(files)
    }

    fn parse_line_table_file(
        cursor: &mut Cursor,
        compilation_dir: &Path,
        include_directories: &Vec<PathBuf>,
    ) -> Result<FileEntry> {
        let file_name = cursor.read_string()?;
        let dir_index = cursor.uleb128()? as usize;
        let modification_time = cursor.uleb128()? as usize;
        let file_length = cursor.uleb128()? as usize;

        let file_path: PathBuf = {
            let file_path = Self::cstr_to_pathbuf_unix(file_name);
            if !file_path.is_absolute() {
                if dir_index == 0 {
                    compilation_dir.join(file_path)
                } else {
                    include_directories
                        .get(dir_index - 1)
                        .ok_or_else(|| {
                            anyhow!("File entry directory index {dir_index} is out of range")
                        })?
                        .join(file_path)
                }
            } else {
                file_path
            }
        };

        Ok(FileEntry {
            path: file_path,
            modification_time,
            file_length,
        })
    }

    fn index_die(
        die: Die<'_>,
        index: &mut HashMap<String, Vec<IndexEntry>>,
        depth: usize,
    ) -> Result<()> {
        // Real DWARF nests a few dozen levels at most; the cap keeps hostile input
        // from overflowing the stack.
        const MAX_DIE_DEPTH: usize = 256;
        if depth > MAX_DIE_DEPTH {
            return Err(anyhow!("DIE nesting exceeds {MAX_DIE_DEPTH} levels"));
        }
        let has_range: bool = match die.get_attr(DwAt::LowPc) {
            Some(_) => true,
            None => false,
        } || match die.get_attr(DwAt::Ranges) {
            Some(_) => true,
            None => false,
        };

        let (is_function, die_payload): (bool, Option<&DiePayload>) = match &die {
            Die::Null(_) => (false, None),
            Die::NonNull(die_payload) => (
                die_payload.tag() == Some(DwTag::Subprogram)
                    || die_payload.tag() == Some(DwTag::InlinedSubroutine),
                Some(die_payload),
            ),
        };

        if is_function && has_range {
            if let Some(name) = die.name() {
                let die_payload = die_payload.expect("This should not happen");
                let entry = IndexEntry {
                    cu_index: die_payload.cu_index,
                    offset: die_payload.position,
                };
                index.entry(name).or_insert_with(Vec::new).push(entry);
            }
        }

        for child in match die.children() {
            Some(iterator) => iterator,
            None => return Ok(()),
        } {
            Self::index_die(child?, index, depth + 1)?;
        }
        Ok(())
    }

    /// The chain of function DIEs whose code covers `address`, outermost
    /// first.
    ///
    /// Entry 0 is the `DW_TAG_subprogram` that owns the machine code at
    /// `address`. Each entry after it is a `DW_TAG_inlined_subroutine` nested
    /// in the entry before it, so the chain follows the source-level call
    /// path the compiler flattened away. The last entry is the innermost: the
    /// function a user would say the address is in.
    ///
    /// For example, if `baz` is inlined into `bar`, which is inlined into
    /// `foo`, and `address` lands in the copy of `baz`, the result is
    /// `[foo, bar, baz]`. A length of 1 means no inlining at that address.
    ///
    /// # The empty result
    ///
    /// Empty means no `DW_TAG_subprogram` covers `address`. The address has
    /// no DWARF function: CRT startup code, a PLT stub, or a translation unit
    /// built without `-g`. This is different from a function with no
    /// inlining, which gives one entry, so callers can tell the two apart.
    /// [`Stack::unwind`](crate::stack::Stack::unwind) uses it to end the walk,
    /// because it has no way to name such a frame.
    ///
    /// # Details and limits
    ///
    /// - `address` is a file address, not a runtime one. Ranges are half-open:
    ///   an entry covers `low <= address < high`.
    /// - `address` has to come from the same ELF file as this `Dwarf`. One
    ///   from another file matches nothing and gives an empty result.
    /// - Only the direct children of each entry are searched. An inlined
    ///   subroutine nested inside a `DW_TAG_lexical_block` is not found, and
    ///   the chain stops one level short of it.
    /// - A child DIE that fails to parse is skipped rather than reported.
    pub fn inline_stack_at_address(&self, address: FileAddress<'_>) -> Vec<DiePayload<'_>> {
        let func = match self.function_containing_address(address) {
            Some(Die::NonNull(die_payload)) => die_payload,
            _ => return Vec::new(),
        };

        let mut stack = vec![func];
        loop {
            let inlined = stack
                .last()
                .expect("stack always has the enclosing function at the bottom")
                .children()
                .filter_map(Result::ok) // TODO: Not sure if we should ever handle die's that failed to parse here. Note for future self if we ever need to revisit this
                .find(|child| {
                    child.tag() == Some(DwTag::InlinedSubroutine) && child.contains(address)
                });

            match inlined {
                Some(Die::NonNull(die_payload)) => stack.push(die_payload),
                _ => break,
            }
        }

        stack
    }
}

fn find_cu_containing(dwarf: &Dwarf, abs_offset: usize) -> Result<(usize, usize)> {
    let cu_index = dwarf
        .compile_units
        .iter()
        .position(|cu| {
            // `data` no longer includes the CU header, so the CU's footprint
            // in .debug_info is `[debug_info_offset, debug_info_offset + header + data)`.
            abs_offset >= cu.debug_info_offset
                && abs_offset
                    < cu.debug_info_offset + COMPILE_UNIT_HEADER_SIZE + cu.data_range.len()
        })
        .ok_or_else(|| anyhow!("RefAddr {:#x} not in any compile unit", abs_offset))?;
    let cu = &dwarf.compile_units[cu_index];
    Ok((cu_index, abs_offset - cu.debug_info_offset))
}

fn parse_compile_units(debug_info: &[u8]) -> Result<Vec<CompileUnit>> {
    let mut cursor = Cursor::new(debug_info);
    let mut compile_units = Vec::new();
    while !cursor.is_at_end() {
        compile_units.push(parse_compile_unit(&mut cursor)?);
    }
    Ok(compile_units)
}

fn parse_compile_unit(cursor: &mut Cursor<'_>) -> Result<CompileUnit> {
    let start = cursor.position();
    let size: u32 = cursor
        .read_u32()
        .context("Failed to read size when trying to parse compile unit")?;
    let version: u16 = cursor
        .read_u16()
        .context("Failed to read version when trying to parse compile unit")?;
    let abbrev: u32 = cursor
        .read_u32()
        .context("Failed to read abbrev when trying to parse compile unit")?;
    let address_size: u8 = cursor
        .read_u8()
        .context("Failed to read address size when trying to parse compile unit")?;
    if size == 0xffffffff {
        return Err(anyhow!("Only DWARF32 is supported"));
    }
    if version != 4 {
        return Err(anyhow!("Only DWARF version 4 is supported"));
    }
    if address_size != 8 {
        return Err(anyhow!("Invalid address size for DWARF"));
    }
    // "because the reported size in the compile unit header doesn't include the size field itself"
    // Widen before adding so a huge size can't overflow u32.
    let end = start
        .checked_add(size as usize + std::mem::size_of::<u32>())
        .filter(|&end| end >= cursor.position() && end <= cursor.len())
        .ok_or_else(|| anyhow!("Compile unit size {:#x} is out of bounds", size))?;
    // `data_range` covers the DIE stream only — the CU header has already been
    // consumed by the reads above, so we start at `cursor.position()` (which sits
    // just past the header). This keeps all downstream offsets header-free.
    let data_range = cursor.position()..end;
    cursor.increment_cursor_by(end - cursor.position());
    Ok(CompileUnit {
        abbrev_offset: abbrev as usize,
        debug_info_offset: start,
        data_range,
    })
}

// --- CompileUnit ---

impl CompileUnit {
    pub fn debug_info_offset(&self) -> usize {
        self.debug_info_offset
    }
    pub fn abbrev_offset(&self) -> usize {
        self.abbrev_offset
    }
}

// --- Die / DiePayload / DieChildrenIter ---

impl<'dw> Die<'dw> {
    pub fn children(&self) -> Option<DieChildrenIter<'dw>> {
        match self {
            Die::Null(_) => None,
            Die::NonNull(payload) => Some(payload.children()),
        }
    }

    /// Offset of the start of this DIE within the CU's `data`.
    pub fn position(&self) -> usize {
        match self {
            Die::Null(pos) => *pos,
            Die::NonNull(payload) => payload.position,
        }
    }

    /// A lifetime-free handle to this DIE. `None` for a null DIE, which has no
    /// owning CU recorded.
    pub fn die_ref(&self) -> Option<DieRef> {
        match self {
            Die::Null(_) => None,
            Die::NonNull(payload) => Some(payload.die_ref()),
        }
    }

    pub fn tag(&self) -> Option<DwTag> {
        match self {
            Die::Null(_) => None,
            Die::NonNull(payload) => payload.tag(),
        }
    }

    pub fn has_children(&self) -> bool {
        match self {
            Die::Null(_) => false,
            Die::NonNull(payload) => payload.has_children(),
        }
    }

    pub fn get_attr(&self, attr: DwAt) -> Option<Attr<'dw>> {
        let payload = match &self {
            Die::Null(_) => return None,
            Die::NonNull(die_payload) => die_payload,
        };
        payload.get_attr(attr)
    }

    pub fn low_pc(&self) -> Result<FileAddress<'dw>> {
        match self {
            Die::Null(_) => Err(anyhow!("DIE has neither DW_AT_ranges nor DW_AT_low_pc")),
            Die::NonNull(payload) => payload.low_pc(),
        }
    }

    pub fn high_pc(&self) -> Result<FileAddress<'dw>> {
        match self {
            Die::Null(_) => Err(anyhow!("Failed to get DwAt::HighPc for attr")),
            Die::NonNull(payload) => payload.high_pc(),
        }
    }

    fn contains<'otherelf>(&self, address: FileAddress<'otherelf>) -> bool {
        match self {
            Die::Null(_) => return false,
            Die::NonNull(die_payload) => {
                if die_payload.dwarf.elf.path != address.elf_handle.path {
                    // Ensure that both elf objects are pointing to the same underlying file.
                    // It's very unlikely we'd be referencing two different objects but the provided
                    // FileAddress need not be constructed using the same Elf object as the Die.
                    return false;
                }
                if let Some(attr) = self.get_attr(DwAt::Ranges) {
                    let range_list = attr
                        .as_range_list()
                        .expect("Expected to get range_list attr");
                    return range_list.contains(address);
                } else if let Some(_attr) = self.get_attr(DwAt::LowPc) {
                    return self.low_pc().expect("Expected to get low_pc attr") <= address
                        && address < self.high_pc().expect("Expected to get high_pc attr");
                } else {
                    return false;
                }
            }
        }
    }

    pub fn name(&self) -> Option<String> {
        if let Die::Null(_) = self {
            return None;
        }

        if let Some(attr) = self.get_attr(DwAt::Name) {
            // A malformed name is treated as absent rather than a panic.
            if let Some(name) = attr.as_string().ok().and_then(|name| name.to_str().ok()) {
                return Some(name.to_string());
            }
        }
        if let Some(attr) = self.get_attr(DwAt::Specification) {
            if let Ok(referenced_die) = attr.as_reference() {
                return referenced_die.name();
            }
        }

        if let Some(attr) = self.get_attr(DwAt::AbstractOrigin) {
            if let Ok(referenced_die) = attr.as_reference() {
                return referenced_die.name();
            }
        }
        return None;
    }

    pub fn source_location(&self) -> Result<SourceLocation> {
        Ok(SourceLocation {
            file_entry_index: self.file()?,
            line: self.line()?,
        })
    }

    /// Returns index into LineTable::file_entries
    pub fn file(&self) -> Result<usize> {
        if matches!(self, Die::Null(_)) {
            return Err(anyhow!("Can't retrieve file index for null attr"));
        }
        // Out-of-class C++ methods (DW_AT_specification) and out-of-line
        // copies of inline functions (DW_AT_abstract_origin) carry no
        // DW_AT_decl_file of their own, so a missing attribute is an error,
        // not a panic.
        let attr = if self.tag() == Some(DwTag::InlinedSubroutine) {
            DwAt::CallFile
        } else {
            DwAt::DeclFile
        };
        let one_based_index = self
            .get_attr(attr)
            .ok_or_else(|| anyhow!("DIE has no {attr:?} attribute"))?
            .as_int()
            .with_context(|| format!("Failed to interpret {attr:?} attr as int"))?;

        // DWARF 4 file indices are 1-based; translate to a 0-based index into
        // `file_entries`. A stored index of 0 is invalid.
        (one_based_index as usize)
            .checked_sub(1)
            .ok_or_else(|| anyhow!("Invalid file index 0 in DW_AT_decl_file/DW_AT_call_file"))
    }

    pub fn line(&self) -> Result<u64> {
        if matches!(self, Die::Null(_)) {
            return Err(anyhow!("Can't retrieve file index for null attr"));
        }
        let attr = if self.tag() == Some(DwTag::InlinedSubroutine) {
            DwAt::CallLine
        } else {
            DwAt::DeclLine
        };
        self.get_attr(attr)
            .ok_or_else(|| anyhow!("DIE has no {attr:?} attribute"))?
            .as_int()
            .with_context(|| format!("Failed to interpret {attr:?} attr as int"))
    }

    /// Resolves [`Die::file`] to the file entry in this DIE's compile unit's
    /// line table.
    pub fn file_entry(&self) -> Result<&'dw FileEntry> {
        let payload = match self {
            Die::Null(_) => return Err(anyhow!("Can't retrieve file entry for null DIE")),
            Die::NonNull(payload) => payload,
        };
        payload
            .dwarf
            .line_table_file(payload.cu_index, self.file()?)
            .ok_or(anyhow!("DIE file index is out of range of its line table"))
    }
}

impl<'dw> DiePayload<'dw> {
    /// A lifetime-free handle to this DIE. See [`DieRef`].
    pub fn die_ref(&self) -> DieRef {
        DieRef {
            cu_index: self.cu_index,
            offset: self.position,
        }
    }

    pub fn children(&self) -> DieChildrenIter<'dw> {
        DieChildrenIter {
            cu_index: self.cu_index,
            abbrev_table: Rc::clone(&self.abbrev_table),
            current_offset: self.next,
            done: !self.abbrev.has_children,
            dwarf: self.dwarf,
        }
    }

    pub fn get_attr(&self, attr: DwAt) -> Option<Attr<'dw>> {
        let specs = &self.abbrev.attr_specs;
        let attr = u64::from(attr as u16);
        for (index, spec) in specs.iter().enumerate() {
            if spec.attr == attr {
                return Some(Attr {
                    form: spec.form,
                    attr_type: spec.attr,
                    cu_index: self.cu_index,
                    location_offset: self.attr_locations[index],
                    abbrev_table: Rc::clone(&self.abbrev_table),
                    dwarf: self.dwarf,
                });
            }
        }
        None
    }

    pub fn tag(&self) -> Option<DwTag> {
        u16::try_from(self.abbrev.tag)
            .ok()
            .and_then(|t| DwTag::try_from(t).ok())
    }

    pub fn has_children(&self) -> bool {
        self.abbrev.has_children
    }

    pub fn abbrev_code(&self) -> u64 {
        self.abbrev.code
    }

    pub fn attr_specs(&self) -> &[AttrSpec] {
        &self.abbrev.attr_specs
    }

    pub fn compile_unit(&self) -> &'dw CompileUnit {
        &self.dwarf.compile_units[self.cu_index]
    }

    pub fn high_pc(&self) -> Result<FileAddress<'dw>> {
        if let Some(attr) = self.get_attr(DwAt::Ranges) {
            /*
            Building a Debugger. Page 329
            If we encounter a DW_AT_ranges attribute, we get the high address of the
            highest pair of addresses. To do this, we get an iterator to the first range,
            increment it until it points to the element before the end iterator (that is,
            the last element of the list), and return the high range of that pair. If we en-
            counter a DW_AT_high_pc attribute, we do the same as we used to, interpreting
            the attribute as either an address or an offset from the low program counter.
            Otherwise, we throw an exception.
             */
            let range_list = attr.as_range_list()?;
            let last_entry = range_list
                .iter()
                .last()
                .ok_or(anyhow!("Failed to get the last entry of the range_list"))
                .context("The last entry in the range list failed to parse")?;
            Ok(last_entry.high)
        } else if let Some(attr) = self.get_attr(DwAt::HighPc) {
            /*
            Building a Debugger. Page 322
            For the high program counter value, we check the form. If the form is
            an address, we extract it. Otherwise, the form must be an offset from the
            low program counter, so we extract the low program counter and then offset
            it with the high program counter attribute as an integer.
            */
            let address: usize = {
                if attr.dw_form()? == DwForm::Addr {
                    attr.as_address()?.address
                } else {
                    self.low_pc()?.address + attr.as_int()? as usize
                }
            };
            Ok(FileAddress {
                elf_handle: attr.dwarf.elf(),
                address,
            })
        } else {
            Err(anyhow!("Failed to get DwAt::HighPc for attr"))
        }
    }

    pub fn low_pc(&self) -> Result<FileAddress<'dw>> {
        if let Some(attr) = self.get_attr(DwAt::Ranges) {
            let range_list = attr.as_range_list()?;
            let first_entry = range_list
                .iter()
                .next()
                .ok_or(anyhow!("Range list is empty"))?;
            Ok(first_entry.low)
        } else if let Some(attr) = self.get_attr(DwAt::LowPc) {
            attr.as_address()
        } else {
            Err(anyhow!("DIE has neither DW_AT_ranges nor DW_AT_low_pc"))
        }
    }
}

impl<'dw> Iterator for DieChildrenIter<'dw> {
    type Item = Result<Die<'dw>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let die_data = self.dwarf.cu_data(self.cu_index);
        let mut cursor = Cursor::new(die_data);
        cursor.increment_cursor_by(self.current_offset);

        match parse_die_raw(
            &mut cursor,
            self.dwarf,
            self.cu_index,
            Rc::clone(&self.abbrev_table),
        ) {
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
            Ok(Die::Null(_)) => {
                self.done = true;
                None
            }
            Ok(Die::NonNull(payload)) => {
                let next_sibling_offset: usize = if payload.abbrev.has_children {
                    if let Some(attr) = payload.get_attr(DwAt::Sibling) {
                        // DW_AT_sibling is guaranteed to reference a DIE within the
                        // same CU, so a CU-local form lookup suffices and we avoid
                        // needing an AbbrevTableCache here.
                        /*
                        https://dwarfstd.org/doc/DWARF4.pdf Section 2.3
                        In cases where a producer of debugging information feels that it will be important for consumers
                        of that information to quickly scan chains of sibling entries, while ignoring the children of
                        individual siblings, that producer may attach a DW_AT_sibling attribute to any debugging
                        information entry. The value of this attribute is a reference to the sibling entry of the entry to
                        which the attribute is attached
                        */
                        match attr.as_cu_local_reference_position() {
                            Ok(pos) => pos,
                            Err(e) => {
                                self.done = true;
                                return Some(Err(e));
                            }
                        }
                    } else {
                        let mut skip_cursor = Cursor::new(die_data);
                        skip_cursor.increment_cursor_by(payload.next);
                        match skip_children(&mut skip_cursor, &self.abbrev_table) {
                            Ok(()) => skip_cursor.position(),
                            Err(e) => {
                                self.done = true;
                                return Some(Err(e));
                            }
                        }
                    }
                } else {
                    payload.next
                };
                // A sibling reference pointing backwards (or at this DIE) would make the
                // iterator loop forever.
                if next_sibling_offset <= self.current_offset {
                    self.done = true;
                    return Some(Err(anyhow!(
                        "DIE sibling offset {next_sibling_offset} does not advance past {}",
                        self.current_offset
                    )));
                }
                self.current_offset = next_sibling_offset;
                Some(Ok(Die::NonNull(payload)))
            }
        }
    }
}

fn parse_die_raw<'dw>(
    cursor: &mut Cursor,
    dwarf: &'dw Dwarf,
    cu_index: usize,
    abbrev_table: Rc<AbbrevTable>,
) -> Result<Die<'dw>> {
    let position = cursor.position();
    let abbrev_code = cursor.uleb128()?;
    if abbrev_code == 0 {
        return Ok(Die::Null(position));
    }
    let abbrev: Rc<Abbrev> = abbrev_table
        .get(&abbrev_code)
        .context("Failed to get abbrev entry from CU's abbrev_table")?
        .clone();
    let mut attr_locations = Vec::new();
    attr_locations.reserve(abbrev.attr_specs.len());
    for attr in &abbrev.attr_specs {
        attr_locations.push(cursor.position());
        cursor.skip_form(attr.form)?;
    }
    let next = cursor.position();
    Ok(Die::NonNull(DiePayload {
        position,
        next,
        cu_index,
        abbrev,
        attr_locations,
        abbrev_table,
        dwarf,
    }))
}

fn skip_children(cursor: &mut Cursor, abbrev_table: &AbbrevTable) -> Result<()> {
    loop {
        let code = cursor.uleb128()?;
        if code == 0 {
            return Ok(());
        }
        let abbrev = abbrev_table
            .get(&code)
            .ok_or_else(|| anyhow!("Unknown abbreviation code: {}", code))?;
        for attr in &abbrev.attr_specs {
            cursor.skip_form(attr.form)?;
        }
        if abbrev.has_children {
            skip_children(cursor, abbrev_table)?;
        }
    }
}

// --- Attr / AttrSpec ---

impl<'dw> Attr<'dw> {
    pub fn form(&self) -> u64 {
        self.form
    }

    pub fn attr_type(&self) -> u64 {
        self.attr_type
    }

    fn dw_form(&self) -> Result<DwForm> {
        u8::try_from(self.form)
            .ok()
            .and_then(|f| DwForm::try_from(f).ok())
            .ok_or_else(|| anyhow!("Unrecognized DWARF form: {:#x}", self.form))
    }

    pub fn as_address(&self) -> Result<FileAddress<'dw>> {
        if self.dw_form()? != DwForm::Addr {
            return Err(anyhow!("Invalid attr type. Expected DwForm::Addr"));
        }
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        let address = cursor.read_u64().context("Failed to extract u64")? as usize;
        Ok(FileAddress {
            elf_handle: self.dwarf.elf(),
            address,
        })
    }

    pub fn as_section_offset(&self) -> Result<u32> {
        if self.dw_form()? != DwForm::SecOffset {
            return Err(anyhow!("Invalid attr type. Expected DwForm::SecOffset"));
        }
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        Ok(cursor.read_u32().context("Failed to extract u32")?)
    }

    pub fn as_int(&self) -> Result<u64> {
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        match self.dw_form()? {
            DwForm::Data1 => Ok(cursor.read_u8()? as u64),
            DwForm::Data2 => Ok(cursor.read_u16()? as u64),
            DwForm::Data4 => Ok(cursor.read_u32()? as u64),
            DwForm::Data8 => cursor.read_u64(),
            DwForm::Udata => cursor.uleb128(),
            DwForm::Sdata => Ok(cursor.sleb128()? as u64),
            other => Err(anyhow!("Invalid form for as_int: {:?}", other)),
        }
    }

    pub fn as_block(&self) -> Result<&[u8]> {
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        let size = match self.dw_form()? {
            DwForm::Block1 => cursor.read_u8()? as usize,
            DwForm::Block2 => cursor.read_u16()? as usize,
            DwForm::Block4 => cursor.read_u32()? as usize,
            DwForm::Block => cursor.uleb128()? as usize,
            other => {
                return Err(anyhow!("Invalid form for as_block: {:?}", other));
            }
        };
        let start = self.location_offset + cursor.position();
        let end = start
            .checked_add(size)
            .ok_or_else(|| anyhow!("Block size overflow"))?;
        let buffer = self
            .dwarf
            .cu_data(self.cu_index)
            .get(start..end)
            .ok_or_else(|| anyhow!("Block extends past compile unit data"))?;
        Ok(buffer)
    }

    pub fn as_reference(&self) -> Result<Die<'dw>> {
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        let (target_cu_index, cu_relative_offset): (usize, usize) = match self.dw_form()? {
            DwForm::Ref1 => (self.cu_index, cursor.read_u8()? as usize),
            DwForm::Ref2 => (self.cu_index, cursor.read_u16()? as usize),
            DwForm::Ref4 => (self.cu_index, cursor.read_u32()? as usize),
            DwForm::Ref8 => (self.cu_index, cursor.read_u64()? as usize),
            DwForm::RefUdata => (self.cu_index, cursor.uleb128()? as usize),
            DwForm::RefAddr => {
                /*
                From https://dwarfstd.org/doc/DWARF4.pdf:
                The second type of reference can identify any debugging information entry within a
                .debug_info section; in particular, it may refer to an entry in a different compilation unit
                from the unit containing the reference, and may refer to an entry in a different shared object.
                This type of reference (DW_FORM_ref_addr) is an offset from the beginning of the
                .debug_info section of the target executable or shared object; it is relocatable in a
                relocatable object file and frequently relocated in an executable file or shared object.
                */
                // Offset in .debug_info
                let abs_offset = cursor.read_u32()? as usize;
                find_cu_containing(self.dwarf, abs_offset)?
            }
            other => {
                return Err(anyhow!("Invalid form for as_reference: {:?}", other));
            }
        };
        // Reference offsets are measured from the start of the CU header, but
        // the CU's `data` no longer contains the header. Translate so the
        // parsed DIE's `position` matches the header-free convention.
        let data_offset = cu_relative_offset
            .checked_sub(COMPILE_UNIT_HEADER_SIZE)
            .ok_or_else(|| {
                anyhow!(
                    "Reference offset {:#x} points inside the CU header",
                    cu_relative_offset
                )
            })?;
        // The target CU may use a different abbrev table than this attr's CU
        // (DW_FORM_ref_addr can cross CU boundaries), so look it up by the target's
        // abbrev_offset rather than reusing the caller's table.
        let target_abbrev_offset = self.dwarf.compile_units[target_cu_index].abbrev_offset;
        let abbrev_table = self.dwarf.get_abbrev_table(target_abbrev_offset)?;
        let mut reference_cursor = Cursor::new(self.dwarf.cu_data(target_cu_index));
        reference_cursor.increment_cursor_by(data_offset);
        parse_die_raw(
            &mut reference_cursor,
            self.dwarf,
            target_cu_index,
            abbrev_table,
        )
    }

    /// Reads a CU-local reference and returns the target DIE's position within
    /// the CU's `data`. Rejects `DW_FORM_ref_addr` (which may cross CU
    /// boundaries) — callers needing cross-CU references must use [`Attr::as_reference`].
    pub fn as_cu_local_reference_position(&self) -> Result<usize> {
        let mut cursor = Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        let cu_relative_offset = match self.dw_form()? {
            DwForm::Ref1 => cursor.read_u8()? as usize,
            DwForm::Ref2 => cursor.read_u16()? as usize,
            DwForm::Ref4 => cursor.read_u32()? as usize,
            DwForm::Ref8 => cursor.read_u64()? as usize,
            DwForm::RefUdata => cursor.uleb128()? as usize,
            other => {
                return Err(anyhow!("Form is not a CU-local reference: {:?}", other));
            }
        };
        cu_relative_offset
            .checked_sub(COMPILE_UNIT_HEADER_SIZE)
            .ok_or_else(|| {
                anyhow!(
                    "Reference offset {:#x} points inside the CU header",
                    cu_relative_offset
                )
            })
    }

    pub fn as_string(&self) -> Result<&'dw CStr> {
        let mut cursor: Cursor<'dw> =
            Cursor::new(&self.dwarf.cu_data(self.cu_index)[self.location_offset..]);
        match self.dw_form()? {
            DwForm::String => {
                return cursor.read_string();
            }
            DwForm::Strp => {
                let offset = cursor.read_u32()? as usize;
                let string_table = self
                    .dwarf
                    .elf
                    .get_section_content_by_name(c".debug_str")
                    .ok_or(anyhow!("Failed to find .debug_str section"))?;
                let mut cursor = Cursor::new(
                    string_table
                        .get(offset..)
                        .ok_or_else(|| anyhow!("DW_FORM_strp offset is past .debug_str"))?,
                );
                return cursor.read_string();
            }
            other => {
                return Err(anyhow!("Invalid form for as_string: {:?}", other));
            }
        }
    }

    pub fn as_range_list(&self) -> Result<RangeList<'dw>> {
        // Validate the section is present up front; the iterator resolves the
        // bytes lazily from this offset.
        debug_ranges_section(self.dwarf.elf())?;
        // Parse the offset stored at the current attribute position
        let offset = self.as_section_offset()? as usize;
        let base_address = {
            let mut root_cursor = Cursor::new(self.dwarf.cu_data(self.cu_index));
            let root = parse_die_raw(
                &mut root_cursor,
                self.dwarf,
                self.cu_index,
                Rc::clone(&self.abbrev_table),
            )?;
            match root.get_attr(DwAt::LowPc) {
                Some(attr) => attr.as_address()?,
                None => FileAddress {
                    elf_handle: self.dwarf.elf(),
                    address: 0usize,
                },
            }
        };
        Ok(RangeList {
            elf: self.dwarf.elf(),
            offset,
            base_address,
        })
    }
}

impl AttrSpec {
    pub fn attr(&self) -> u64 {
        self.attr
    }
    pub fn form(&self) -> u64 {
        self.form
    }
}

// --- Abbreviations ---

fn parse_abbrev_table(elf: &Elf, offset: usize) -> Result<AbbrevTable> {
    let section_buffer: &[u8] =
        elf.get_section_content_by_name(c".debug_abbrev")
            .context(format!(
                "Failed to find the .debug_abbrev section in {:?}",
                &elf.path
            ))?;
    parse_abbrev_table_from_section(section_buffer, offset)
}

/// Parses one abbreviation table out of the raw `.debug_abbrev` bytes, starting
/// at `offset`. Split out from [`parse_abbrev_table`] so the decoding can be
/// exercised without an [`Elf`].
fn parse_abbrev_table_from_section(section_buffer: &[u8], offset: usize) -> Result<AbbrevTable> {
    let mut cursor = Cursor::new(section_buffer);
    cursor.increment_cursor_by(offset);
    let mut table = HashMap::<u64, Rc<Abbrev>>::new();
    loop {
        // Parse one entry
        // We extract the ULEB128 for the code, the ULEB128 for the tag,
        // the 1-byte unsigned integer for the children flag (which will be either
        // 1 or 0), and the list of ULEB128 pairs of attribute types and forms,
        // terminated by a pair of 0s.
        let code = cursor.uleb128()?;
        if code == 0 {
            // Abbrev table is terminated by a single 0 byte (code 0).
            break;
        }
        let tag = cursor.uleb128()?;
        let has_children = cursor.read_u8()? > 0;
        let mut attr_specs = Vec::<AttrSpec>::new();
        loop {
            let attr = cursor.uleb128()?;
            let form = cursor.uleb128()?;
            if attr == 0 {
                // Attr, form list is terminated by a pair of 0s.
                break;
            }
            attr_specs.push(AttrSpec { attr, form });
        }
        table.insert(
            code,
            Rc::new(Abbrev {
                code,
                tag,
                has_children,
                attr_specs,
            }),
        );
    }
    return Ok(table);
}

// --- Range Lists ---

/// Resolves the `.debug_ranges` section bytes.
fn debug_ranges_section(elf: &Elf) -> Result<&[u8]> {
    elf.get_section_content_by_name(c".debug_ranges")
        .ok_or_else(|| anyhow!("Failed to find .debug_ranges"))
}

impl<'elf> RangeList<'elf> {
    pub fn iter(&self) -> RangeListIterator<'elf> {
        RangeListIterator {
            elf: self.elf,
            offset: self.offset,
            position: 0usize,
            base_address: self.base_address,
        }
    }

    fn contains(&self, address: FileAddress) -> bool {
        self.iter().find(|entry| entry.contains(address)).is_some()
    }
}

impl<'elf> RangeListEntry<'elf> {
    fn contains(&self, address: FileAddress) -> bool {
        return self.low <= address && address < self.high;
    }
}

/// A concrete range-list entry decoded from `.debug_ranges`, with the effective
/// base address carried forward from any base-address selectors consumed.
struct RawRangeEntry {
    /// Effective base address after applying any base-address selectors.
    base: u64,
    /// Range start/end offsets, relative to `base`.
    low: u64,
    high: u64,
    /// Position just past this entry, relative to the start of the range list.
    next_position: usize,
}

/// Steps through a `.debug_ranges` range list and returns the next concrete entry.
///
/// `data` starts at the range list; `position` is the byte offset of the next
/// entry within it; `base` is the current base address. The section consists of
/// 8-byte (on x64) integer pairs of three kinds:
///   - regular entries: `low`/`high` offsets relative to the current base address,
///   - base-address selectors: a `u64::MAX` sentinel followed by the new base,
///   - an end-of-list indicator: two zero integers.
///
/// Selectors are applied and skipped; the returned `base` reflects them. Returns
/// `Ok(None)` at the end-of-list indicator.
fn next_raw_range_entry(
    data: &[u8],
    mut position: usize,
    mut base: u64,
) -> Result<Option<RawRangeEntry>> {
    const BASE_ADDRESS_FLAG: u64 = u64::MAX;
    let mut cursor = Cursor::new(&data[position..]);
    loop {
        let low = cursor
            .read_u64()
            .context("Failed to extract range-list entry low")?;
        let high = cursor
            .read_u64()
            .context("Failed to extract range-list entry high")?;
        if low == BASE_ADDRESS_FLAG {
            base = high;
        } else if low == 0 && high == 0 {
            return Ok(None);
        } else {
            position += cursor.position();
            return Ok(Some(RawRangeEntry {
                base,
                low,
                high,
                next_position: position,
            }));
        }
    }
}

impl<'elf> Iterator for RangeListIterator<'elf> {
    type Item = RangeListEntry<'elf>;

    fn next(&mut self) -> Option<Self::Item> {
        let debug_ranges = debug_ranges_section(self.elf).expect("Failed to find .debug_ranges");
        // The offset comes from the file, so it may point past the section; end the list.
        let data = debug_ranges.get(self.offset..)?;
        let entry =
            next_raw_range_entry(data, self.position, self.base_address.address as u64).ok()??;
        self.base_address = FileAddress {
            elf_handle: self.elf,
            address: entry.base as usize,
        };
        self.position = entry.next_position;
        Some(RangeListEntry {
            low: self.base_address + entry.low as usize,
            high: self.base_address + entry.high as usize,
        })
    }
}

impl<'elf> PartialEq for LineTableEntry<'elf> {
    fn eq(&self, other: &Self) -> bool {
        self.address == other.address
            && self.file_index == other.file_index
            && self.line == other.line
            && self.column == other.column
            && self.discriminator == other.discriminator
    }

    fn ne(&self, other: &Self) -> bool {
        !self.eq(other)
    }
}

impl<'elf> LineTableEntry<'elf> {
    /// The initial register state at the start of a line-number program, per the
    /// DWARF spec: address 0, file 1, line 1, everything else cleared. `is_stmt`
    /// is seeded from the line table's `default_is_statement`.
    fn reset(elf: &'elf Elf, default_is_stmt: bool) -> Self {
        LineTableEntry {
            address: FileAddress::new(elf, 0),
            file_index: 1,
            line: 1,
            column: 0,
            is_stmt: default_is_stmt,
            basic_block_start: false,
            end_sequence: false,
            prologue_end: false,
            epilogue_begin: false,
            discriminator: 0,
            file_entry: None,
        }
    }

    pub fn address(&self) -> FileAddress<'elf> {
        self.address
    }

    pub fn file_index(&self) -> u64 {
        self.file_index
    }

    pub fn line(&self) -> u64 {
        self.line
    }

    pub fn column(&self) -> u64 {
        self.column
    }

    pub fn is_stmt(&self) -> bool {
        self.is_stmt
    }

    pub fn basic_block_start(&self) -> bool {
        self.basic_block_start
    }

    pub fn end_sequence(&self) -> bool {
        self.end_sequence
    }

    pub fn prologue_end(&self) -> bool {
        self.prologue_end
    }

    pub fn epilogue_begin(&self) -> bool {
        self.epilogue_begin
    }

    pub fn discriminator(&self) -> u64 {
        self.discriminator
    }

    /// Index into the owning line table's file list; resolve via
    /// [`Dwarf::line_table_file`].
    pub fn file_entry(&self) -> Option<usize> {
        self.file_entry
    }

    /// The file and line of this row. `None` if the row names no valid file.
    pub fn source_location(&self) -> Option<SourceLocation> {
        Some(SourceLocation {
            file_entry_index: self.file_entry?,
            line: self.line,
        })
    }
}

impl LineTable {
    /// Iterates the rows of this line-number program.
    ///
    /// `elf` supplies the `.debug_line` bytes (via `data_range`) and anchors the
    /// `FileAddress` lifetime of the produced entries. `LineTable` is stored owned
    /// inside `Dwarf`, so it can't hold the `&Elf` itself; the caller threads it in
    /// here, mirroring `RangeList::iter`.
    fn iter<'l, 'elf>(&'l self, elf: &'elf Elf) -> LineTableIterator<'l, 'elf> {
        LineTableIterator {
            elf,
            current: LineTableEntry::reset(elf, self.default_is_statement),
            registers: LineTableEntry::reset(elf, self.default_is_statement),
            position: self.data_range.start,
            line_table: self,
        }
    }

    /// Returns the row covering `address`, i.e. the entry whose address is the
    /// greatest one not exceeding `address` while the following row starts past
    /// it. Rows marking the end of a sequence never cover an address, so they are
    /// skipped. Returns `None` when no row covers `address`.
    ///
    /// The covering entry is returned together with an iterator positioned
    /// immediately after it, so callers can walk forward to inspect nearby rows
    /// (for example, to skip a function prologue while stepping). This mirrors
    /// the C++ `get_entry_by_address`, which returns an iterator for the same
    /// reason; our iterator is forward-only, which is all the prologue-skip and
    /// step-over algorithms need.
    fn get_entry_by_address<'l, 'elf>(
        &'l self,
        address: FileAddress<'elf>,
    ) -> Result<Option<(LineTableEntry<'elf>, Peekable<LineTableIterator<'l, 'elf>>)>> {
        let mut rows = self.iter(address.elf_handle).peekable();
        let mut prev = match rows.next() {
            Some(row) => row?,
            None => return Ok(None),
        };
        loop {
            // Peek at the next row without consuming it, so a match leaves the
            // returned iterator sitting on the first entry past the covering one.
            let next_address = match rows.peek() {
                Some(Ok(entry)) => entry.address,
                // Surface the decode error we just peeked at.
                Some(Err(_)) => match rows.next() {
                    Some(Err(e)) => return Err(e),
                    _ => unreachable!("peek returned Some(Err)"),
                },
                None => return Ok(None),
            };
            if prev.address <= address && next_address > address && !prev.end_sequence {
                return Ok(Some((prev, rows)));
            }
            prev = match rows.next() {
                Some(entry) => entry?,
                None => unreachable!("peek returned Some(Ok)"),
            };
        }
    }

    pub fn get_entries_by_line<'elf>(
        &self,
        path: &Path,
        line: usize,
        elf: &'elf Elf,
    ) -> Result<Vec<LineTableEntry<'elf>>> {
        let rows = self.iter(elf).collect::<Result<Vec<_>>>()?;
        Ok(rows
            .into_iter()
            // An end_sequence row carries no real source line — its `line`
            // field is just whatever the line register last held — so it
            // must never be treated as a match on its own account.
            .filter(|entry| !entry.end_sequence)
            .filter(|entry| entry.line as usize == line)
            .filter(|entry| {
                entry.file_entry.is_some_and(|index| {
                    let entry_path = &self.file_entries[index].path;
                    // An absolute query must match the file's full path exactly;
                    // a relative one matches any trailing run of components.
                    if path.is_absolute() {
                        entry_path == path
                    } else {
                        path_ends_in(entry_path, path)
                    }
                })
            })
            .collect())
    }
}

/// Returns `true` when `lhs` ends with the trailing components of `rhs`.
///
/// Comparison runs component-wise from the end, so a user can name a source
/// file by any suffix of its full path: `find_treats.cpp`,
/// `marshmallow/find_treats.cpp`, `home/marshmallow/find_treats.cpp`, and
/// `/home/marshmallow/find_treats.cpp` all end in
/// `/home/marshmallow/find_treats.cpp`. Working on whole components (rather than
/// raw string suffixes) keeps `treats.cpp` from matching `find_treats.cpp`. An
/// empty `rhs`, or one with more components than `lhs`, never matches.
fn path_ends_in(lhs: &Path, rhs: &Path) -> bool {
    let lhs_components: Vec<_> = lhs.components().collect();
    let rhs_components: Vec<_> = rhs.components().collect();
    if rhs_components.is_empty() || rhs_components.len() > lhs_components.len() {
        return false;
    }
    lhs_components
        .iter()
        .rev()
        .zip(rhs_components.iter().rev())
        .all(|(l, r)| l == r)
}

/// Resolves the `.debug_line` section bytes.
fn debug_line_section(elf: &Elf) -> Result<&[u8]> {
    elf.get_section_content_by_name(c".debug_line")
        .ok_or_else(|| anyhow!("Failed to find .debug_line"))
}

impl<'l, 'elf> LineTableIterator<'l, 'elf> {
    /// Decodes and applies the next opcode of the line-number program, advancing
    /// `position`. Returns `Ok(true)` when the opcode emits a row into `current`.
    fn execute_instruction(&mut self) -> Result<bool> {
        let debug_line = debug_line_section(self.elf)?;
        // Cursor over this table's remaining opcode bytes: from the current
        // position up to the end of the table's slice of the section.
        let remaining = debug_line
            .get(self.position..self.line_table.data_range.end)
            .ok_or_else(|| anyhow!("Line-number program runs past the .debug_line section"))?;
        let mut cursor = Cursor::new(remaining);
        let opcode = cursor.read_u8()?;
        let mut emitted = false;
        if opcode > 0 && opcode < self.line_table.opcode_base {
            // Handle standard opcode
            let opcode = DwLns::try_from(opcode)?;
            match opcode {
                DwLns::Copy => {
                    self.current = self.registers.clone();
                    self.registers.basic_block_start = false;
                    self.registers.prologue_end = false;
                    self.registers.epilogue_begin = false;
                    self.registers.discriminator = 0;
                    emitted = true;
                }
                DwLns::AdvancePc => {
                    let offset = cursor.uleb128()? as usize;
                    self.registers.address = self.registers.address + offset;
                }
                DwLns::AdvanceLine => {
                    let offset = cursor.sleb128()?;
                    self.registers.line = (self.registers.line as i64 + offset) as u64;
                }
                DwLns::SetFile => {
                    self.registers.file_index = cursor.uleb128()?;
                }
                DwLns::SetColumn => {
                    self.registers.column = cursor.uleb128()?;
                }
                DwLns::NegateStmt => {
                    self.registers.is_stmt = !self.registers.is_stmt;
                }
                DwLns::SetBasicBlock => {
                    self.registers.basic_block_start = true;
                }
                DwLns::ConstAddPc => {
                    // Advance the address by the amount a special opcode 255 would,
                    // without touching the line register.
                    let advance = (255 - self.line_table.opcode_base) as usize
                        / self.line_table.line_range as usize;
                    self.registers.address = self.registers.address + advance;
                }
                DwLns::FixedAdvancePc => {
                    let advance = cursor.read_u16()?;
                    self.registers.address = self.registers.address + advance as usize;
                }
                DwLns::SetPrologueEnd => {
                    self.registers.prologue_end = true;
                }
                DwLns::SetEpilogueBegin => {
                    self.registers.epilogue_begin = true;
                }
                DwLns::SetIsa => {
                    // The `isa` register is not modeled, but its ULEB operand
                    // must still be consumed so the next opcode parses correctly.
                    cursor.uleb128()?;
                }
            }
        } else if opcode == 0 {
            // Extended opcode: <ULEB length><sub-opcode><operands...>. `length`
            // spans the sub-opcode byte and its operands, so we resync the cursor
            // to the end of the payload regardless of whether we decode it — this
            // tolerates vendor/unknown sub-opcodes instead of panicking.
            let length = cursor.uleb128()? as usize;
            let payload_start = cursor.position();
            match DwLne::try_from(cursor.read_u8()?) {
                Ok(DwLne::EndSequence) => {
                    // Mark the closing row, emit it, then reset the registers to
                    // their initial state for any following sequence.
                    self.registers.end_sequence = true;
                    self.current = self.registers.clone();
                    self.registers =
                        LineTableEntry::reset(self.elf, self.line_table.default_is_statement);
                    emitted = true;
                }
                Ok(DwLne::SetAddress) => {
                    let address = cursor.read_u64()?;
                    self.registers.address = FileAddress::new(self.elf, address as usize);
                }
                Ok(DwLne::SetDiscriminator) => {
                    self.registers.discriminator = cursor.uleb128()?;
                }
                // DW_LNE_define_file's file was already appended to
                // `line_table.file_entries` by `collect_define_file_entries` at
                // construction, so rows referencing it resolve by index — nothing
                // to do here. Vendor (`LoUser`/`HiUser`) and unknown (`Err`)
                // sub-opcodes are skipped by the `length` resync below.
                Ok(DwLne::DefineFile) | Ok(DwLne::LoUser) | Ok(DwLne::HiUser) | Err(_) => {}
            }
            // Resync to the end of the extended-opcode payload.
            let consumed = cursor.position();
            cursor.increment_cursor_by(
                (payload_start + length)
                    .checked_sub(consumed)
                    .ok_or_else(|| anyhow!("Extended line opcode overran its length"))?,
            );
        } else {
            // Special opcode
            assert!(opcode >= self.line_table.opcode_base);
            let adjusted_opcode = opcode - self.line_table.opcode_base;
            self.registers.address =
                self.registers.address + (adjusted_opcode / self.line_table.line_range) as usize;
            // line_base is signed (commonly negative), so the line advance must be
            // computed in signed arithmetic before folding back into the register.
            let line_advance = self.line_table.line_base as i64
                + (adjusted_opcode % self.line_table.line_range) as i64;
            self.registers.line = (self.registers.line as i64 + line_advance) as u64;
            self.current = self.registers.clone();
            self.registers.basic_block_start = false;
            self.registers.prologue_end = false;
            self.registers.epilogue_begin = false;
            self.registers.discriminator = 0;
            emitted = true;
        }
        // `cursor.position()` is relative to `self.position`, so advance by it to
        // keep `position` absolute within the `.debug_line` section.
        self.position += cursor.position();
        Ok(emitted)
    }
}

impl<'l, 'elf> Iterator for LineTableIterator<'l, 'elf> {
    type Item = Result<LineTableEntry<'elf>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.position == self.line_table.data_range.end {
            return None;
        }
        // Step through opcodes until one emits a row, fusing on error (jump to
        // the end) so a malformed program can't loop forever or be retried.
        loop {
            match self.execute_instruction() {
                Ok(true) => break,
                Ok(false) => continue,
                Err(e) => {
                    self.position = self.line_table.data_range.end;
                    return Some(Err(e));
                }
            }
        }
        let mut next = self.current.clone();
        // DWARF 4 file indices are 1-based; a `file_index` of 0 (invalid) leaves
        // the row unattributed rather than underflowing.
        next.file_entry = self.current.file_index.checked_sub(1).map(|i| i as usize);
        Some(Ok(next))
    }
}

/// Parses a CIE from `.eh_frame`. The cursor must span the whole `.eh_frame`
/// section and be positioned at the start of the CIE, so the stored
/// instruction range is an offset into the section.
fn parse_cie(cursor: &mut Cursor<'_>) -> Result<CommonInformationEntry> {
    let start = cursor.position();
    // Widened first: the field does not count itself, and a length near 2^32
    // overflows it. The range check below rejects one that long.
    let length = cursor.read_u32()? as usize + 4;
    // In `.eh_frame` the CIE id is always 0; `.debug_frame` uses 0xffffffff.
    // A CIE is only ever reached by following an FDE's CIE pointer backwards,
    // so a nonzero value here means that pointer did not land on a CIE.
    let id = cursor.read_u32()?;
    if id != 0 {
        return Err(anyhow!("Invalid CIE id {id:#x} in .eh_frame, expected 0"));
    }
    let version = cursor.read_u8()?;
    match version {
        1 | 3 | 4 => {}
        _ => return Err(anyhow!("Invalid CIE version")),
    }
    let augmentation = cursor.read_string()?;
    if !augmentation.is_empty() && augmentation.to_bytes().first() != Some(&b'z') {
        return Err(anyhow!("Invalid CIE augmentation"));
    }
    if version == 4 {
        let address_size = cursor.read_u8()?;
        let segment_size = cursor.read_u8()?;
        if address_size != 8 {
            return Err(anyhow!("Invalid address size"));
        }
        if segment_size != 0 {
            return Err(anyhow!("Invalid segment size"));
        }
    }
    let code_alignment_factor = cursor.uleb128()?;
    let data_alignment_factor = cursor.sleb128()? as u64;
    let return_address_register = if version == 1 {
        cursor.read_u8()? as u64
    } else {
        cursor.uleb128()?
    };
    // `execute_unwind_rules` recovers the caller's PC from the rule for DWARF
    // register 16, which is rip and the return address column on x86-64. A CIE
    // naming a different column would apply that rule to some other register
    // and leave rip holding the callee's value, so reject it rather than
    // returning a wrong caller PC.
    if return_address_register != 16 {
        return Err(anyhow!(
            "Unsupported CIE return address register {return_address_register}, expected 16"
        ));
    }
    let mut fde_pointer_encoding: u8 = DwEhPe::Udata8 as u8 | DwEhPe::Absptr as u8;
    for char in augmentation.to_bytes() {
        match char {
            b'z' => {
                // Indicates that there is a ULEB128 specifying the size of the augmentation data
                // (not including the ULEB128 itself).
                // If there is augmentation data,this must be the first entry in it.
                cursor.uleb128()?;
            }
            b'R' => {
                // Indicates that there is a byte specifying the encoding of FDE code pointers for linked FDEs.
                fde_pointer_encoding = cursor.read_u8()?;
            }
            b'L' => {
                cursor.read_u8()?;
            }
            b'P' => {
                /*
                Indicates that there is a byte specifying the encoding of a pointer,
                followed by the encoded pointer itself, which indicates a personality
                function used to handle language-specific tasks by exception handling
                routines.
                */
                let encoding = cursor.read_u8()?;
                parse_eh_frame_pointer_with_base(cursor, encoding, 0)?;
            }
            _ => {
                return Err(anyhow!("Invalid CIE augmentation"));
            }
        }
    }
    // The instructions span from the end of the augmentation data to the end of the CIE.
    let instructions = cursor.position()..start + length;
    if instructions.start > instructions.end || instructions.end > cursor.len() {
        return Err(anyhow!("CIE instructions extend past .eh_frame"));
    }
    let fde_has_augmentation = !augmentation.is_empty();
    return Ok(CommonInformationEntry {
        code_alignment_factor,
        data_alignment_factor,
        fde_has_augmentation,
        fde_pointer_encoding,
        instructions,
    });
}

impl CommonInformationEntry {
    /// Resolves the initial instructions within the `.eh_frame` section bytes.
    fn instructions<'e>(&self, eh_frame: &'e [u8]) -> &'e [u8] {
        &eh_frame[self.instructions.clone()]
    }
}

fn eh_frame_section(elf: &Elf) -> Result<&[u8]> {
    elf.get_section_content_by_name(c".eh_frame")
        .context(".eh_frame section missing")
}

fn text_section_start(elf: &Elf) -> Result<u64> {
    Ok(elf
        .get_section_start_address(c".text")
        .map(|a| a.address as u64)
        .unwrap_or(0))
}

fn got_plt_section_start(elf: &Elf) -> Result<u64> {
    Ok(elf
        .get_section_start_address(c".got.plt")
        .map(|a| a.address as u64)
        .unwrap_or(0))
}

fn parse_eh_frame_pointer_with_base(
    cursor: &mut Cursor<'_>,
    encoding: u8,
    base: u64,
) -> Result<u64> {
    Ok(base
        // The least significant 4 bits of the encoding byte tell us how to interpret the pointer
        .wrapping_add(match DwEhPe::try_from(encoding & 0x0f)? {
            DwEhPe::Absptr => cursor.read_u64()?,
            DwEhPe::Uleb128 => cursor.uleb128()?,
            DwEhPe::Udata2 => cursor.read_u16()? as u64,
            DwEhPe::Udata4 => cursor.read_u32()? as u64,
            DwEhPe::Udata8 => cursor.read_u64()? as u64,
            DwEhPe::Sleb128 => cursor.sleb128()? as u64,
            DwEhPe::Sdata2 => cursor.read_i16()? as u64,
            DwEhPe::Sdata4 => cursor.read_i32()? as u64,
            DwEhPe::Sdata8 => cursor.read_i64()? as u64,
            _ => return Err(anyhow!("Unknown eh_frame pointer encoding")),
        }))
}

fn parse_eh_frame_pointer(
    cursor: &mut Cursor<'_>,
    encoding: u8,
    pc: u64,
    text_section_start: u64,
    data_section_start: u64,
    function_start: u64,
) -> Result<u64> {
    // Most significant 4 bits of the encoding byte, which tell us what address the pointer is relative to.
    let base = match DwEhPe::try_from(encoding & 0x70)? {
        DwEhPe::Absptr => 0,
        DwEhPe::Pcrel => pc,
        DwEhPe::Textrel => text_section_start,
        DwEhPe::Datarel => data_section_start,
        DwEhPe::Funcrel => function_start,
        _ => {
            return Err(anyhow!("Unknown eh_frame pointer encoding"));
        }
    };
    return parse_eh_frame_pointer_with_base(cursor, encoding, base);
}

impl CallFrameInformation {
    fn new(elf: &Elf) -> Result<Self> {
        Ok(Self {
            eh_hdr: parse_eh_hdr(elf)?,
            cie_cache: RefCell::new(HashMap::new()),
        })
    }

    /// Returns the CIE at `offset` within `eh_frame`, parsing and caching it on first use.
    fn get_cie(&self, eh_frame: &[u8], offset: usize) -> Result<Rc<CommonInformationEntry>> {
        if let Some(cie) = self.cie_cache.borrow().get(&offset) {
            return Ok(Rc::clone(cie));
        }
        let mut cursor = Cursor::new(eh_frame);
        cursor.increment_cursor_by(offset);
        let cie = Rc::new(parse_cie(&mut cursor)?);
        self.cie_cache.borrow_mut().insert(offset, Rc::clone(&cie));
        Ok(cie)
    }

    /// Parses the FDE whose PC range contains `pc`. Returns `Ok(None)` when no
    /// FDE covers `pc`. `elf` must be the ELF `pc` belongs to.
    ///
    /// The lookup always uses the `.eh_frame_hdr` binary search table. It never
    /// scans `.eh_frame` linearly. `Dwarf::new` fails when the header is
    /// missing, so a `Dwarf` always has one. `Err` means malformed CFI data or a
    /// missing `.eh_frame` section.
    fn fde_at<'e>(
        &self,
        elf: &'e Elf,
        pc: FileAddress<'e>,
    ) -> Result<Option<FrameDescriptionEntry<'e>>> {
        let Some(fde_offset) = self.eh_hdr.fde_offset_for_pc(elf, pc)? else {
            return Ok(None);
        };
        // `parse_fde` needs a cursor over the whole section, because it
        // follows the FDE's pointer back to its CIE.
        let mut cursor = Cursor::new(eh_frame_section(elf)?);
        cursor.increment_cursor_by(fde_offset);
        let fde = parse_fde(self, elf, &mut cursor)?;
        // The search table finds the last FDE starting at or before `pc`, so
        // `pc` should not precede the range. It can still fall in a gap after
        // that FDE's range ends.
        let start = fde.initial_location.address as u64;
        let end = start.saturating_add(fde.address_range);
        if (start..end).contains(&(pc.address as u64)) {
            Ok(Some(fde))
        } else {
            Ok(None)
        }
    }

    /// Unwinds one frame. `pc` is a file address so we know which ELF it
    /// belongs to (needed for shared libraries later). Fills in the CFA on
    /// `regs` and returns the register set for the caller's frame.
    pub(crate) fn unwind<'elf>(
        &self,
        proc: &Process,
        pc: FileAddress<'elf>,
        regs: &mut Registers,
    ) -> Result<Registers> {
        let context = self.unwind_context_at(pc)?;
        execute_unwind_rules(&context, regs, proc)
    }

    /// Builds the row of the unwind table that applies at `pc`. This is the
    /// half of unwinding that only reads `.eh_frame`, so unlike
    /// [`execute_unwind_rules`] it runs without a live process, which is what
    /// the `cfi_*` fuzz targets need.
    fn unwind_context_at<'elf>(&self, pc: FileAddress<'elf>) -> Result<UnwindContext<'elf>> {
        let elf = pc.elf_handle;
        let fde = self
            .fde_at(elf, pc)?
            .ok_or_else(|| anyhow!("No unwind information at PC"))?;
        let eh_frame_bytes = eh_frame_section(elf)?;
        let mut context =
            UnwindContext::new(elf, Cursor::new(fde.cie.instructions(eh_frame_bytes)));
        while !context.cursor.is_at_end() {
            execute_cfi_instruction(elf, &fde, &mut context)?;
        }
        // After the loop terminates, ctx.register_rules will store the current set
        // of register rules, so we copy it into the ctx.cie_register_rules field to save
        // the register rules for later
        context.cie_register_rules = context.register_rules.clone();
        context.cursor = Cursor::new(fde.instruction_bytes);
        context.location = fde.initial_location;

        while !context.cursor.is_at_end() && context.location <= pc {
            execute_cfi_instruction(elf, &fde, &mut context)?;
        }
        Ok(context)
    }
}

/// Parses an FDE from `.eh_frame`. The cursor must span the whole `.eh_frame`
/// section and be positioned at the start of the FDE.
/// Future me: Go read https://lesenechal.fr/en/linux/unwinding-the-stack-the-hard-way. You will be confused.
fn parse_fde<'e>(
    cfi: &CallFrameInformation,
    elf: &'e Elf,
    cursor: &mut Cursor<'e>,
) -> Result<FrameDescriptionEntry<'e>> {
    let eh_frame_sh_offset = elf
        .get_section_header_by_name(c".eh_frame")
        .ok_or_else(|| anyhow!("Failed to find .eh_frame section header"))?
        .sh_addr as usize;

    let start = cursor.position();
    // Because the length field doesn’t include its own size
    let length = cursor.read_u32()? as usize + 4;

    // The CIE pointer is a 32-bit offset from this field's position back to
    // the CIE within .eh_frame.
    let cie_pointer_section_offset = cursor.position();
    let cie_pointer_value = cursor.read_u32()? as usize;
    let cie_section_offset = cie_pointer_section_offset
        .checked_sub(cie_pointer_value)
        .ok_or_else(|| anyhow!("FDE CIE pointer points before .eh_frame"))?;
    let cie = cfi.get_cie(cursor.bytes, cie_section_offset)?;

    // Parse is initial_location
    // "initial_location" is the start address of the PC range that this FDE covers — the first machine instruction the FDE's unwinding rules apply to.
    let current_file_offset = (eh_frame_sh_offset + cursor.position()) as u64;
    let initial_location_addr = parse_eh_frame_pointer(
        cursor,
        cie.fde_pointer_encoding,
        current_file_offset,
        text_section_start(elf)?,
        0,
        0,
    )?;
    let initial_location = FileAddress {
        elf_handle: elf,
        address: initial_location_addr as usize,
    };

    let address_range = parse_eh_frame_pointer_with_base(cursor, cie.fde_pointer_encoding, 0)?;

    if cie.fde_has_augmentation {
        // we’ll just read the length of the data and skip past it.
        let augmentation_length = cursor.uleb128()? as usize;
        cursor.increment_cursor_by(augmentation_length);
    }

    let instruction_bytes = cursor
        .bytes
        .get(cursor.position()..start + length)
        .ok_or_else(|| anyhow!("FDE instructions extend past .eh_frame"))?;

    Ok(FrameDescriptionEntry {
        cie,
        initial_location,
        address_range,
        instruction_bytes,
    })
}

fn eh_frame_hdr_section(elf: &Elf) -> Result<&[u8]> {
    elf.get_section_content_by_name(c".eh_frame_hdr")
        .context(".eh_frame_hdr section missing")
}

fn parse_eh_hdr(elf: &Elf) -> Result<EhHdr> {
    let mut cursor = Cursor::new(eh_frame_hdr_section(elf)?);
    // Version 1 is the only defined `.eh_frame_hdr` version, and the field
    // layout below assumes it.
    let version = cursor.read_u8()?;
    if version != 1 {
        return Err(anyhow!(
            "Invalid .eh_frame_hdr version {version}, expected 1"
        ));
    }
    let eh_frame_ptr_enc = cursor.read_u8()?;
    let fde_count_enc = cursor.read_u8()?;
    let table_enc = cursor.read_u8()?;
    // Discard the .eh_frame pointer; we retrieve it from sdb::elf directly
    let _ = parse_eh_frame_pointer_with_base(&mut cursor, eh_frame_ptr_enc, 0)?;
    let fde_count = parse_eh_frame_pointer_with_base(&mut cursor, fde_count_enc, 0)?;
    Ok(EhHdr {
        search_table_offset: cursor.position(),
        count: fde_count as usize,
        encoding: table_enc,
    })
}

impl EhHdr {
    /// Binary-searches the `.eh_frame_hdr` table for the last FDE whose
    /// initial location is at or before `pc`, and returns that FDE's offset
    /// within the `.eh_frame` section. `elf` must be the ELF this header was
    /// parsed from.
    fn fde_offset_for_pc(&self, elf: &Elf, pc: FileAddress<'_>) -> Result<Option<usize>> {
        let section_data = eh_frame_hdr_section(elf)?;
        let text_section_start = text_section_start(elf)?;
        let eh_hdr_sh_offset = elf
            .get_section_header_by_name(c".eh_frame_hdr")
            .context(".eh_frame_hdr section missing")?
            .sh_addr as usize;
        let encoding_size = eh_frame_pointer_encoding_size(self.encoding)?;
        // Each row of the table stores two values, so the row size is twice the size of the pointer encoding.
        let row_size = 2 * encoding_size;
        let table_start = self.search_table_offset;
        let eh_hdr_file_offset = eh_hdr_sh_offset as u64;
        // Bound every read by the table's end, and reject a `count` that runs
        // past the section instead of panicking on the slice.
        let table = self
            .count
            .checked_mul(row_size)
            .and_then(|table_len| table_start.checked_add(table_len))
            .and_then(|table_end| section_data.get(..table_end))
            .ok_or_else(|| anyhow!(".eh_frame_hdr search table extends past the section"))?;
        let mut low: usize = 0;
        let mut high: usize = self.count;
        while low < high {
            let mid = low + (high - low) / 2;
            let mut cursor = Cursor::new(&table[table_start + mid * row_size..]);
            let current_file_offset = (eh_hdr_sh_offset + table_start + mid * row_size) as u64;
            let entry_address = parse_eh_frame_pointer(
                &mut cursor,
                self.encoding,
                current_file_offset,
                text_section_start,
                eh_hdr_file_offset,
                0,
            )?;
            if entry_address <= pc.address as u64 {
                low = mid + 1;
            } else {
                high = mid;
            }
        }
        if low == 0 {
            return Ok(None);
        }
        let result_index = low - 1;
        // Skip past the initial_location (first column) to the FDE pointer.
        let fde_ptr_start = table_start + result_index * row_size + encoding_size;
        let mut cursor = Cursor::new(&table[fde_ptr_start..]);
        let fde_ptr_file_offset = (eh_hdr_sh_offset + fde_ptr_start) as u64;
        let fde_file_offset = parse_eh_frame_pointer(
            &mut cursor,
            self.encoding,
            fde_ptr_file_offset,
            text_section_start,
            eh_hdr_file_offset,
            0,
        )?;
        let eh_frame_sh_offset = elf
            .get_section_header_by_name(c".eh_frame")
            .context(".eh_frame section missing")?
            .sh_addr;
        let fde_section_offset = fde_file_offset
            .checked_sub(eh_frame_sh_offset)
            .map(|offset| offset as usize)
            .filter(|&offset| offset < eh_frame_section(elf).map_or(0, <[u8]>::len))
            .ok_or_else(|| anyhow!(".eh_frame_hdr FDE pointer is outside .eh_frame"))?;
        Ok(Some(fde_section_offset))
    }
}

fn eh_frame_pointer_encoding_size(encoding: u8) -> Result<usize> {
    match DwEhPe::try_from_primitive(encoding & 0x7)? {
        DwEhPe::Absptr => Ok(8),
        DwEhPe::Udata2 => Ok(2),
        DwEhPe::Udata4 => Ok(4),
        DwEhPe::Udata8 => Ok(8),
        _ => Err(anyhow!("Invalid pointer encoding")),
    }
}

impl<'elf> UnwindContext<'elf> {
    fn new(elf: &'elf Elf, cursor: Cursor<'elf>) -> Self {
        UnwindContext {
            cursor,
            location: FileAddress {
                elf_handle: elf,
                address: 0,
            },
            cfa_rule: CfaRegisterRule { reg: 0, offset: 0 },
            register_rules: HashMap::new(),
            cie_register_rules: HashMap::new(),
            register_rule_stack: Vec::new(),
        }
    }

    /// The sum wraps like the product: a malformed alignment factor can send
    /// the location past the end of the address space, and the caller's
    /// `location <= pc` check still ends the walk.
    fn advance_location(&mut self, delta: u64, code_alignment_factor: u64) {
        let offset = delta.wrapping_mul(code_alignment_factor);
        self.location.address = self.location.address.wrapping_add(offset as usize);
    }

    /// Resets the rule for `register` to the one the CIE gave it.
    fn restore_register(&mut self, register: u32) {
        match self.cie_register_rules.get(&register) {
            Some(rule) => self.register_rules.insert(register, *rule),
            None => self.register_rules.remove(&register),
        };
    }
}

/// Executes the single CFI instruction at the context's cursor and updates
/// the unwind context.
///
/// Call frame information describes, for each instruction address in a
/// function, how to recover the caller's registers. It is stored as a small
/// bytecode program instead of a full table. Running that program up to a
/// given address produces the table row for that address.
///
/// Each call decodes one opcode and its operands, leaves the cursor at the
/// next instruction, and does one of the following:
///
/// - moves `ctx.location` forward (`advance_loc*`, `set_loc`)
/// - changes the rule for computing the CFA (`def_cfa*`)
/// - changes the rule for recovering one register (`offset*`, `val_offset*`,
///   `register`, `undefined`, `same_value`, `restore*`)
/// - saves or restores the current rules (`remember_state`, `restore_state`)
/// - does nothing (`nop`)
///
/// This only builds rules. It does not read the process's registers or memory.
///
/// The caller drives the loop. It first runs the CIE's initial instructions,
/// copies the result into `ctx.cie_register_rules` for `restore*` to use, and
/// then runs the FDE's instructions until `ctx.location` passes the target PC.
///
/// Returns an error for unknown or vendor-specific opcodes, for DWARF
/// expression opcodes (not yet implemented), and for `restore_state` with no
/// saved state.
fn execute_cfi_instruction<'elf>(
    elf: &'elf Elf,
    fde: &FrameDescriptionEntry<'elf>,
    ctx: &mut UnwindContext<'elf>,
) -> Result<()> {
    let cie = &*(fde.cie);
    let current = &mut ctx.cursor;
    let text_section_start = text_section_start(elf)?;
    let plt_start = got_plt_section_start(elf)?;

    // The top two bits select a primary opcode, which carries its operand in
    // the low six bits.
    let opcode = current.read_u8()?;
    let primary_opcode = opcode & 0b1100_0000;
    let extended_opcode = opcode & 0b0011_1111;
    // A zero primary opcode means the low six bits are the opcode itself.
    let operation = if primary_opcode != 0 {
        primary_opcode
    } else {
        extended_opcode
    };
    let data_alignment_factor = cie.data_alignment_factor as i64;

    match DwCfa::try_from(operation)? {
        DwCfa::AdvanceLoc => {
            // The DW_CFA_advance_loc instruction advances the current location by the
            // value encoded in the least significant 6 bits of the opcode, multiplied by the
            // code_alignment_factor.
            ctx.advance_location(u64::from(extended_opcode), cie.code_alignment_factor);
        }
        DwCfa::Offset => {
            // The DW_CFA_offset instruction takes two operands: a
            // DWARF register number encoded in the least significant 6 bits of the opcode
            // and an additional ULEB128 offset. Then, it sets the rule for the given register
            // to offset(N), where N is the given offset multiplied by data_alignment_factor.
            let offset = (current.uleb128()? as i64).wrapping_mul(data_alignment_factor);
            ctx.register_rules.insert(
                u32::from(extended_opcode),
                CallFrameInformationRule::Offset(offset),
            );
        }
        DwCfa::Restore => {
            // The DW_CFA_restore instruction takes one operand, a DWARF register number
            // encoded in the least significant 6 bits of the opcode, and then resets the rule
            // for the given register to its original value in the CIE’s register rules.
            ctx.restore_register(u32::from(extended_opcode));
        }
        DwCfa::Nop => {}
        DwCfa::SetLoc => {
            // A PC-relative pointer is relative to the address of the field
            // itself. The cursor spans a sub-slice of .eh_frame, so first find
            // where that slice sits within the section.
            let eh_frame = eh_frame_section(elf)?;
            let section_address = elf
                .get_section_header_by_name(c".eh_frame")
                .context(".eh_frame section missing")?
                .sh_addr;
            let section_offset =
                current.bytes.as_ptr().addr() - eh_frame.as_ptr().addr() + current.position();
            let location = parse_eh_frame_pointer(
                current,
                cie.fde_pointer_encoding,
                section_address + section_offset as u64,
                text_section_start,
                plt_start,
                fde.initial_location.address as u64,
            )?;
            ctx.location = FileAddress::new(elf, location as usize);
        }
        DwCfa::AdvanceLoc1 => {
            let delta = u64::from(current.read_u8()?);
            ctx.advance_location(delta, cie.code_alignment_factor);
        }
        DwCfa::AdvanceLoc2 => {
            let delta = u64::from(current.read_u16()?);
            ctx.advance_location(delta, cie.code_alignment_factor);
        }
        DwCfa::AdvanceLoc4 => {
            let delta = u64::from(current.read_u32()?);
            ctx.advance_location(delta, cie.code_alignment_factor);
        }
        // The DW_CFA_def_cfa* instructions set the rule for computing the CFA,
        // which is the value of a register plus an offset.
        DwCfa::DefCfa => {
            // Sets both the register and the offset. Both operands are ULEB128.
            // The offset is in bytes; data_alignment_factor does not apply.
            ctx.cfa_rule.reg = current.uleb128()? as u32;
            ctx.cfa_rule.offset = current.uleb128()? as i64;
        }
        DwCfa::DefCfaSf => {
            // Like DW_CFA_def_cfa, but the offset is a SLEB128, so it can be
            // negative. It is also factored: multiply it by
            // data_alignment_factor to get bytes.
            ctx.cfa_rule.reg = current.uleb128()? as u32;
            ctx.cfa_rule.offset = current.sleb128()?.wrapping_mul(data_alignment_factor);
        }
        DwCfa::DefCfaRegister => {
            // Changes only the register and keeps the current offset. A typical
            // use is in a prologue, after `mov rbp, rsp`, to switch from rsp to
            // rbp.
            ctx.cfa_rule.reg = current.uleb128()? as u32;
        }
        DwCfa::DefCfaOffset => {
            // Changes only the offset and keeps the current register. A typical
            // use is after a `push` or `sub rsp, N` moves the stack pointer.
            // The ULEB128 offset is in bytes (not factored).
            ctx.cfa_rule.offset = current.uleb128()? as i64;
        }
        DwCfa::DefCfaOffsetSf => {
            // Like DW_CFA_def_cfa_offset, but the offset is a factored SLEB128.
            ctx.cfa_rule.offset = current.sleb128()?.wrapping_mul(data_alignment_factor);
        }
        DwCfa::Undefined => {
            let register = current.uleb128()? as u32;
            ctx.register_rules
                .insert(register, CallFrameInformationRule::Undefined);
        }
        DwCfa::SameValue => {
            let register = current.uleb128()? as u32;
            ctx.register_rules
                .insert(register, CallFrameInformationRule::Same);
        }
        DwCfa::OffsetExtended => {
            let register = current.uleb128()? as u32;
            let offset = (current.uleb128()? as i64).wrapping_mul(data_alignment_factor);
            ctx.register_rules
                .insert(register, CallFrameInformationRule::Offset(offset));
        }
        DwCfa::OffsetExtendedSf => {
            let register = current.uleb128()? as u32;
            let offset = current.sleb128()?.wrapping_mul(data_alignment_factor);
            ctx.register_rules
                .insert(register, CallFrameInformationRule::Offset(offset));
        }
        DwCfa::ValOffset => {
            let register = current.uleb128()? as u32;
            let offset = (current.uleb128()? as i64).wrapping_mul(data_alignment_factor);
            ctx.register_rules
                .insert(register, CallFrameInformationRule::ValOffset(offset));
        }
        DwCfa::ValOffsetSf => {
            let register = current.uleb128()? as u32;
            let offset = current.sleb128()?.wrapping_mul(data_alignment_factor);
            ctx.register_rules
                .insert(register, CallFrameInformationRule::ValOffset(offset));
        }
        DwCfa::Register => {
            let register = current.uleb128()? as u32;
            let source = current.uleb128()? as u32;
            ctx.register_rules
                .insert(register, CallFrameInformationRule::Register(source));
        }
        DwCfa::RestoreExtended => {
            let register = current.uleb128()? as u32;
            ctx.restore_register(register);
        }
        DwCfa::RememberState => {
            ctx.register_rule_stack
                .push((ctx.register_rules.clone(), ctx.cfa_rule));
        }
        DwCfa::RestoreState => {
            let (register_rules, cfa_rule) = ctx
                .register_rule_stack
                .pop()
                .context("DW_CFA_restore_state without a remembered state")?;
            ctx.register_rules = register_rules;
            ctx.cfa_rule = cfa_rule;
        }
        DwCfa::DefCfaExpression | DwCfa::Expression | DwCfa::ValExpression => {
            return Err(anyhow!("DWARF expressions are not yet implemented"));
        }
        DwCfa::LoUser | DwCfa::HiUser => {
            return Err(anyhow!("Unsupported CFI opcode: {operation:#x}"));
        }
    }
    Ok(())
}

/// Applies the unwind rules in `ctx` to `old_regs` and returns the register
/// set for the caller's frame.
///
/// By the time this runs, `execute_cfi_instruction` has built one row of the
/// unwind table in `ctx`: a rule for the CFA and a rule per register. This
/// function turns that row into values.
///
/// It works in three steps:
///
/// 1. Compute the CFA. Read the register named by `ctx.cfa_rule`, add the
///    offset, and record the result on `old_regs` with `set_cfa`. The CFA is
///    also the caller's `rsp`, so write it there.
/// 2. Walk `ctx.register_rules`. Each rule says how to recover one register
///    in the caller:
///    - `Undefined`: mark it undefined. The caller has no value for it.
///    - `Same`: leave it alone. The caller's copy is unchanged.
///    - `Register(src)`: copy the current value of register `src`.
///    - `Offset(n)`: the value was saved in memory at `CFA + n`. Read 8
///      bytes from the process.
///    - `ValOffset(n)`: the value is `CFA + n` itself. Nothing is read.
/// 3. Return the new register set.
///
/// All reads come from `old_regs` and all writes go to a copy, so the order
/// of the rules does not change the result. The writes stay in that copy and
/// are not committed to the inferior.
///
/// Returns an error if a DWARF register number has no matching register, if
/// the CFA register is not 64 bits, or if a saved value cannot be read from
/// memory.
fn execute_unwind_rules(
    ctx: &UnwindContext<'_>,
    old_regs: &mut Registers,
    proc: &Process,
) -> Result<Registers> {
    let register_info = |dwarf_id: u32| {
        get_register_info_by_dwarf_id(dwarf_id as i32)
            .with_context(|| format!("No register with DWARF number {dwarf_id}"))
    };
    let mut unwound_regs = old_regs.clone();

    let cfa_reg_info = register_info(ctx.cfa_rule.reg)?;
    let RegisterValue::U64(cfa_reg_value) = old_regs.get_register_value(cfa_reg_info.id)? else {
        return Err(anyhow!("CFA register {} is not 64 bits", cfa_reg_info.name));
    };
    let cfa = cfa_reg_value.wrapping_add_signed(ctx.cfa_rule.offset);
    old_regs.set_cfa(VirtAddress::new(cfa as usize));

    let rsp_info =
        get_register_info(RegisterId::rsp).context("Failed to get register info for rsp")?;
    unwound_regs.set_register_value(rsp_info, RegisterValue::U64(cfa))?;

    for (&dwarf_id, &rule) in &ctx.register_rules {
        let reg_info = register_info(dwarf_id)?;
        match rule {
            CallFrameInformationRule::Undefined => unwound_regs.undefine(reg_info.id),
            CallFrameInformationRule::Same => {}
            CallFrameInformationRule::Register(source) => {
                let value = old_regs.get_register_value(register_info(source)?.id)?;
                unwound_regs.set_register_value(reg_info, value)?;
            }
            CallFrameInformationRule::Offset(offset) => {
                let address = VirtAddress::new(cfa.wrapping_add_signed(offset) as usize);
                let bytes = proc.read_memory(address, 8)?;
                let value = u64::from_le_bytes(
                    bytes
                        .as_slice()
                        .try_into()
                        .context("Short read of a saved register")?,
                );
                unwound_regs.set_register_value(reg_info, RegisterValue::U64(value))?;
            }
            CallFrameInformationRule::ValOffset(offset) => {
                let value = cfa.wrapping_add_signed(offset);
                unwound_regs.set_register_value(reg_info, RegisterValue::U64(value))?;
            }
        }
    }
    Ok(unwound_regs)
}

/// Entry points for the harnesses in `fuzz/`. They return only a count so
/// the private parser types stay private.
#[cfg(feature = "fuzzing")]
pub mod fuzz_api {
    use anyhow::Result;

    pub fn parse_compile_units(debug_info: &[u8]) -> Result<usize> {
        super::parse_compile_units(debug_info).map(|units| units.len())
    }

    pub fn parse_abbrev_table(section: &[u8], offset: usize) -> Result<usize> {
        super::parse_abbrev_table_from_section(section, offset).map(|table| table.len())
    }

    /// Loads `path` as an ELF and exercises the stack unwinder's `.eh_frame`
    /// half: the `.eh_frame_hdr` index, every record in `.eh_frame`, and the
    /// CFI interpreter. Records are parsed where they lie, so a broken index
    /// does not hide the rest of the section.
    ///
    /// Stops before `execute_unwind_rules`, which reads the inferior's stack.
    /// Returns the number of rules built, so the work is not optimized away.
    pub fn walk_cfi(path: &std::path::Path) -> Result<usize> {
        use super::{CallFrameInformation, Cursor, FileAddress, eh_frame_section};

        // A length field and the CIE id or pointer after it.
        const RECORD_HEADER_SIZE: usize = 8;
        // A corrupt length can leave a long run of tiny records.
        const MAX_RECORDS: usize = 2048;

        let elf = crate::elf::Elf::new(path)?;
        let cfi = CallFrameInformation::new(&elf)?;
        let eh_frame = eh_frame_section(&elf)?;

        let mut rules = 0usize;
        let mut offset = 0usize;
        for _ in 0..MAX_RECORDS {
            let Some(header) = eh_frame.get(offset..offset + RECORD_HEADER_SIZE) else {
                break;
            };
            let length = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
            // A zero length terminates the section.
            if length == 0 {
                break;
            }
            let mut cursor = Cursor::new(eh_frame);
            cursor.increment_cursor_by(offset);
            // Zero where an FDE holds its CIE pointer marks a CIE. Parsing it
            // here covers one that no FDE refers to.
            if header[4..] == [0, 0, 0, 0] {
                let _ = super::parse_cie(&mut cursor);
            } else if let Ok(fde) = super::parse_fde(&cfi, &elf, &mut cursor) {
                let start = fde.initial_location.address;
                let range = fde.address_range as usize;
                // Either end of the FDE's range, a point inside, and one
                // address on each side of it.
                let probes = [
                    start.wrapping_sub(1),
                    start,
                    start.wrapping_add(range / 2),
                    start.wrapping_add(range.saturating_sub(1)),
                    start.wrapping_add(range),
                ];
                for probe in probes {
                    if let Ok(context) = cfi.unwind_context_at(FileAddress::new(&elf, probe)) {
                        rules += context.register_rules.len();
                    }
                }
            }
            offset = offset.saturating_add(length + 4);
        }
        Ok(rules)
    }

    /// Loads `path` as an ELF and walks everything the parser exposes: every
    /// DIE, its common attributes, the function index and the line tables.
    pub fn walk_dwarf(path: &std::path::Path) -> Result<usize> {
        use super::{Die, DwAt, Dwarf};
        use std::rc::Rc;

        const ATTRS: [DwAt; 9] = [
            DwAt::Name,
            DwAt::LowPc,
            DwAt::HighPc,
            DwAt::Ranges,
            DwAt::StmtList,
            DwAt::Type,
            DwAt::Location,
            DwAt::DeclFile,
            DwAt::DeclLine,
        ];

        let elf = Rc::new(crate::elf::Elf::new(path)?);
        let Some(dwarf) = Dwarf::new(elf)? else {
            return Ok(0);
        };
        let mut visited = 0;
        for cu_index in 0..dwarf.compile_units().len() {
            // An explicit stack keeps deeply nested input from overflowing ours.
            let mut stack = vec![vec![dwarf.root_of(cu_index)?].into_iter()];
            while let Some(level) = stack.last_mut() {
                let Some(die) = level.next() else {
                    stack.pop();
                    continue;
                };
                visited += 1;
                for attr in ATTRS {
                    if let Some(attr) = die.get_attr(attr) {
                        let _ = attr.as_address();
                        let _ = attr.as_section_offset();
                        let _ = attr.as_int();
                        let _ = attr.as_block();
                        let _ = attr.as_reference();
                        let _ = attr.as_string();
                        if let Ok(ranges) = attr.as_range_list() {
                            ranges.iter().take(64).for_each(drop);
                        }
                    }
                }
                if let Some(children) = die.children()
                    && stack.len() < 64
                {
                    let kids: Vec<Die<'_>> = children.map_while(Result::ok).collect();
                    stack.push(kids.into_iter());
                }
            }
            if let Some(rows) = dwarf.lines(cu_index) {
                rows.take(4096).for_each(drop);
            }
        }
        visited += dwarf.function_names().count();
        Ok(visited)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encodes one `.debug_ranges` integer pair (low, high) as little-endian bytes.
    fn pair(low: u64, high: u64) -> Vec<u8> {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&low.to_le_bytes());
        v.extend_from_slice(&high.to_le_bytes());
        v
    }

    #[test]
    fn range_list_advances_across_multiple_entries() {
        let mut data = Vec::new();
        data.extend(pair(0x10, 0x20));
        data.extend(pair(0x30, 0x40));
        data.extend(pair(0, 0)); // end-of-list

        let e1 = next_raw_range_entry(&data, 0, 0).unwrap().unwrap();
        assert_eq!((e1.base, e1.low, e1.high), (0, 0x10, 0x20));
        assert_eq!(e1.next_position, 16);

        // Regression: the position must advance to the *second* entry rather than
        // re-reading the first (the old `self.position = cursor.position()` bug).
        let e2 = next_raw_range_entry(&data, e1.next_position, e1.base)
            .unwrap()
            .unwrap();
        assert_eq!((e2.base, e2.low, e2.high), (0, 0x30, 0x40));
        assert_eq!(e2.next_position, 32);

        assert!(
            next_raw_range_entry(&data, e2.next_position, e2.base)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn range_list_applies_base_address_selector() {
        let mut data = Vec::new();
        data.extend(pair(u64::MAX, 0x1000)); // base-address selector
        data.extend(pair(0x10, 0x20)); // offsets relative to the new base
        data.extend(pair(0, 0)); // end-of-list

        let e = next_raw_range_entry(&data, 0, 0).unwrap().unwrap();
        assert_eq!(e.base, 0x1000);
        assert_eq!((e.low, e.high), (0x10, 0x20));
        // Selector (16 bytes) + entry (16 bytes) consumed.
        assert_eq!(e.next_position, 32);

        assert!(
            next_raw_range_entry(&data, e.next_position, e.base)
                .unwrap()
                .is_none()
        );
    }

    // --- Compile-unit header parsing -----------------------------------------

    /// Encodes a DWARF32 CU header followed by `die_bytes`. `unit_length` is
    /// written verbatim so malformed-length cases can be exercised; use
    /// [`cu_bytes`] for a self-consistent header.
    fn cu_bytes_raw(
        unit_length: u32,
        version: u16,
        abbrev_offset: u32,
        address_size: u8,
        die_bytes: &[u8],
    ) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&unit_length.to_le_bytes());
        v.extend_from_slice(&version.to_le_bytes());
        v.extend_from_slice(&abbrev_offset.to_le_bytes());
        v.push(address_size);
        v.extend_from_slice(die_bytes);
        v
    }

    /// A well-formed DWARF32 v4 header (version 4, 8-byte addresses) wrapping
    /// `die_bytes`, with a self-consistent `unit_length`.
    fn cu_bytes(abbrev_offset: u32, die_bytes: &[u8]) -> Vec<u8> {
        // unit_length counts everything after the length field itself:
        // version (2) + abbrev_offset (4) + address_size (1) + DIE bytes.
        let unit_length = (2 + 4 + 1 + die_bytes.len()) as u32;
        cu_bytes_raw(unit_length, 4, abbrev_offset, 8, die_bytes)
    }

    #[test]
    fn parse_compile_unit_reads_well_formed_header() {
        let die_bytes = [0xAA, 0xBB, 0xCC];
        let bytes = cu_bytes(0x1234, &die_bytes);
        let mut cursor = Cursor::new(&bytes);

        let cu = parse_compile_unit(&mut cursor).expect("valid CU header parses");
        assert_eq!(cu.abbrev_offset, 0x1234);
        assert_eq!(cu.debug_info_offset, 0);
        // data_range strips the header and covers only the DIE bytes.
        assert_eq!(cu.data_range, COMPILE_UNIT_HEADER_SIZE..bytes.len());
        assert_eq!(cu.data_range.len(), die_bytes.len());
        // The cursor is left just past the whole CU.
        assert_eq!(cursor.position(), bytes.len());
    }

    #[test]
    fn parse_compile_unit_rejects_oversized_unit_length() {
        // Found by the dwarf_compile_units fuzzer: size + 4 overflowed u32.
        let bytes = cu_bytes_raw(0xffff_fffc, 4, 0, 8, &[]);
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_unit_rejects_length_past_end_of_section() {
        let bytes = cu_bytes_raw(100, 4, 0, 8, &[0u8; 2]);
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_unit_rejects_length_shorter_than_header() {
        // end would land before the cursor, underflowing `end - position`.
        let bytes = cu_bytes_raw(0, 4, 0, 8, &[]);
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_unit_rejects_dwarf64() {
        // A unit_length of 0xffffffff signals the (unsupported) 64-bit format.
        let bytes = cu_bytes_raw(0xffff_ffff, 4, 0, 8, &[]);
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_unit_rejects_unsupported_version() {
        let die_bytes = [0u8; 2];
        let unit_length = (2 + 4 + 1 + die_bytes.len()) as u32;
        let bytes = cu_bytes_raw(unit_length, 5, 0, 8, &die_bytes); // version 5
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_unit_rejects_non_8_byte_addresses() {
        let die_bytes = [0u8; 2];
        let unit_length = (2 + 4 + 1 + die_bytes.len()) as u32;
        let bytes = cu_bytes_raw(unit_length, 4, 0, 4, &die_bytes); // 4-byte addresses
        let mut cursor = Cursor::new(&bytes);
        assert!(parse_compile_unit(&mut cursor).is_err());
    }

    #[test]
    fn parse_compile_units_tracks_offsets_across_units() {
        // Two back-to-back CUs with 3- and 5-byte DIE bodies.
        let first = cu_bytes(0x10, &[1, 2, 3]);
        let second = cu_bytes(0x20, &[4, 5, 6, 7, 8]);
        let mut section = first.clone();
        section.extend_from_slice(&second);

        let cus = parse_compile_units(&section).expect("two CUs parse");
        assert_eq!(cus.len(), 2);

        assert_eq!(cus[0].debug_info_offset, 0);
        assert_eq!(cus[0].abbrev_offset, 0x10);
        assert_eq!(cus[0].data_range, COMPILE_UNIT_HEADER_SIZE..first.len());

        // The second CU's footprint starts exactly where the first ends, and its
        // data_range skips its own header.
        assert_eq!(cus[1].debug_info_offset, first.len());
        assert_eq!(cus[1].abbrev_offset, 0x20);
        let second_data_start = first.len() + COMPILE_UNIT_HEADER_SIZE;
        assert_eq!(cus[1].data_range, second_data_start..section.len());
    }

    // --- Abbreviation table parsing ------------------------------------------

    /// Unsigned LEB128 encoding of `value`.
    fn uleb(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                break;
            }
        }
        out
    }

    /// Encodes one abbreviation declaration: code, tag, children flag, and its
    /// (attr, form) specs terminated by the 0,0 pair.
    fn abbrev_decl(code: u64, tag: u64, has_children: bool, specs: &[(u64, u64)]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(uleb(code));
        v.extend(uleb(tag));
        v.push(if has_children { 1 } else { 0 });
        for &(attr, form) in specs {
            v.extend(uleb(attr));
            v.extend(uleb(form));
        }
        v.extend(uleb(0)); // attr terminator
        v.extend(uleb(0)); // form terminator
        v
    }

    #[test]
    fn parse_abbrev_table_round_trips_declarations() {
        let mut section = Vec::new();
        section.extend(abbrev_decl(
            1,
            DwTag::CompileUnit as u64,
            true,
            &[
                (DwAt::Name as u64, DwForm::Strp as u64),
                (DwAt::Language as u64, DwForm::Data1 as u64),
            ],
        ));
        section.extend(abbrev_decl(
            2,
            DwTag::BaseType as u64,
            false,
            &[(DwAt::ByteSize as u64, DwForm::Data1 as u64)],
        ));
        section.push(0); // table terminator (code 0)

        let table = parse_abbrev_table_from_section(&section, 0).expect("table parses");
        assert_eq!(table.len(), 2);

        let a1 = &table[&1];
        assert_eq!(a1.code, 1);
        assert_eq!(a1.tag, DwTag::CompileUnit as u64);
        assert!(a1.has_children);
        assert_eq!(a1.attr_specs.len(), 2);
        assert_eq!(a1.attr_specs[0].attr, DwAt::Name as u64);
        assert_eq!(a1.attr_specs[0].form, DwForm::Strp as u64);
        assert_eq!(a1.attr_specs[1].attr, DwAt::Language as u64);
        assert_eq!(a1.attr_specs[1].form, DwForm::Data1 as u64);

        let a2 = &table[&2];
        assert_eq!(a2.tag, DwTag::BaseType as u64);
        assert!(!a2.has_children);
        assert_eq!(a2.attr_specs.len(), 1);
    }

    #[test]
    fn parse_abbrev_table_honors_offset() {
        let mut section = vec![0xde, 0xad, 0xbe, 0xef]; // padding before the table
        let offset = section.len();
        section.extend(abbrev_decl(7, DwTag::Variable as u64, false, &[]));
        section.push(0); // table terminator

        let table = parse_abbrev_table_from_section(&section, offset).expect("table parses");
        assert_eq!(table.len(), 1);
        assert_eq!(table[&7].tag, DwTag::Variable as u64);
    }

    #[test]
    fn parse_abbrev_table_truncated_input_errors() {
        // A declaration code with no following tag byte: the stream ends mid-entry.
        let section = uleb(1);
        assert!(parse_abbrev_table_from_section(&section, 0).is_err());
    }

    // --- skip_children --------------------------------------------------------

    fn abbrev(code: u64, tag: u64, has_children: bool, specs: &[(u64, u64)]) -> Rc<Abbrev> {
        Rc::new(Abbrev {
            code,
            tag,
            has_children,
            attr_specs: specs
                .iter()
                .map(|&(attr, form)| AttrSpec { attr, form })
                .collect(),
        })
    }

    #[test]
    fn skip_children_walks_nested_dies() {
        // Abbrev 1: one Data1 attribute, has children. Abbrev 2: empty leaf.
        let mut table: AbbrevTable = HashMap::new();
        table.insert(
            1,
            abbrev(
                1,
                DwTag::LexicalBlock as u64,
                true,
                &[(DwAt::LowPc as u64, DwForm::Data1 as u64)],
            ),
        );
        table.insert(2, abbrev(2, DwTag::Variable as u64, false, &[]));

        // One abbrev-1 DIE (with its data byte) containing one abbrev-2 child, a
        // null closing those children, and a null closing the sibling list.
        let mut data = Vec::new();
        data.extend(uleb(1)); // abbrev 1
        data.push(0xFF); //      its Data1 attribute value
        data.extend(uleb(2)); // child: abbrev 2
        data.extend(uleb(0)); // end of abbrev-1's children
        data.extend(uleb(0)); // end of the sibling list

        let mut cursor = Cursor::new(&data);
        skip_children(&mut cursor, &table).expect("nested children are skipped");
        assert_eq!(cursor.position(), data.len());
    }

    #[test]
    fn skip_children_unknown_code_errors() {
        let table: AbbrevTable = HashMap::new(); // empty: every code is unknown
        let data = uleb(9);
        let mut cursor = Cursor::new(&data);
        assert!(skip_children(&mut cursor, &table).is_err());
    }

    #[test]
    fn skip_children_truncated_attribute_errors() {
        // Abbrev 1 promises a Data1 byte, but the stream ends right after the code.
        let mut table: AbbrevTable = HashMap::new();
        table.insert(
            1,
            abbrev(
                1,
                DwTag::Variable as u64,
                false,
                &[(DwAt::LowPc as u64, DwForm::Data1 as u64)],
            ),
        );
        let data = uleb(1); // code only, no attribute byte
        let mut cursor = Cursor::new(&data);
        assert!(skip_children(&mut cursor, &table).is_err());
    }

    #[test]
    fn path_ends_in_matches_any_trailing_component_suffix() {
        let full = Path::new("/home/marshmallow/find_treats.cpp");
        // All the forms a user might type at a breakpoint prompt.
        assert!(path_ends_in(full, Path::new("find_treats.cpp")));
        assert!(path_ends_in(full, Path::new("marshmallow/find_treats.cpp")));
        assert!(path_ends_in(
            full,
            Path::new("home/marshmallow/find_treats.cpp")
        ));
        assert!(path_ends_in(
            full,
            Path::new("/home/marshmallow/find_treats.cpp")
        ));
    }

    #[test]
    fn path_ends_in_requires_whole_component_match() {
        let full = Path::new("/home/marshmallow/find_treats.cpp");
        // A raw string suffix that isn't a whole component must not match.
        assert!(!path_ends_in(full, Path::new("treats.cpp")));
        // A partial directory-name suffix must not match either.
        assert!(!path_ends_in(full, Path::new("mallow/find_treats.cpp")));
    }

    #[test]
    fn path_ends_in_rejects_non_suffixes() {
        let full = Path::new("/home/marshmallow/find_treats.cpp");
        // Right file name, wrong parent directory.
        assert!(!path_ends_in(full, Path::new("kitchen/find_treats.cpp")));
        // A prefix is not a suffix.
        assert!(!path_ends_in(full, Path::new("home/marshmallow")));
    }

    #[test]
    fn path_ends_in_rejects_longer_and_empty_rhs() {
        let full = Path::new("/home/marshmallow/find_treats.cpp");
        // `rhs` has more components than `lhs`.
        assert!(!path_ends_in(
            full,
            Path::new("/var/home/marshmallow/find_treats.cpp")
        ));
        // An empty `rhs` never matches.
        assert!(!path_ends_in(full, Path::new("")));
    }

    #[test]
    fn path_ends_in_matches_identical_and_self() {
        let full = Path::new("/home/marshmallow/find_treats.cpp");
        assert!(path_ends_in(full, full));
    }

    // --- Line-program extended-opcode handling -------------------------------

    /// An extended line opcode: `0x00`, ULEB length (sub-opcode byte + operands),
    /// the sub-opcode, then its operands.
    fn extended_opcode(sub_opcode: u8, operands: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8];
        v.extend(uleb((operands.len() + 1) as u64));
        v.push(sub_opcode);
        v.extend_from_slice(operands);
        v
    }

    /// A `DW_LNE_define_file` opcode naming `file` (dir index 0, mtime 0, len 0).
    fn define_file_opcode(file: &str) -> Vec<u8> {
        let mut operands = Vec::new();
        operands.extend_from_slice(file.as_bytes());
        operands.push(0); // NUL terminator
        operands.extend(uleb(0)); // dir index
        operands.extend(uleb(0)); // modification time
        operands.extend(uleb(0)); // file length
        extended_opcode(DwLne::DefineFile as u8, &operands)
    }

    fn collect_defined_files(program: &[u8]) -> Vec<FileEntry> {
        Dwarf::collect_define_file_entries(program, 13, Path::new("/comp"), &Vec::new())
            .expect("line program walk succeeds")
    }

    #[test]
    fn collect_define_file_entries_finds_defined_file() {
        let files = collect_defined_files(&define_file_opcode("foo.c"));
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, Path::new("/comp/foo.c"));
    }

    #[test]
    fn collect_define_file_entries_skips_unknown_extended_opcode() {
        // A vendor extended opcode (DW_LNE_lo_user) with a 2-byte payload must be
        // skipped by its length prefix, not rejected, so the following
        // define_file is still collected.
        let mut program = extended_opcode(DwLne::LoUser as u8, &[0xAA, 0xBB]);
        program.extend(define_file_opcode("bar.c"));
        let files = collect_defined_files(&program);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, Path::new("/comp/bar.c"));
    }

    #[test]
    fn collect_define_file_entries_consumes_set_isa_operand() {
        // DW_LNS_set_isa carries a ULEB operand; if it isn't consumed, the operand
        // byte is misread as the next opcode and the following define_file is lost.
        let mut program = vec![DwLns::SetIsa as u8];
        program.extend(uleb(5)); // the set_isa operand
        program.extend(define_file_opcode("baz.c"));
        let files = collect_defined_files(&program);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, Path::new("/comp/baz.c"));
    }

    // --- Call frame information (.eh_frame_hdr / .eh_frame) --------------------

    fn load_cfi_fixture() -> (Rc<Elf>, Dwarf) {
        let path = PathBuf::from(dwarf_fixture::fixture_path());
        let elf = Rc::new(Elf::new(&path).expect("failed to parse fixture ELF"));
        let dwarf = Dwarf::new(Rc::clone(&elf))
            .expect("failed to parse DWARF")
            .expect("fixture should contain debug info");
        (elf, dwarf)
    }

    fn main_address(elf: &Elf) -> usize {
        let main_syms = elf.get_symbols_with_name(c"main");
        main_syms
            .first()
            .expect("fixture should have a 'main' symbol")
            .st_value as usize
    }

    #[test]
    fn fde_offset_for_pc_finds_entry_for_known_function() {
        let (elf, dwarf) = load_cfi_fixture();
        let pc = FileAddress::new(&elf, main_address(&elf));

        let fde_offset = dwarf
            .cfi
            .eh_hdr
            .fde_offset_for_pc(&elf, pc)
            .expect("fde_offset_for_pc failed")
            .expect("should find an FDE for main");

        let eh_frame = eh_frame_section(&elf).expect(".eh_frame should exist");
        let fde = eh_frame
            .get(fde_offset..fde_offset + 8)
            .expect("FDE header should fit inside .eh_frame");
        // The entry starts with a non-zero length, followed by a non-zero CIE
        // pointer. A CIE pointer of 0 would mean this entry is a CIE, not an FDE.
        let length = u32::from_le_bytes(fde[..4].try_into().unwrap());
        let cie_pointer = u32::from_le_bytes(fde[4..8].try_into().unwrap());
        assert!(length > 0);
        assert_ne!(cie_pointer, 0);
    }

    #[test]
    fn fde_offset_for_pc_returns_none_before_first_entry() {
        let (elf, dwarf) = load_cfi_fixture();
        let pc = FileAddress::new(&elf, 0);
        let result = dwarf
            .cfi
            .eh_hdr
            .fde_offset_for_pc(&elf, pc)
            .expect("fde_offset_for_pc failed");
        assert!(result.is_none());
    }

    #[test]
    fn fde_at_main_covers_main() {
        let (elf, dwarf) = load_cfi_fixture();
        let main = main_address(&elf) as u64;
        let fde = dwarf
            .cfi
            .fde_at(&elf, FileAddress::new(&elf, main as usize))
            .expect("fde_at failed")
            .expect("should find an FDE for main");

        let start = fde.initial_location.address as u64;
        assert!(
            start <= main,
            "FDE starts at {start:#x}, after main at {main:#x}"
        );
        assert!(
            main < start + fde.address_range,
            "main at {main:#x} is past the FDE range {start:#x}+{:#x}",
            fde.address_range
        );

        let eh_frame = eh_frame_section(&elf).expect(".eh_frame should exist");
        assert!(fde.cie.instructions.end <= eh_frame.len());
        assert!(!fde.cie.instructions(eh_frame).is_empty());
    }

    #[test]
    fn fde_at_returns_none_before_first_entry() {
        let (elf, dwarf) = load_cfi_fixture();
        let fde = dwarf
            .cfi
            .fde_at(&elf, FileAddress::new(&elf, 0))
            .expect("fde_at failed");
        assert!(fde.is_none());
    }

    #[test]
    fn get_cie_reuses_cached_entry() {
        let (elf, dwarf) = load_cfi_fixture();
        let main = main_address(&elf);
        let fde = dwarf
            .cfi
            .fde_at(&elf, FileAddress::new(&elf, main))
            .expect("fde_at failed")
            .expect("should find an FDE for main");
        // Parsing the same FDE again resolves its CIE from the cache, so both
        // handles point to the same allocation.
        let again = dwarf
            .cfi
            .fde_at(&elf, FileAddress::new(&elf, main))
            .expect("fde_at failed")
            .expect("should find an FDE for main");
        assert!(Rc::ptr_eq(&fde.cie, &again.cie));
        assert_eq!(dwarf.cfi.cie_cache.borrow().len(), 1);
    }

    /// Found by `cfi_eh_frame`: adding the field's own 4 bytes used to
    /// overflow before the range check could reject the length.
    #[test]
    fn parse_cie_rejects_a_length_that_fills_its_own_field() {
        // Length, CIE id, version 1, empty augmentation, the two alignment
        // factors, and the return address register, which has to be 16.
        let mut section = u32::MAX.to_le_bytes().to_vec();
        section.extend_from_slice(&0u32.to_le_bytes());
        section.extend_from_slice(&[1, 0, 1, 0x78, 16]);
        assert!(parse_cie(&mut Cursor::new(&section)).is_err());
    }

    /// Found by `cfi_instructions`: a `DW_CFA_advance_loc` scaled by an
    /// alignment factor out of a malformed CIE used to overflow the location.
    #[test]
    fn advance_location_wraps_past_the_end_of_the_address_space() {
        let (elf, _dwarf) = load_cfi_fixture();
        let mut context = UnwindContext::new(&elf, Cursor::new(&[]));
        context.location = FileAddress::new(&elf, usize::MAX);
        context.advance_location(2, 4);
        assert_eq!(context.location.address, 7);
    }
}
