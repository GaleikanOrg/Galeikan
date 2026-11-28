use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
pub struct NumericField {
    pub offset: usize,
    pub width: usize,
    pub value: u64,
    pub decoder: &'static str,
}

#[derive(Clone, Copy)]
enum ElfBindNow {
    Unknown,
    Absent(Option<NumericField>),
    Present(NumericField),
}

impl ElfBindNow {
    fn status(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Absent(_) => "absent",
            Self::Present(_) => "present",
        }
    }

    fn field(self) -> Option<NumericField> {
        match self {
            Self::Unknown => None,
            Self::Absent(field) => field,
            Self::Present(field) => Some(field),
        }
    }
}

#[derive(Clone)]
pub struct SectionInfo {
    pub name: Option<String>,
    pub file_offset: usize,
    pub file_size: usize,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub flags: u64,
    pub flags_field: NumericField,
    pub writable: bool,
    pub executable: bool,
    pub file_backed: bool,
}

#[derive(Clone, Debug)]
pub struct ImportInfo {
    pub library: String,
    pub symbol: String,
    pub kind: &'static str,
    pub iat_rva: Option<u64>,
}

fn import_fingerprint_records(regular: &[ImportInfo], delayed: &[ImportInfo]) -> Result<String, String> {
    let mut records = Vec::new();
    let mut total_bytes = 0_usize;
    for (category, imports) in [(0_u8, regular), (1_u8, delayed)] {
        for import in imports {
            let library = import.library.as_bytes().to_ascii_lowercase();
            let symbol = import.symbol.as_bytes().to_ascii_lowercase();
            let record_size = 10_usize
                .checked_add(library.len())
                .and_then(|size| size.checked_add(symbol.len()))
                .ok_or("PE import fingerprint size overflow")?;
            total_bytes = total_bytes
                .checked_add(4)
                .and_then(|size| size.checked_add(record_size))
                .ok_or("PE import fingerprint size overflow")?;
            if total_bytes > MAX_IMPORT_FINGERPRINT_BYTES {
                return Err("PE import fingerprint exceeds 16 MiB".into());
            }
            let mut record = Vec::with_capacity(record_size);
            record.push(category);
            record.push(u8::from(import.kind == "ordinal"));
            record.extend_from_slice(&(library.len() as u32).to_le_bytes());
            record.extend_from_slice(&library);
            record.extend_from_slice(&(symbol.len() as u32).to_le_bytes());
            record.extend_from_slice(&symbol);
            records.push(record);
        }
    }
    records.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"galeikan.pe.import-fingerprint.v1\0");
    for record in records {
        hash.update((record.len() as u32).to_le_bytes());
        hash.update(record);
    }
    Ok(hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

fn dependency_fingerprint_records(pe: bool, regular: &[String], delayed: &[String]) -> Result<String, String> {
    let mut records = Vec::new();
    let mut total_bytes = 0_usize;
    for (category, names) in [(0_u8, regular), (1_u8, delayed)] {
        for name in names {
            let normalized = if pe { name.as_bytes().to_ascii_lowercase() } else { name.as_bytes().to_vec() };
            let record_size = 5_usize
                .checked_add(normalized.len())
                .ok_or("dependency fingerprint size overflow")?;
            total_bytes = total_bytes
                .checked_add(4)
                .and_then(|size| size.checked_add(record_size))
                .ok_or("dependency fingerprint size overflow")?;
            if total_bytes > MAX_IMPORT_FINGERPRINT_BYTES {
                return Err("dependency fingerprint exceeds 16 MiB".into());
            }
            let mut record = Vec::with_capacity(record_size);
            record.push(category);
            record.extend_from_slice(&(normalized.len() as u32).to_le_bytes());
            record.extend_from_slice(&normalized);
            records.push(record);
        }
    }
    records.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(b"galeikan.dependency-fingerprint.v1\0");
    hash.update([u8::from(pe)]);
    for record in records {
        hash.update((record.len() as u32).to_le_bytes());
        hash.update(record);
    }
    Ok(hash.finalize().iter().map(|byte| format!("{byte:02x}")).collect())
}

#[derive(Clone, Debug)]
pub struct ExportInfo {
    pub name: String,
    pub named: bool,
    pub ordinal: u64,
    pub rva: u64,
    pub target: String,
    pub kind: &'static str,
}

#[derive(Clone, Debug)]
pub struct CertificateInfo {
    pub offset: usize,
    pub size: usize,
    pub revision: u16,
    pub kind: u16,
}

#[derive(Clone, Debug)]
pub struct DebugInfo {
    pub offset: usize,
    pub size: usize,
    pub timestamp: u32,
    pub kind: u32,
    pub pdb_path: Option<String>,
    pub pdb_guid: Option<String>,
    pub pdb_age: Option<u32>,
}

impl DebugInfo {
    pub fn type_name(&self) -> &'static str {
        match self.kind {
            0 => "unknown",
            1 => "coff",
            2 => "codeview",
            16 => "repro",
            _ => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct DynamicSymbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub binding: u8,
    pub symbol_type: u8,
    pub visibility: u8,
    pub section_index: u16,
}

impl DynamicSymbol {
    pub fn binding_name(&self) -> &'static str {
        match self.binding {
            0 => "local",
            1 => "global",
            2 => "weak",
            10 => "gnu_unique",
            _ => "unknown",
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self.symbol_type {
            0 => "notype",
            1 => "object",
            2 => "function",
            3 => "section",
            4 => "file",
            5 => "common",
            6 => "tls",
            10 => "gnu_ifunc",
            _ => "unknown",
        }
    }

    pub fn visibility_name(&self) -> &'static str {
        match self.visibility {
            0 => "default",
            1 => "internal",
            2 => "hidden",
            _ => "protected",
        }
    }

    pub fn role(&self) -> &'static str {
        if self.section_index == 0 {
            "undefined"
        } else if matches!(self.binding, 1 | 2 | 10) && matches!(self.visibility, 0 | 3) {
            "exported"
        } else {
            "local"
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocationInfo {
    pub address: u64,
    pub kind: u32,
    pub symbol: Option<u32>,
    pub addend: Option<i64>,
    pub relr: bool,
}

#[derive(Clone)]
struct RelocationTable {
    file_offset: usize,
    size: usize,
    entry_size: usize,
    encoding: RelocationEncoding,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelocationEncoding {
    Rel,
    Rela,
    Relr,
}

#[derive(Clone)]
struct LoadSegment {
    file_offset: usize,
    file_size: u64,
    virtual_address: u64,
    memory_size: u64,
    flags: u32,
}

const MAX_SECTIONS: usize = 100_000;
const MAX_SEGMENTS: usize = 10_000;
const MAX_DYNAMIC_BYTES: usize = 1024 * 1024;
const MAX_DYNAMIC_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_NEEDED_LIBRARIES: usize = 10_000;
const MAX_NEEDED_NAME_BYTES: usize = 4096;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_IMPORT_SYMBOLS: usize = 10_000;
const MAX_IMPORT_LIBRARY_BYTES: usize = 1024;
const MAX_IMPORT_SYMBOL_BYTES: usize = 4096;
const MAX_IMPORT_FINGERPRINT_BYTES: usize = 16 * 1024 * 1024;
const MAX_EXPORT_ADDRESSES: usize = 10_000;
const MAX_EXPORT_NAMES: usize = 10_000;
const MAX_EXPORT_TEXT_BYTES: usize = 4096;
const MAX_RELOCATION_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RELOCATION_BLOCKS: usize = 65_536;
const MAX_RELOCATION_SLOTS: usize = 100_000;
const MAX_DYNAMIC_SYMBOLS: usize = 100_000;
const MAX_DYNAMIC_SYMBOL_NAME_BYTES: usize = 4096;
const MAX_DYNAMIC_SYMBOL_NAMES_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_HASH_WORDS: usize = 100_000;
const MAX_CERTIFICATE_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CERTIFICATES: usize = 4096;
const MAX_DEBUG_DIRECTORY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DEBUG_ENTRIES: usize = 4096;
const MAX_DEBUG_DATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_TLS_CALLBACKS: usize = 1024;
const MAX_PDB_PATH_BYTES: usize = 4096;
const MAX_ELF_NOTE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ELF_NOTE_ENTRIES: usize = 100_000;
const MAX_ELF_BUILD_ID_BYTES: usize = 64;
const MAX_COFF_SYMBOLS: usize = 100_000;
const MAX_COFF_STRING_BYTES: usize = 16 * 1024 * 1024;
const MAX_COFF_NAME_BYTES: usize = 4096;

struct CoffSymbol {
    name: String,
    value: u32,
    section: i16,
    symbol_type: u16,
    storage: u8,
    aux_count: u8,
}

pub struct ResourceInfo {
    pub kind: String,
    pub name: String,
    pub language: String,
    pub rva: u64,
    pub size: usize,
    pub codepage: u32,
}

#[derive(Clone)]
pub struct ElfNoteInfo {
    pub name: String,
    pub kind: u64,
    pub offset: usize,
    pub size: usize,
}

#[derive(Clone)]
pub struct CoreFileInfo {
    pub start: u64,
    pub end: u64,
    pub file_offset: u64,
    pub path: String,
}

#[derive(Clone)]
pub struct CoreFileTable {
    pub page_size: u64,
    pub entries: Vec<CoreFileInfo>,
}

#[derive(Clone)]
pub struct CoreAuxvEntry {
    pub tag: u64,
    pub value: u64,
}

#[derive(Clone)]
pub struct CoreThreadInfo {
    pub pid: i64,
    pub signal: i64,
    pub registers: [u64; 27],
}

const X86_64_CORE_REGISTERS: [&str; 27] = [
    "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax",
    "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "rflags", "rsp", "ss",
    "fs_base", "gs_base", "ds", "es", "fs", "gs",
];

pub fn core_register_index(name: &str) -> Result<usize, String> {
    X86_64_CORE_REGISTERS.iter().position(|known| *known == name)
        .ok_or_else(|| "unknown x86-64 core register".into())
}

#[derive(Clone)]
pub struct FormatReport {
    pub name: &'static str,
    pub byte_order: &'static str,
    pub machine: u16,
    pub entry: u64,
    pub entry_kind: &'static str,
    pub sections: Option<u64>,
    pub header_span: (usize, usize),
    declared_file_end: u64,
    pub machine_field: NumericField,
    pub entry_field: NumericField,
    pub sections_field: NumericField,
    pub section_info: Vec<SectionInfo>,
    pe_header_fields: Vec<(&'static str, NumericField)>,
    pe_dll_characteristics_field: Option<NumericField>,
    elf_stack_flags_field: Option<NumericField>,
    elf_bind_now: ElfBindNow,
    elf_relro_segment: bool,
    elf_program_headers_present: bool,
    elf_load_segments: Vec<LoadSegment>,
    elf_dynamic: Option<(usize, u64)>,
    elf_note_segments: Vec<(u64, u64)>,
    elf_notes: Arc<OnceLock<Result<Vec<ElfNoteInfo>, String>>>,
    elf_core_files: Arc<OnceLock<Result<Option<CoreFileTable>, String>>>,
    elf_core_auxv: Arc<OnceLock<Result<Option<Vec<CoreAuxvEntry>>, String>>>,
    elf_core_threads: Arc<OnceLock<Result<Vec<CoreThreadInfo>, String>>>,
    elf_file_type: u16,
    elf_section_types: Vec<u32>,
    elf_dynsym_sections: Vec<(usize, usize, usize)>,
    elf_symbols: Arc<OnceLock<Result<Vec<DynamicSymbol>, String>>>,
    elf_symtab_sections: Vec<(usize, usize, usize)>,
    elf_static_symbols: Arc<OnceLock<Result<Vec<DynamicSymbol>, String>>>,
    elf_relocation_sections: Vec<RelocationTable>,
    elf_relocations: Arc<OnceLock<Result<Vec<RelocationInfo>, String>>>,
    elf_needed: Arc<OnceLock<Result<Vec<String>, String>>>,
    pe_headers_size: Option<usize>,
    pe_image_base_field: Option<NumericField>,
    pe_import_directory: Result<Option<(u64, u64)>, String>,
    pe_delay_import_directory: Result<Option<(u64, u64)>, String>,
    pe_export_directory: Result<Option<(u64, u64)>, String>,
    pe_resource_directory: Result<Option<(NumericField, u64)>, String>,
    pe_resources: Arc<OnceLock<Result<Vec<ResourceInfo>, String>>>,
    pe_relocation_directory: Result<Option<(u64, u64)>, String>,
    pe_certificate_directory: Result<Option<(u64, u64)>, String>,
    pe_debug_directory: Result<Option<(u64, u64)>, String>,
    pe_tls_directory: Result<Option<NumericField>, String>,
    pe_tls_callbacks: Arc<OnceLock<Result<Vec<u64>, String>>>,
    pe_clr_directory: Result<Option<NumericField>, String>,
    pe_clr_metadata: Arc<OnceLock<Result<ClrMetadata, String>>>,
    pe_thunk_width: usize,
    pe_dependencies: Arc<OnceLock<Result<Vec<String>, String>>>,
    pe_imports: Arc<OnceLock<Result<Vec<ImportInfo>, String>>>,
    pe_delay_imports: Arc<OnceLock<Result<Vec<ImportInfo>, String>>>,
    pe_delay_dependencies: Arc<OnceLock<Result<Vec<String>, String>>>,
    pe_exports: Arc<OnceLock<Result<Vec<ExportInfo>, String>>>,
    pe_relocations: Arc<OnceLock<Result<Vec<RelocationInfo>, String>>>,
    pe_certificates: Arc<OnceLock<Result<Vec<CertificateInfo>, String>>>,
    pe_debug_entries: Arc<OnceLock<Result<Vec<DebugInfo>, String>>>,
}

pub struct ClrStream {
    pub name: String,
    pub rva: u64,
    pub size: usize,
    pub offset: usize,
}

pub struct ClrMetadata {
    pub version: String,
    pub streams: Vec<ClrStream>,
}

struct ClrMethodBody {
    start: usize,
    end: usize,
    code_rva: u64,
    max_stack: u64,
    local_sig_token: u64,
    more_sections: bool,
}

#[derive(Clone, Copy)]
struct ClrEhClause {
    fields: [u64; 6],
}

pub fn clr_table_index(name: &str) -> Result<usize, String> {
    let index = match name {
        "Module" => 0,
        "TypeRef" => 1,
        "TypeDef" => 2,
        "FieldPtr" => 3,
        "Field" => 4,
        "MethodPtr" => 5,
        "MethodDef" => 6,
        "ParamPtr" => 7,
        "Param" => 8,
        "InterfaceImpl" => 9,
        "MemberRef" => 10,
        "Constant" => 11,
        "CustomAttribute" => 12,
        "FieldMarshal" => 13,
        "DeclSecurity" => 14,
        "ClassLayout" => 15,
        "FieldLayout" => 16,
        "StandAloneSig" => 17,
        "EventMap" => 18,
        "EventPtr" => 19,
        "Event" => 20,
        "PropertyMap" => 21,
        "PropertyPtr" => 22,
        "Property" => 23,
        "MethodSemantics" => 24,
        "MethodImpl" => 25,
        "ModuleRef" => 26,
        "TypeSpec" => 27,
        "ImplMap" => 28,
        "FieldRva" => 29,
        "EncLog" => 30,
        "EncMap" => 31,
        "Assembly" => 32,
        "AssemblyProcessor" => 33,
        "AssemblyOS" => 34,
        "AssemblyRef" => 35,
        "AssemblyRefProcessor" => 36,
        "AssemblyRefOS" => 37,
        "File" => 38,
        "ExportedType" => 39,
        "ManifestResource" => 40,
        "NestedClass" => 41,
        "GenericParam" => 42,
        "MethodSpec" => 43,
        "GenericParamConstraint" => 44,
        "Document" => 48,
        "MethodDebugInformation" => 49,
        "LocalScope" => 50,
        "LocalVariable" => 51,
        "LocalConstant" => 52,
        "ImportScope" => 53,
        "StateMachineMethod" => 54,
        "CustomDebugInformation" => 55,
        _ => return Err("unknown PE CLR table name".into()),
    };
    Ok(index)
}

impl FormatReport {
    fn coff_symbols(
        &self,
        bytes: &[u8],
        selected: Option<usize>,
    ) -> Result<(usize, Option<CoffSymbol>), String> {
        if self.kind() != "pe" {
            return Err("PE COFF symbols require a PE image".into());
        }
        let pe = usize::try_from(number(bytes, 0x3c, 4, false)?)
            .map_err(|_| "PE offset outside address space")?;
        let coff = pe.checked_add(4).ok_or("PE COFF header offset overflow")?;
        span(bytes, coff, 20)?;
        let table = usize::try_from(number(bytes, coff + 8, 4, false)?)
            .map_err(|_| "PE COFF symbol offset outside address space")?;
        let rows = usize::try_from(number(bytes, coff + 12, 4, false)?)
            .map_err(|_| "PE COFF symbol count outside address space")?;
        if table == 0 && rows == 0 {
            return if selected.is_some() {
                Err("PE COFF symbol index out of range".into())
            } else {
                Ok((0, None))
            };
        }
        if table == 0 || rows == 0 || rows > MAX_COFF_SYMBOLS {
            return Err("invalid PE COFF symbol table location or count".into());
        }
        let table_size = rows.checked_mul(18).ok_or("PE COFF symbol table size overflow")?;
        span(bytes, table, table_size)?;
        let strings = table.checked_add(table_size).ok_or("PE COFF string table offset overflow")?;
        span(bytes, strings, 4)?;
        let string_size = usize::try_from(number(bytes, strings, 4, false)?)
            .map_err(|_| "PE COFF string table size outside address space")?;
        if !(4..=MAX_COFF_STRING_BYTES).contains(&string_size) {
            return Err("invalid PE COFF string table size".into());
        }
        span(bytes, strings, string_size)?;
        let mut row = 0_usize;
        let mut count = 0_usize;
        let mut found = None;
        while row < rows {
            let at = table + row * 18;
            let aux = usize::from(bytes[at + 17]);
            if aux >= rows - row {
                return Err("PE COFF auxiliary symbol exceeds table".into());
            }
            if selected == Some(count) {
                let name_bytes = if bytes[at..at + 4] == [0, 0, 0, 0] {
                    let offset = usize::try_from(number(bytes, at + 4, 4, false)?)
                        .map_err(|_| "PE COFF name offset outside address space")?;
                    if offset < 4 || offset >= string_size {
                        return Err("PE COFF name offset outside string table".into());
                    }
                    let tail = &bytes[strings + offset..strings + string_size];
                    let length = tail.iter().take(MAX_COFF_NAME_BYTES + 1)
                        .position(|&byte| byte == 0)
                        .ok_or(if tail.len() > MAX_COFF_NAME_BYTES + 1 {
                            "PE COFF symbol name exceeds 4096 bytes"
                        } else {
                            "unterminated PE COFF symbol name"
                        })?;
                    &tail[..length]
                } else {
                    let raw = &bytes[at..at + 8];
                    &raw[..raw.iter().position(|&byte| byte == 0).unwrap_or(8)]
                };
                found = Some(CoffSymbol {
                    name: std::str::from_utf8(name_bytes)
                        .map_err(|_| "invalid PE COFF symbol name UTF-8")?.to_owned(),
                    value: number(bytes, at + 8, 4, false)? as u32,
                    section: i16::from_le_bytes([bytes[at + 12], bytes[at + 13]]),
                    symbol_type: number(bytes, at + 14, 2, false)? as u16,
                    storage: bytes[at + 16],
                    aux_count: aux as u8,
                });
            }
            row += aux + 1;
            count += 1;
        }
        if selected.is_some() && found.is_none() {
            return Err("PE COFF symbol index out of range".into());
        }
        Ok((count, found))
    }

    pub fn coff_symbol_count(&self, bytes: &[u8]) -> Result<usize, String> {
        Ok(self.coff_symbols(bytes, None)?.0)
    }

    pub fn coff_symbol_name(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        Ok(self.coff_symbols(bytes, Some(index))?.1
            .ok_or("PE COFF symbol index out of range")?.name)
    }

    pub fn coff_symbol_field(&self, bytes: &[u8], index: usize, field: &str) -> Result<i64, String> {
        let symbol = self.coff_symbols(bytes, Some(index))?.1
            .ok_or("PE COFF symbol index out of range")?;
        Ok(match field {
            "value" => i64::from(symbol.value),
            "section" => i64::from(symbol.section),
            "type" => i64::from(symbol.symbol_type),
            "storage" => i64::from(symbol.storage),
            "aux_count" => i64::from(symbol.aux_count),
            _ => return Err("unknown PE COFF symbol field".into()),
        })
    }

    pub fn build_id(&self, bytes: &[u8]) -> Result<String, String> {
        if self.kind() != "elf" {
            return Err("ELF build ID requires an ELF image".into());
        }
        let big = self.byte_order == "big-endian";
        let mut total_bytes = 0_u64;
        let mut total_entries = 0_usize;
        let mut found = None;
        let section_notes = self
            .section_info
            .iter()
            .zip(&self.elf_section_types)
            .filter(|(_, kind)| **kind == 7)
            .map(|(section, _)| (section.file_offset as u64, section.file_size as u64));
        for (offset, size) in self.elf_note_segments.iter().copied().chain(section_notes) {
            if size == 0 {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(size)
                .ok_or("ELF note data exceeds 16 MiB")?;
            if total_bytes > MAX_ELF_NOTE_BYTES {
                return Err("ELF note data exceeds 16 MiB".into());
            }
            let offset =
                usize::try_from(offset).map_err(|_| "ELF note range outside captured Source")?;
            let size =
                usize::try_from(size).map_err(|_| "ELF note range outside captured Source")?;
            let notes =
                span(bytes, offset, size).map_err(|_| "ELF note range outside captured Source")?;
            scan_elf_build_id_notes(notes, big, &mut total_entries, &mut found)?;
        }
        Ok(found.map_or_else(String::new, |id: Vec<u8>| {
            id.iter().map(|byte| format!("{byte:02x}")).collect()
        }))
    }

    pub fn notes(&self, bytes: &[u8]) -> Result<&[ElfNoteInfo], String> {
        if self.kind() != "elf" {
            return Err("ELF notes require an ELF image".into());
        }
        self.elf_notes
            .get_or_init(|| self.parse_elf_notes(bytes))
            .as_ref()
            .map(Vec::as_slice)
            .map_err(Clone::clone)
    }

    fn parse_elf_notes(&self, bytes: &[u8]) -> Result<Vec<ElfNoteInfo>, String> {
        let mut notes = Vec::new();
        let mut total_bytes = 0_u64;
        let mut ranges = self.elf_note_segments.clone();
        for (section, kind) in self.section_info.iter().zip(&self.elf_section_types) {
            if *kind != 7 || section.file_size == 0 {
                continue;
            }
            let start = section.file_offset as u64;
            let end = start
                .checked_add(section.file_size as u64)
                .ok_or("ELF note range overflow")?;
            if !self.elf_note_segments.iter().any(|(offset, size)| {
                offset.checked_add(*size).is_some_and(|limit| start >= *offset && end <= limit)
            }) {
                ranges.push((start, section.file_size as u64));
            }
        }
        for (offset, size) in ranges {
            if size == 0 {
                continue;
            }
            total_bytes = total_bytes
                .checked_add(size)
                .ok_or("ELF note data exceeds 16 MiB")?;
            if total_bytes > MAX_ELF_NOTE_BYTES {
                return Err("ELF note data exceeds 16 MiB".into());
            }
            let start = usize::try_from(offset).map_err(|_| "ELF note range outside captured Source")?;
            let length = usize::try_from(size).map_err(|_| "ELF note range outside captured Source")?;
            let data = span(bytes, start, length)
                .map_err(|_| "ELF note range outside captured Source")?;
            let mut cursor = 0_usize;
            while cursor < data.len() {
                if data.len() - cursor < 12 {
                    return Err("truncated ELF note header".into());
                }
                if notes.len() >= MAX_ELF_NOTE_ENTRIES {
                    return Err("ELF note entry limit exceeded".into());
                }
                let name_size = number(data, cursor, 4, self.byte_order == "big-endian")? as usize;
                let desc_size = number(data, cursor + 4, 4, self.byte_order == "big-endian")? as usize;
                let kind = number(data, cursor + 8, 4, self.byte_order == "big-endian")?;
                cursor += 12;
                let padded_name = name_size.checked_add(3).ok_or("ELF note range overflow")? & !3;
                if padded_name > data.len() - cursor {
                    return Err("truncated ELF note name".into());
                }
                let name = &data[cursor..cursor + name_size];
                cursor += padded_name;
                let padded_desc = desc_size.checked_add(3).ok_or("ELF note range overflow")? & !3;
                if padded_desc > data.len() - cursor {
                    return Err("truncated ELF note data".into());
                }
                let raw_name = name.strip_suffix(&[0]).unwrap_or(name);
                let name = if raw_name.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                    String::from_utf8(raw_name.to_vec()).unwrap()
                } else {
                    format!("hex:{}", raw_name.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
                };
                notes.push(ElfNoteInfo {
                    name,
                    kind,
                    offset: start + cursor,
                    size: desc_size,
                });
                cursor += padded_desc;
            }
        }
        Ok(notes)
    }

    pub fn core_files(&self, bytes: &[u8]) -> Result<Option<&CoreFileTable>, String> {
        if self.kind() != "elf" || self.elf_file_type != 4 {
            return Err("ELF core file mappings require an ELF core image".into());
        }
        self.elf_core_files
            .get_or_init(|| self.parse_core_files(bytes))
            .as_ref()
            .map(Option::as_ref)
            .map_err(Clone::clone)
    }

    fn parse_core_files(&self, bytes: &[u8]) -> Result<Option<CoreFileTable>, String> {
        let mut found = None;
        for note in self.notes(bytes)? {
            if note.name != "CORE" || note.kind != 0x4649_4c45 {
                continue;
            }
            if found.is_some() {
                return Err("multiple ELF NT_FILE notes".into());
            }
            let data = span(bytes, note.offset, note.size)?;
            let width = if self.bits() == 32 { 4 } else { 8 };
            let big = self.byte_order == "big-endian";
            if data.len() < 2 * width {
                return Err("truncated ELF NT_FILE header".into());
            }
            let count = number(data, 0, width, big)?;
            if count > 100_000 {
                return Err("ELF NT_FILE mapping limit exceeded".into());
            }
            let count = count as usize;
            let page_size = number(data, width, width, big)?;
            if page_size == 0 {
                return Err("ELF NT_FILE page size is zero".into());
            }
            let names_at = count
                .checked_mul(3 * width)
                .and_then(|size| size.checked_add(2 * width))
                .ok_or("ELF NT_FILE range overflow")?;
            if names_at > data.len() {
                return Err("truncated ELF NT_FILE mappings".into());
            }
            let mut entries = Vec::with_capacity(count);
            let mut path_at = names_at;
            for index in 0..count {
                let at = (2 + 3 * index) * width;
                let start = number(data, at, width, big)?;
                let end = number(data, at + width, width, big)?;
                if start >= end {
                    return Err("invalid ELF NT_FILE mapping range".into());
                }
                let pages = number(data, at + 2 * width, width, big)?;
                let file_offset = pages
                    .checked_mul(page_size)
                    .ok_or("ELF NT_FILE file offset overflow")?;
                let terminator = data[path_at..]
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or("unterminated ELF NT_FILE path")?;
                let raw = &data[path_at..path_at + terminator];
                let path = if raw.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
                    String::from_utf8(raw.to_vec()).unwrap()
                } else {
                    format!("hex:{}", raw.iter().map(|byte| format!("{byte:02x}")).collect::<String>())
                };
                path_at += terminator + 1;
                entries.push(CoreFileInfo { start, end, file_offset, path });
            }
            if path_at != data.len() {
                return Err("ELF NT_FILE has trailing bytes".into());
            }
            found = Some(CoreFileTable { page_size, entries });
        }
        Ok(found)
    }

    pub fn core_auxv(&self, bytes: &[u8]) -> Result<Option<&[CoreAuxvEntry]>, String> {
        if self.kind() != "elf" || self.elf_file_type != 4 {
            return Err("ELF core auxiliary vector requires an ELF core image".into());
        }
        self.elf_core_auxv
            .get_or_init(|| self.parse_core_auxv(bytes))
            .as_ref()
            .map(|entries| entries.as_deref())
            .map_err(Clone::clone)
    }

    fn parse_core_auxv(&self, bytes: &[u8]) -> Result<Option<Vec<CoreAuxvEntry>>, String> {
        let mut found = None;
        let width = if self.bits() == 32 { 4 } else { 8 };
        let big = self.byte_order == "big-endian";
        for note in self.notes(bytes)? {
            if note.name != "CORE" || note.kind != 6 {
                continue;
            }
            if found.is_some() {
                return Err("multiple ELF NT_AUXV notes".into());
            }
            let data = span(bytes, note.offset, note.size)?;
            let stride = width * 2;
            if data.len() < stride || data.len() % stride != 0 {
                return Err("invalid ELF NT_AUXV length".into());
            }
            if data.len() / stride > 100_001 {
                return Err("ELF NT_AUXV entry limit exceeded".into());
            }
            let mut entries = Vec::new();
            let mut terminated = false;
            for at in (0..data.len()).step_by(stride) {
                let tag = number(data, at, width, big)?;
                let value = number(data, at + width, width, big)?;
                if tag == 0 {
                    if at + stride != data.len() {
                        return Err("ELF NT_AUXV has entries after terminator".into());
                    }
                    terminated = true;
                    break;
                }
                entries.push(CoreAuxvEntry { tag, value });
            }
            if !terminated {
                return Err("ELF NT_AUXV has no terminator".into());
            }
            found = Some(entries);
        }
        Ok(found)
    }

    pub fn core_threads(&self, bytes: &[u8]) -> Result<&[CoreThreadInfo], String> {
        if self.kind() != "elf" || self.elf_file_type != 4 || self.bits() != 64
            || self.machine != 62 || self.byte_order != "little-endian" {
            return Err("x86-64 ELF core required for thread registers".into());
        }
        self.elf_core_threads
            .get_or_init(|| self.parse_core_threads(bytes))
            .as_ref()
            .map(Vec::as_slice)
            .map_err(Clone::clone)
    }

    fn parse_core_threads(&self, bytes: &[u8]) -> Result<Vec<CoreThreadInfo>, String> {
        let mut threads = Vec::new();
        for note in self.notes(bytes)? {
            if note.name != "CORE" || note.kind != 1 {
                continue;
            }
            let data = span(bytes, note.offset, note.size)?;
            if data.len() != 336 {
                return Err("invalid x86-64 ELF NT_PRSTATUS length".into());
            }
            let pid = number(data, 32, 4, false)? as u32 as i32 as i64;
            let signal = number(data, 12, 2, false)? as u16 as i16 as i64;
            let mut registers = [0_u64; 27];
            for (index, register) in registers.iter_mut().enumerate() {
                *register = number(data, 112 + index * 8, 8, false)?;
            }
            threads.push(CoreThreadInfo { pid, signal, registers });
        }
        Ok(threads)
    }

    pub fn kind(&self) -> &'static str {
        if self.name.starts_with("PE") {
            "pe"
        } else {
            "elf"
        }
    }

    pub fn bits(&self) -> i64 {
        if matches!(self.name, "PE32" | "ELF32") {
            32
        } else {
            64
        }
    }

    pub fn endian(&self) -> &'static str {
        if self.byte_order == "big-endian" {
            "big"
        } else {
            "little"
        }
    }

    pub fn arch(&self) -> &'static str {
        match (self.kind(), self.machine) {
            ("pe", 0x014c) | ("elf", 3) => "x86",
            ("pe", 0x8664) | ("elf", 62) => "x86_64",
            ("pe", 0x01c0 | 0x01c2 | 0x01c4) | ("elf", 40) => "arm",
            ("pe", 0xaa64 | 0xa641 | 0xa64e) | ("elf", 183) => "aarch64",
            ("pe", 0x5032 | 0x5064 | 0x5128) | ("elf", 243) => "riscv",
            _ => "unknown",
        }
    }

    pub fn load_count(&self) -> Result<usize, String> {
        if self.kind() != "elf" {
            return Err("ELF load segments require an ELF image".into());
        }
        Ok(self.elf_load_segments.len())
    }

    pub fn load_field_u64(&self, index: usize, field: &str) -> Result<u64, String> {
        self.load_count()?;
        let segment = self
            .elf_load_segments
            .get(index)
            .ok_or("ELF load segment index out of range")?;
        match field {
            "load_offset_u64" => Ok(segment.file_offset as u64),
            "load_file_size_u64" => Ok(segment.file_size),
            "load_address_u64" => Ok(segment.virtual_address),
            "load_memory_size_u64" => Ok(segment.memory_size),
            "load_flags_u64" => Ok(segment.flags as u64),
            _ => Err("unknown ELF load segment field".into()),
        }
    }

    pub fn load_index_at_address(&self, address: u64) -> Result<usize, String> {
        self.load_count()?;
        self.elf_load_segments
            .iter()
            .position(|segment| {
                address
                    .checked_sub(segment.virtual_address)
                    .is_some_and(|relative| relative < segment.memory_size)
            })
            .ok_or_else(|| "no ELF load segment covers address".into())
    }

    pub fn load_data_range(
        &self,
        captured_len: usize,
        index: usize,
    ) -> Result<(usize, usize, u64), String> {
        self.load_count()?;
        let segment = self
            .elf_load_segments
            .get(index)
            .ok_or("ELF load segment index out of range")?;
        if segment.file_size == 0 {
            return Err("ELF load segment has no file-backed bytes".into());
        }
        let size = usize::try_from(segment.file_size)
            .map_err(|_| "ELF load segment data outside captured Source")?;
        let end = segment
            .file_offset
            .checked_add(size)
            .ok_or("ELF load segment data outside captured Source")?;
        if end > captured_len {
            return Err("ELF load segment data outside captured Source".into());
        }
        Ok((segment.file_offset, end, segment.virtual_address))
    }

    pub fn overlay_range(&self, captured_size: usize) -> Result<(usize, usize), String> {
        let start = usize::try_from(self.declared_file_end)
            .map_err(|_| "declared binary extent outside address space")?;
        if start > captured_size {
            return Err("declared binary extent outside captured Source".into());
        }
        Ok((start, captured_size))
    }

    pub fn field(&self, name: &str) -> Option<NumericField> {
        match name {
            "machine" => Some(self.machine_field),
            "entry" => Some(self.entry_field),
            "sections" => Some(self.sections_field),
            "dll_characteristics" => self.pe_dll_characteristics_field,
            "image_base" => self.pe_image_base_field,
            "file_type" if self.name.starts_with("ELF") => Some(NumericField {
                offset: 16,
                width: 2,
                value: u64::from(self.elf_file_type),
                decoder: if self.byte_order == "big-endian" {
                    "u16be"
                } else {
                    "u16le"
                },
            }),
            "gnu_stack_flags" => self.elf_stack_flags_field,
            _ => self.pe_header_fields.iter().find_map(|(key, field)| (*key == name).then_some(*field)),
        }
    }

    pub fn signal(&self, name: &str) -> Result<&'static str, String> {
        let pe = self.name.starts_with("PE");
        let pe_flag = |mask| {
            if pe {
                flag_status(
                    self.pe_dll_characteristics_field.map(|field| field.value),
                    mask,
                )
            } else {
                "not_applicable"
            }
        };
        let pe_coff_flag = |mask| {
            if pe {
                flag_status(self.field("file_characteristics").map(|field| field.value), mask)
            } else {
                "not_applicable"
            }
        };
        Ok(match name {
            "pe.dll" => pe_coff_flag(0x2000),
            "pe.large_address_aware" => pe_coff_flag(0x0020),
            "pe.relocations_stripped" => pe_coff_flag(0x0001),
            "pe.high_entropy_va" if self.name == "PE32" => "not_applicable",
            "pe.high_entropy_va" => pe_flag(0x0020),
            "pe.dynamic_base" => pe_flag(0x0040),
            "pe.nx_compat" => pe_flag(0x0100),
            "pe.guard_cf" => pe_flag(0x4000),
            "pe.section_wx" => {
                if !pe {
                    "not_applicable"
                } else if self
                    .section_info
                    .iter()
                    .any(|section| section.writable && section.executable)
                {
                    "present"
                } else {
                    "absent"
                }
            }
            "pe.tls_directory" | "pe.clr_directory" | "pe.resource_directory" => {
                if !pe {
                    "not_applicable"
                } else {
                    let status = if name == "pe.resource_directory" {
                        self.pe_resource_directory
                            .as_ref()
                            .map(|value| value.is_some())
                    } else {
                        let directory = if name == "pe.tls_directory" {
                            &self.pe_tls_directory
                        } else {
                            &self.pe_clr_directory
                        };
                        directory.as_ref().map(|value| value.is_some())
                    };
                    match status {
                        Ok(true) => "present",
                        Ok(false) => "absent",
                        Err(_) => "unknown",
                    }
                }
            }
            "elf.et_dyn" => {
                if pe {
                    "not_applicable"
                } else if self.elf_file_type == 3 {
                    "present"
                } else if self.elf_file_type == 2 {
                    "absent"
                } else {
                    "unknown"
                }
            }
            "elf.gnu_stack_nx" => {
                if pe {
                    "not_applicable"
                } else {
                    self.elf_stack_flags_field.map_or("unknown", |field| {
                        if field.value & 1 == 0 {
                            "present"
                        } else {
                            "absent"
                        }
                    })
                }
            }
            "elf.gnu_relro" => {
                if pe {
                    "not_applicable"
                } else if !self.elf_program_headers_present {
                    "unknown"
                } else if self.elf_relro_segment {
                    "present"
                } else {
                    "absent"
                }
            }
            "elf.bind_now" => {
                if pe {
                    "not_applicable"
                } else {
                    self.elf_bind_now.status()
                }
            }
            "elf.relro_now" => {
                if pe {
                    "not_applicable"
                } else if !self.elf_program_headers_present {
                    "unknown"
                } else if !self.elf_relro_segment {
                    "absent"
                } else {
                    self.elf_bind_now.status()
                }
            }
            "elf.load_rwx" => {
                if pe {
                    "not_applicable"
                } else if !self.elf_program_headers_present || self.elf_load_segments.is_empty() {
                    "unknown"
                } else if self
                    .elf_load_segments
                    .iter()
                    .any(|segment| segment.flags & 7 == 7)
                {
                    "present"
                } else {
                    "absent"
                }
            }
            _ => return Err(format!("unknown format signal {name}")),
        })
    }

    pub fn signal_field(&self, name: &str) -> Option<NumericField> {
        match name {
            "pe.dll" | "pe.large_address_aware" | "pe.relocations_stripped" => {
                self.field("file_characteristics")
            }
            "pe.high_entropy_va" | "pe.dynamic_base" | "pe.nx_compat" | "pe.guard_cf" => {
                self.field("dll_characteristics")
            }
            "pe.section_wx" if self.kind() == "pe" => self
                .section_info
                .iter()
                .find(|section| section.writable && section.executable)
                .map(|section| section.flags_field),
            "pe.tls_directory" => self.pe_tls_directory.as_ref().ok().copied().flatten(),
            "pe.clr_directory" => self.pe_clr_directory.as_ref().ok().copied().flatten(),
            "pe.resource_directory" => self
                .pe_resource_directory
                .as_ref()
                .ok()
                .and_then(|value| value.as_ref().map(|entry| entry.0)),
            "elf.et_dyn" => self.field("file_type"),
            "elf.gnu_stack_nx" => self.field("gnu_stack_flags"),
            "elf.bind_now" => self.elf_bind_now.field(),
            _ => None,
        }
    }

    pub fn tls_callbacks(&self, bytes: &[u8]) -> Result<&[u64], String> {
        self.pe_tls_callbacks
            .get_or_init(|| self.parse_pe_tls_callbacks(bytes))
            .as_ref()
            .map(Vec::as_slice)
            .map_err(Clone::clone)
    }

    fn parse_pe_tls_callbacks(&self, bytes: &[u8]) -> Result<Vec<u64>, String> {
        if self.kind() != "pe" {
            return Err("PE TLS callbacks require a PE image".into());
        }
        let directory = match &self.pe_tls_directory {
            Ok(Some(field)) => field,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        let width = if self.name == "PE32" { 4 } else { 8 };
        let required = if width == 4 { 24 } else { 40 };
        let declared_size = number(bytes, directory.offset + 4, 4, false)?;
        if declared_size < required {
            return Err("PE TLS directory is shorter than its header".into());
        }
        let (start, _) = self.pe_rva_range(bytes.len(), directory.value, required as usize)?;
        let callbacks_va = number(bytes, start + 3 * width, width, false)?;
        if callbacks_va == 0 {
            return Ok(Vec::new());
        }
        let image_base = self.pe_image_base()?;
        let callbacks_rva = callbacks_va
            .checked_sub(image_base)
            .ok_or("PE TLS callback table VA is below image base")?;
        let mut callbacks = Vec::new();
        for index in 0..=MAX_TLS_CALLBACKS {
            let entry_rva = callbacks_rva
                .checked_add((index * width) as u64)
                .ok_or("PE TLS callback table RVA overflow")?;
            let (entry, _) = self
                .pe_rva_range(bytes.len(), entry_rva, width)
                .map_err(|error| format!("PE TLS callback table: {error}"))?;
            let address = number(bytes, entry, width, false)?;
            if address == 0 {
                return Ok(callbacks);
            }
            if index == MAX_TLS_CALLBACKS {
                return Err(format!(
                    "PE TLS callback table exceeds {MAX_TLS_CALLBACKS} entries"
                ));
            }
            callbacks.push(address);
        }
        unreachable!()
    }

    pub fn clr_field(&self, bytes: &[u8], name: &str) -> Result<u64, String> {
        if self.kind() != "pe" {
            return Err("PE CLR header requires a PE image".into());
        }
        let directory = match &self.pe_clr_directory {
            Ok(Some(field)) => field,
            Ok(None) => return Err("PE CLR directory is absent".into()),
            Err(error) => return Err(error.clone()),
        };
        let declared_size = number(bytes, directory.offset + 4, 4, false)?;
        if declared_size < 72 {
            return Err("PE CLR directory is shorter than its header".into());
        }
        let (start, _) = self.pe_rva_range(bytes.len(), directory.value, 72)?;
        let header_size = number(bytes, start, 4, false)?;
        if header_size < 72 || header_size > declared_size {
            return Err("invalid PE CLR header size".into());
        }
        let (offset, width) = match name {
            "clr_runtime_major" => (4, 2),
            "clr_runtime_minor" => (6, 2),
            "clr_metadata_rva" => (8, 4),
            "clr_metadata_size" => (12, 4),
            "clr_flags" => (16, 4),
            "clr_entry_point" => (20, 4),
            _ => return Err("unknown PE CLR field".into()),
        };
        number(bytes, start + offset, width, false)
    }

    pub fn clr_metadata(&self, bytes: &[u8]) -> Result<&ClrMetadata, String> {
        self.pe_clr_metadata
            .get_or_init(|| self.parse_clr_metadata(bytes))
            .as_ref()
            .map_err(Clone::clone)
    }

    fn parse_clr_metadata(&self, bytes: &[u8]) -> Result<ClrMetadata, String> {
        let rva = self.clr_field(bytes, "clr_metadata_rva")?;
        let size = usize::try_from(self.clr_field(bytes, "clr_metadata_size")?)
            .map_err(|_| "PE CLR metadata size outside address space")?;
        if size < 24 {
            return Err("PE CLR metadata root is too short".into());
        }
        let (start, end) = self.pe_rva_range(bytes.len(), rva, size)?;
        let data = &bytes[start..end];
        if number(data, 0, 4, false)? != 0x424a5342 {
            return Err("invalid PE CLR metadata signature".into());
        }
        let version_bytes = usize::try_from(number(data, 12, 4, false)?)
            .map_err(|_| "PE CLR metadata version length outside address space")?;
        if !(4..=256).contains(&version_bytes) || version_bytes % 4 != 0 {
            return Err("invalid PE CLR metadata version length".into());
        }
        let headers = 16 + version_bytes;
        if headers + 4 > size {
            return Err("truncated PE CLR metadata root".into());
        }
        let version_data = &data[16..headers];
        let version_end = version_data
            .iter()
            .position(|byte| *byte == 0)
            .ok_or("unterminated PE CLR metadata version")?;
        let version = std::str::from_utf8(&version_data[..version_end])
            .map_err(|_| "invalid PE CLR metadata version UTF-8")?
            .to_owned();
        let count = number(data, headers + 2, 2, false)? as usize;
        if count > 64 {
            return Err("PE CLR metadata stream count exceeds 64".into());
        }
        let mut cursor = headers + 4;
        let mut streams = Vec::with_capacity(count);
        for _ in 0..count {
            if cursor + 8 > size {
                return Err("truncated PE CLR stream header".into());
            }
            let relative = usize::try_from(number(data, cursor, 4, false)?)
                .map_err(|_| "PE CLR stream offset outside address space")?;
            let stream_size = usize::try_from(number(data, cursor + 4, 4, false)?)
                .map_err(|_| "PE CLR stream size outside address space")?;
            if relative > size || stream_size > size - relative {
                return Err("PE CLR stream outside metadata root".into());
            }
            let name_start = cursor + 8;
            let available = size - name_start;
            let scan = available.min(33);
            let name_len = data[name_start..name_start + scan]
                .iter()
                .position(|byte| *byte == 0)
                .ok_or("unterminated PE CLR stream name")?;
            if name_len == 0
                || name_len > 32
                || !data[name_start..name_start + name_len]
                    .iter()
                    .all(u8::is_ascii_graphic)
            {
                return Err("invalid PE CLR stream name".into());
            }
            let name = std::str::from_utf8(&data[name_start..name_start + name_len])
                .map_err(|_| "invalid PE CLR stream name")?;
            if streams.iter().any(|stream: &ClrStream| stream.name == name) {
                return Err("duplicate PE CLR stream name".into());
            }
            let padded_name = (name_len + 1 + 3) & !3;
            cursor = name_start
                .checked_add(padded_name)
                .ok_or("PE CLR stream header overflow")?;
            if cursor > size {
                return Err("truncated PE CLR stream name".into());
            }
            let rva = rva
                .checked_add(relative as u64)
                .ok_or("PE CLR stream RVA overflow")?;
            streams.push(ClrStream {
                name: name.to_owned(),
                rva,
                size: stream_size,
                offset: start + relative,
            });
        }
        Ok(ClrMetadata { version, streams })
    }

    pub fn clr_table(&self, bytes: &[u8], index: usize) -> Result<(bool, u32), String> {
        if index >= 64 {
            return Err("PE CLR table index out of range".into());
        }
        let metadata = self.clr_metadata(bytes)?;
        let stream = metadata
            .streams
            .iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        if stream.size < 24 {
            return Err("PE CLR table stream is shorter than its header".into());
        }
        let data = &bytes[stream.offset..stream.offset + stream.size];
        let valid = number(data, 8, 8, false)?;
        let row_bytes = valid.count_ones() as usize * 4;
        if 24 + row_bytes > stream.size {
            return Err("truncated PE CLR table row counts".into());
        }
        let bit = 1_u64 << index;
        if valid & bit == 0 {
            return Ok((false, 0));
        }
        let preceding = (valid & (bit - 1)).count_ones() as usize;
        Ok((true, number(data, 24 + preceding * 4, 4, false)? as u32))
    }

    pub fn clr_string(&self, bytes: &[u8], offset: usize) -> Result<String, String> {
        let metadata = self.clr_metadata(bytes)?;
        let heap = metadata
            .streams
            .iter()
            .find(|stream| stream.name == "#Strings")
            .ok_or("PE CLR metadata has no #Strings heap")?;
        if offset >= heap.size {
            return Err("PE CLR string offset out of range".into());
        }
        let data = &bytes[heap.offset + offset..heap.offset + heap.size];
        let length = data[..data.len().min(4097)]
            .iter()
            .position(|byte| *byte == 0)
            .ok_or(if data.len() > 4096 {
                "PE CLR string exceeds 4096 bytes"
            } else {
                "unterminated PE CLR string"
            })?;
        std::str::from_utf8(&data[..length])
            .map(str::to_owned)
            .map_err(|_| "invalid PE CLR string UTF-8".into())
    }

    pub fn clr_blob_range(&self, bytes: &[u8], offset: usize) -> Result<(usize, usize, u64), String> {
        let heap = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#Blob")
            .ok_or("PE CLR metadata has no #Blob heap")?;
        if offset >= heap.size {
            return Err("PE CLR blob offset out of range".into());
        }
        let data = &bytes[heap.offset + offset..heap.offset + heap.size];
        let first = data[0];
        let (prefix, length) = if first & 0x80 == 0 {
            (1, usize::from(first))
        } else if first & 0xc0 == 0x80 {
            if data.len() < 2 {
                return Err("truncated PE CLR blob length".into());
            }
            (2, (usize::from(first & 0x3f) << 8) | usize::from(data[1]))
        } else if first & 0xe0 == 0xc0 {
            if data.len() < 4 {
                return Err("truncated PE CLR blob length".into());
            }
            (
                4,
                (usize::from(first & 0x1f) << 24)
                    | (usize::from(data[1]) << 16)
                    | (usize::from(data[2]) << 8)
                    | usize::from(data[3]),
            )
        } else {
            return Err("invalid PE CLR blob length prefix".into());
        };
        if (prefix == 2 && length < 128) || (prefix == 4 && length < 0x4000) {
            return Err("noncanonical PE CLR blob length".into());
        }
        if length > 16 * 1024 * 1024 {
            return Err("PE CLR blob exceeds 16 MiB".into());
        }
        if length > data.len() - prefix {
            return Err("PE CLR blob exceeds #Blob heap".into());
        }
        let start = heap.offset + offset + prefix;
        let rva = heap
            .rva
            .checked_add((offset + prefix) as u64)
            .ok_or("PE CLR blob RVA overflow")?;
        Ok((start, start + length, rva))
    }

    pub fn clr_guid(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let heap = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#GUID")
            .ok_or("PE CLR metadata has no #GUID heap")?;
        if heap.size % 16 != 0 {
            return Err("invalid PE CLR #GUID heap size".into());
        }
        let offset = index
            .checked_sub(1)
            .and_then(|value| value.checked_mul(16))
            .filter(|offset| *offset < heap.size)
            .ok_or("PE CLR GUID index out of range")?;
        let data = &bytes[heap.offset + offset..heap.offset + offset + 16];
        Ok(format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            data[3], data[2], data[1], data[0], data[5], data[4], data[7], data[6],
            data[8], data[9], data[10], data[11], data[12], data[13], data[14], data[15],
        ))
    }

    fn clr_module_indices(&self, bytes: &[u8]) -> Result<(usize, usize), String> {
        let table = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        if table.size < 24 {
            return Err("PE CLR table stream is shorter than its header".into());
        }
        let data = &bytes[table.offset..table.offset + table.size];
        let valid = number(data, 8, 8, false)?;
        let row_bytes = valid.count_ones() as usize * 4;
        if row_bytes > data.len() - 24 {
            return Err("truncated PE CLR table row counts".into());
        }
        if valid & 1 == 0 || number(data, 24, 4, false)? != 1 {
            return Err("PE CLR Module table must have one row".into());
        }
        let strings_width = if data[6] & 1 != 0 { 4 } else { 2 };
        let guid_width = if data[6] & 2 != 0 { 4 } else { 2 };
        let row = 24 + row_bytes;
        if row + 2 + strings_width + 3 * guid_width > data.len() {
            return Err("truncated PE CLR Module row".into());
        }
        let name = number(data, row + 2, strings_width, false)? as usize;
        let mvid = number(data, row + 2 + strings_width, guid_width, false)? as usize;
        if name == 0 {
            return Err("PE CLR Module name is empty".into());
        }
        Ok((name, mvid))
    }

    pub fn clr_module_name(&self, bytes: &[u8]) -> Result<String, String> {
        let (name, _) = self.clr_module_indices(bytes)?;
        self.clr_string(bytes, name)
    }

    pub fn clr_module_mvid(&self, bytes: &[u8]) -> Result<String, String> {
        let (_, mvid) = self.clr_module_indices(bytes)?;
        self.clr_guid(bytes, mvid)
    }

    fn clr_type_indices(&self, bytes: &[u8], index: usize) -> Result<(usize, usize), String> {
        let table = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        if table.size < 24 {
            return Err("PE CLR table stream is shorter than its header".into());
        }
        let data = &bytes[table.offset..table.offset + table.size];
        let valid = number(data, 8, 8, false)?;
        let row_bytes = valid.count_ones() as usize * 4;
        if row_bytes > data.len() - 24 {
            return Err("truncated PE CLR table row counts".into());
        }
        let mut rows = [0_u64; 64];
        let mut cursor = 24;
        for (table_index, count) in rows.iter_mut().enumerate() {
            if valid & (1_u64 << table_index) != 0 {
                *count = number(data, cursor, 4, false)?;
                cursor += 4;
            }
        }
        if index == 0 || index as u64 > rows[2] {
            return Err("PE CLR TypeDef index out of range".into());
        }
        let strings_width = if data[6] & 1 != 0 { 4 } else { 2 };
        let guid_width = if data[6] & 2 != 0 { 4 } else { 2 };
        let scope_width = if [0, 1, 26, 35].iter().any(|&table| rows[table] >= 1 << 14) {
            4
        } else {
            2
        };
        let extends_width = if [1, 2, 27].iter().any(|&table| rows[table] >= 1 << 14) {
            4
        } else {
            2
        };
        let field_rows = if valid & (1 << 3) != 0 { rows[3] } else { rows[4] };
        let method_rows = if valid & (1 << 5) != 0 { rows[5] } else { rows[6] };
        let field_width = if field_rows >= 1 << 16 { 4 } else { 2 };
        let method_width = if method_rows >= 1 << 16 { 4 } else { 2 };
        let module_size = 2 + strings_width + 3 * guid_width;
        let type_ref_size = scope_width + 2 * strings_width;
        let type_size = 4 + 2 * strings_width + extends_width + field_width + method_width;
        let start = rows[0]
            .checked_mul(module_size as u64)
            .and_then(|size| size.checked_add(rows[1] * type_ref_size as u64))
            .and_then(|size| size.checked_add((index as u64 - 1) * type_size as u64))
            .and_then(|size| usize::try_from(size).ok())
            .and_then(|size| cursor.checked_add(size))
            .ok_or("PE CLR TypeDef row outside address space")?;
        if start > data.len() || type_size > data.len() - start {
            return Err("truncated PE CLR TypeDef row".into());
        }
        let name = number(data, start + 4, strings_width, false)? as usize;
        let namespace = number(data, start + 4 + strings_width, strings_width, false)? as usize;
        if name == 0 {
            return Err("PE CLR TypeDef name is empty".into());
        }
        Ok((name, namespace))
    }

    pub fn clr_type_name(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (name, _) = self.clr_type_indices(bytes, index)?;
        self.clr_string(bytes, name)
    }

    pub fn clr_type_namespace(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (_, namespace) = self.clr_type_indices(bytes, index)?;
        self.clr_string(bytes, namespace)
    }

    fn clr_type_ref_indices(&self, bytes: &[u8], index: usize) -> Result<(usize, usize, u64), String> {
        let table = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        if table.size < 24 {
            return Err("PE CLR table stream is shorter than its header".into());
        }
        let data = &bytes[table.offset..table.offset + table.size];
        let valid = number(data, 8, 8, false)?;
        let row_bytes = valid.count_ones() as usize * 4;
        if row_bytes > data.len() - 24 {
            return Err("truncated PE CLR table row counts".into());
        }
        let mut rows = [0_u64; 64];
        let mut cursor = 24;
        for (table_index, count) in rows.iter_mut().enumerate() {
            if valid & (1_u64 << table_index) != 0 {
                *count = number(data, cursor, 4, false)?;
                cursor += 4;
            }
        }
        if index == 0 || index as u64 > rows[1] {
            return Err("PE CLR TypeRef index out of range".into());
        }
        let strings_width = if data[6] & 1 != 0 { 4 } else { 2 };
        let guid_width = if data[6] & 2 != 0 { 4 } else { 2 };
        let scope_width = if [0, 1, 26, 35].iter().any(|&table| rows[table] >= 1 << 14) {
            4
        } else {
            2
        };
        let module_size = 2 + strings_width + 3 * guid_width;
        let type_ref_size = scope_width + 2 * strings_width;
        let start = rows[0]
            .checked_mul(module_size as u64)
            .and_then(|size| size.checked_add((index as u64 - 1) * type_ref_size as u64))
            .and_then(|size| usize::try_from(size).ok())
            .and_then(|size| cursor.checked_add(size))
            .ok_or("PE CLR TypeRef row outside address space")?;
        if start > data.len() || type_ref_size > data.len() - start {
            return Err("truncated PE CLR TypeRef row".into());
        }
        let name = number(data, start + scope_width, strings_width, false)? as usize;
        let namespace = number(data, start + scope_width + strings_width, strings_width, false)? as usize;
        let scope = number(data, start, scope_width, false)?;
        if name == 0 {
            return Err("PE CLR TypeRef name is empty".into());
        }
        Ok((name, namespace, scope))
    }

    pub fn clr_type_ref_name(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (name, _, _) = self.clr_type_ref_indices(bytes, index)?;
        self.clr_string(bytes, name)
    }

    pub fn clr_type_ref_namespace(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (_, namespace, _) = self.clr_type_ref_indices(bytes, index)?;
        self.clr_string(bytes, namespace)
    }

    pub fn clr_type_ref_full_name(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let mut seen = Vec::new();
        let mut parts = Vec::new();
        let mut current = index;
        loop {
            if seen.contains(&current) {
                return Err("PE CLR TypeRef resolution cycle".into());
            }
            if seen.len() == 32 {
                return Err("PE CLR TypeRef nesting exceeds 32".into());
            }
            seen.push(current);
            let (name, namespace, scope) = self.clr_type_ref_indices(bytes, current)?;
            let name = self.clr_string(bytes, name)?;
            let namespace = self.clr_string(bytes, namespace)?;
            parts.push(if namespace.is_empty() { name } else { format!("{namespace}.{name}") });
            if scope & 3 != 3 {
                break;
            }
            current = usize::try_from(scope >> 2)
                .map_err(|_| "PE CLR TypeRef index out of range")?;
            if current == 0 {
                return Err("PE CLR TypeRef scope is invalid".into());
            }
        }
        parts.reverse();
        let full = parts.join("/");
        if full.len() > 4096 {
            return Err("PE CLR TypeRef full name exceeds 4096 bytes".into());
        }
        Ok(full)
    }

    fn clr_method_fields(
        &self,
        bytes: &[u8],
        index: usize,
    ) -> Result<(u64, u64, u64, usize, usize), String> {
        let table = self
            .clr_metadata(bytes)?
            .streams
            .iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        if table.size < 24 {
            return Err("PE CLR table stream is shorter than its header".into());
        }
        let data = &bytes[table.offset..table.offset + table.size];
        let valid = number(data, 8, 8, false)?;
        let row_bytes = valid.count_ones() as usize * 4;
        if row_bytes > data.len() - 24 {
            return Err("truncated PE CLR table row counts".into());
        }
        let mut rows = [0_u64; 64];
        let mut cursor = 24;
        for (table_index, count) in rows.iter_mut().enumerate() {
            if valid & (1_u64 << table_index) != 0 {
                *count = number(data, cursor, 4, false)?;
                cursor += 4;
            }
        }
        if index == 0 || index as u64 > rows[6] {
            return Err("PE CLR MethodDef index out of range".into());
        }
        let strings_width = if data[6] & 1 != 0 { 4 } else { 2 };
        let guid_width = if data[6] & 2 != 0 { 4 } else { 2 };
        let blob_width = if data[6] & 4 != 0 { 4 } else { 2 };
        let scope_width = if [0, 1, 26, 35].iter().any(|&table| rows[table] >= 1 << 14) { 4 } else { 2 };
        let extends_width = if [1, 2, 27].iter().any(|&table| rows[table] >= 1 << 14) { 4 } else { 2 };
        let field_rows = if valid & (1 << 3) != 0 { rows[3] } else { rows[4] };
        let method_rows = if valid & (1 << 5) != 0 { rows[5] } else { rows[6] };
        let param_rows = if valid & (1 << 7) != 0 { rows[7] } else { rows[8] };
        let field_width = if field_rows >= 1 << 16 { 4 } else { 2 };
        let method_width = if method_rows >= 1 << 16 { 4 } else { 2 };
        let param_width = if param_rows >= 1 << 16 { 4 } else { 2 };
        let sizes = [
            2 + strings_width + 3 * guid_width,
            scope_width + 2 * strings_width,
            4 + 2 * strings_width + extends_width + field_width + method_width,
            if rows[4] >= 1 << 16 { 4 } else { 2 },
            2 + strings_width + blob_width,
            if rows[6] >= 1 << 16 { 4 } else { 2 },
        ];
        let preceding = (0..6).try_fold(0_u64, |total, table| {
            total.checked_add(rows[table].checked_mul(sizes[table] as u64)?)
        }).ok_or("PE CLR MethodDef row outside address space")?;
        let method_size = 8 + strings_width + blob_width + param_width;
        let start = preceding
            .checked_add((index as u64 - 1).checked_mul(method_size as u64).ok_or("PE CLR MethodDef row outside address space")?)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| cursor.checked_add(offset))
            .ok_or("PE CLR MethodDef row outside address space")?;
        if start > data.len() || method_size > data.len() - start {
            return Err("truncated PE CLR MethodDef row".into());
        }
        let rva = number(data, start, 4, false)?;
        let impl_flags = number(data, start + 4, 2, false)?;
        let flags = number(data, start + 6, 2, false)?;
        let name = number(data, start + 8, strings_width, false)? as usize;
        let signature = number(data, start + 8 + strings_width, blob_width, false)? as usize;
        if name == 0 {
            return Err("PE CLR MethodDef name is empty".into());
        }
        Ok((rva, impl_flags, flags, name, signature))
    }

    pub fn clr_method_name(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (_, _, _, name, _) = self.clr_method_fields(bytes, index)?;
        self.clr_string(bytes, name)
    }

    pub fn clr_method_rva(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        let (rva, _, _, _, _) = self.clr_method_fields(bytes, index)?;
        Ok(rva)
    }

    pub fn clr_method_impl_flags(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        let (_, impl_flags, _, _, _) = self.clr_method_fields(bytes, index)?;
        Ok(impl_flags)
    }

    pub fn clr_method_flags(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        let (_, _, flags, _, _) = self.clr_method_fields(bytes, index)?;
        Ok(flags)
    }

    fn clr_method_body(
        &self,
        bytes: &[u8],
        index: usize,
    ) -> Result<ClrMethodBody, String> {
        let (rva, impl_flags, _, _, _) = self.clr_method_fields(bytes, index)?;
        if rva == 0 || impl_flags & 3 != 0 {
            return Err("PE CLR MethodDef has no IL body".into());
        }
        let (header, _) = self.pe_rva_range(bytes.len(), rva, 1)?;
        let (header_size, code_size, max_stack, local_sig_token, more_sections) = match bytes[header] & 3 {
            2 => (1_u64, usize::from(bytes[header] >> 2), 8, 0, false),
            3 => {
                if rva & 3 != 0 {
                    return Err("unaligned PE CLR fat method header".into());
                }
                let (start, _) = self.pe_rva_range(bytes.len(), rva, 12)?;
                let flags_size = number(bytes, start, 2, false)?;
                if flags_size >> 12 != 3 {
                    return Err("unsupported PE CLR fat method header size".into());
                }
                let code_size = usize::try_from(number(bytes, start + 4, 4, false)?)
                    .map_err(|_| "PE CLR method code size outside address space")?;
                let max_stack = number(bytes, start + 2, 2, false)?;
                let local_sig_token = number(bytes, start + 8, 4, false)?;
                (12, code_size, max_stack, local_sig_token, flags_size & 8 != 0)
            }
            _ => return Err("invalid PE CLR method header".into()),
        };
        if code_size == 0 {
            return Err("PE CLR method has empty IL body".into());
        }
        let code_rva = rva.checked_add(header_size).ok_or("PE CLR method RVA overflow")?;
        let (start, end) = self.pe_rva_range(bytes.len(), code_rva, code_size)?;
        Ok(ClrMethodBody { start, end, code_rva, max_stack, local_sig_token, more_sections })
    }

    pub fn clr_method_il_range(
        &self,
        bytes: &[u8],
        index: usize,
    ) -> Result<(usize, usize, u64), String> {
        let body = self.clr_method_body(bytes, index)?;
        Ok((body.start, body.end, body.code_rva))
    }

    pub fn clr_method_max_stack(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        Ok(self.clr_method_body(bytes, index)?.max_stack)
    }

    pub fn clr_method_local_sig_token(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        Ok(self.clr_method_body(bytes, index)?.local_sig_token)
    }

    fn clr_method_eh(
        &self,
        bytes: &[u8],
        method_index: usize,
        selected: Option<usize>,
    ) -> Result<(usize, Option<ClrEhClause>), String> {
        let body = self.clr_method_body(bytes, method_index)?;
        if !body.more_sections {
            return if selected.is_some() {
                Err("PE CLR exception clause index out of range".into())
            } else {
                Ok((0, None))
            };
        }
        let code_size = (body.end - body.start) as u64;
        let code_end = body.code_rva.checked_add(code_size).ok_or("PE CLR method RVA overflow")?;
        let mut section_rva = code_end.checked_add(3).ok_or("PE CLR method section RVA overflow")? & !3;
        let mut count = 0_usize;
        let mut found = None;
        loop {
            let (header, _) = self.pe_rva_range(bytes.len(), section_rva, 4)?;
            let kind = bytes[header];
            if kind & 0x3f != 1 {
                return Err("unsupported PE CLR method section kind".into());
            }
            let fat = kind & 0x40 != 0;
            let size = if fat {
                usize::try_from(number(bytes, header + 1, 3, false)?)
                    .map_err(|_| "PE CLR method section size outside address space")?
            } else {
                usize::from(bytes[header + 1])
            };
            let stride = if fat { 24 } else { 12 };
            if size < 4 || (size - 4) % stride != 0 || (!fat && bytes[header + 2..header + 4] != [0, 0]) {
                return Err("invalid PE CLR exception section size or header".into());
            }
            let (start, _) = self.pe_rva_range(bytes.len(), section_rva, size)?;
            for offset in (4..size).step_by(stride) {
                let at = start + offset;
                let fields = if fat {
                    [number(bytes, at, 4, false)?, number(bytes, at + 4, 4, false)?,
                     number(bytes, at + 8, 4, false)?, number(bytes, at + 12, 4, false)?,
                     number(bytes, at + 16, 4, false)?, number(bytes, at + 20, 4, false)?]
                } else {
                    [number(bytes, at, 2, false)?, number(bytes, at + 2, 2, false)?,
                     u64::from(bytes[at + 4]), number(bytes, at + 5, 2, false)?,
                     u64::from(bytes[at + 7]), number(bytes, at + 8, 4, false)?]
                };
                if fields[2] == 0 || fields[4] == 0
                    || fields[1].checked_add(fields[2]).is_none_or(|end| end > code_size)
                    || fields[3].checked_add(fields[4]).is_none_or(|end| end > code_size)
                    || (fields[0] & 7 == 1 && fields[5] >= fields[3])
                {
                    return Err("PE CLR exception clause outside method IL".into());
                }
                if selected == Some(count) {
                    found = Some(ClrEhClause { fields });
                }
                count = count.checked_add(1).ok_or("PE CLR exception clause count overflow")?;
            }
            if kind & 0x80 == 0 {
                break;
            }
            let next = section_rva.checked_add(size as u64).ok_or("PE CLR method section RVA overflow")?;
            section_rva = next.checked_add(3).ok_or("PE CLR method section RVA overflow")? & !3;
        }
        if selected.is_some() && found.is_none() {
            return Err("PE CLR exception clause index out of range".into());
        }
        Ok((count, found))
    }

    pub fn clr_method_eh_count(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        Ok(self.clr_method_eh(bytes, index, None)?.0 as u64)
    }

    pub fn clr_method_eh_field(&self, bytes: &[u8], method_index: usize, clause_index: usize, field: &str) -> Result<u64, String> {
        let field_index = match field {
            "flags" => 0, "try_offset" => 1, "try_length" => 2,
            "handler_offset" => 3, "handler_length" => 4, "token_or_filter" => 5,
            _ => return Err("unknown PE CLR exception clause field".into()),
        };
        Ok(self.clr_method_eh(bytes, method_index, Some(clause_index))?.1
            .ok_or("PE CLR exception clause index out of range")?.fields[field_index])
    }

    pub fn clr_method_owner(&self, bytes: &[u8], index: usize) -> Result<u64, String> {
        self.clr_method_fields(bytes, index)?;
        let table = self.clr_metadata(bytes)?.streams.iter()
            .find(|stream| stream.name == "#~" || stream.name == "#-")
            .ok_or("PE CLR metadata has no table stream")?;
        let data = &bytes[table.offset..table.offset + table.size];
        let valid = number(data, 8, 8, false)?;
        let mut rows = [0_u64; 64];
        let mut cursor = 24;
        for (table_index, count) in rows.iter_mut().enumerate() {
            if valid & (1_u64 << table_index) != 0 {
                *count = number(data, cursor, 4, false)?;
                cursor += 4;
            }
        }
        let strings_width = if data[6] & 1 != 0 { 4 } else { 2 };
        let guid_width = if data[6] & 2 != 0 { 4 } else { 2 };
        let blob_width = if data[6] & 4 != 0 { 4 } else { 2 };
        let scope_width = if [0, 1, 26, 35].iter().any(|&table| rows[table] >= 1 << 14) { 4 } else { 2 };
        let extends_width = if [1, 2, 27].iter().any(|&table| rows[table] >= 1 << 14) { 4 } else { 2 };
        let field_count = if valid & (1 << 3) != 0 { rows[3] } else { rows[4] };
        let method_count = if valid & (1 << 5) != 0 { rows[5] } else { rows[6] };
        let field_width = if field_count >= 1 << 16 { 4 } else { 2 };
        let method_width = if method_count >= 1 << 16 { 4 } else { 2 };
        let field_ptr_width = if rows[4] >= 1 << 16 { 4 } else { 2 };
        let method_ptr_width = if rows[6] >= 1 << 16 { 4 } else { 2 };
        let type_size = 4 + 2 * strings_width + extends_width + field_width + method_width;
        let type_start = rows[0].checked_mul((2 + strings_width + 3 * guid_width) as u64)
            .and_then(|size| size.checked_add(rows[1] * (scope_width + 2 * strings_width) as u64))
            .and_then(|size| usize::try_from(size).ok())
            .and_then(|size| cursor.checked_add(size))
            .ok_or("PE CLR TypeDef row outside address space")?;
        let type_bytes = rows[2].checked_mul(type_size as u64)
            .and_then(|size| usize::try_from(size).ok())
            .ok_or("PE CLR TypeDef row outside address space")?;
        if type_start > data.len() || type_bytes > data.len() - type_start {
            return Err("truncated PE CLR TypeDef table".into());
        }
        let ptr_start = type_start.checked_add(type_bytes)
            .and_then(|size| size.checked_add(usize::try_from(rows[3].checked_mul(field_ptr_width as u64)?).ok()?))
            .and_then(|size| size.checked_add(usize::try_from(rows[4].checked_mul((2 + strings_width + blob_width) as u64)?).ok()?))
            .ok_or("PE CLR MethodPtr row outside address space")?;
        if valid & (1 << 5) != 0 {
            let ptr_bytes = rows[5].checked_mul(method_ptr_width as u64)
                .and_then(|size| usize::try_from(size).ok())
                .ok_or("PE CLR MethodPtr row outside address space")?;
            if ptr_start > data.len() || ptr_bytes > data.len() - ptr_start {
                return Err("truncated PE CLR MethodPtr table".into());
            }
        }
        let mut previous = 1_u64;
        let mut owner = None;
        for type_index in 1..=rows[2] + 1 {
            let next = if type_index <= rows[2] {
                let row = type_start + (type_index as usize - 1) * type_size;
                number(data, row + 4 + 2 * strings_width + extends_width + field_width, method_width, false)?
            } else {
                method_count + 1
            };
            if next < previous || next > method_count + 1 || (type_index == 1 && next != 1) {
                return Err("invalid PE CLR TypeDef MethodList".into());
            }
            if type_index > 1 {
                for position in previous..next {
                    let method = if valid & (1 << 5) != 0 {
                        let row = ptr_start + (position as usize - 1) * method_ptr_width;
                        number(data, row, method_ptr_width, false)?
                    } else {
                        position
                    };
                    if method == 0 || method > rows[6] {
                        return Err("invalid PE CLR MethodPtr target".into());
                    }
                    if method == index as u64 && owner.replace(type_index - 1).is_some() {
                        return Err("duplicate PE CLR MethodDef owner".into());
                    }
                }
            }
            previous = next;
        }
        owner.ok_or_else(|| "PE CLR MethodDef has no owner".into())
    }

    pub fn clr_method_signature_range(
        &self,
        bytes: &[u8],
        index: usize,
    ) -> Result<(usize, usize, u64), String> {
        let (_, _, _, _, signature) = self.clr_method_fields(bytes, index)?;
        if signature == 0 {
            return Err("PE CLR MethodDef signature is empty".into());
        }
        self.clr_blob_range(bytes, signature)
    }

    pub fn clr_method_signature_text(&self, bytes: &[u8], index: usize) -> Result<String, String> {
        let (start, end, _) = self.clr_method_signature_range(bytes, index)?;
        let text = crate::clr_signature::format_method(&bytes[start..end])?;
        let mut resolved = String::with_capacity(text.len());
        let mut at = 0;
        while at < text.len() {
            let tail = &text[at..];
            let table = if tail.starts_with("TypeDef#") {
                Some((2, "TypeDef#".len()))
            } else if tail.starts_with("TypeRef#") {
                Some((1, "TypeRef#".len()))
            } else {
                None
            };
            if let Some((table, prefix)) = table {
                let digits = tail[prefix..].bytes().take_while(u8::is_ascii_digit).count();
                if digits != 0 {
                    let row = tail[prefix..prefix + digits]
                        .parse::<usize>()
                        .map_err(|_| "PE CLR signature type index out of range")?;
                    if table == 1 {
                        resolved.push_str(&self.clr_type_ref_full_name(bytes, row)?);
                    } else {
                        let name = self.clr_type_name(bytes, row)?;
                        let namespace = self.clr_type_namespace(bytes, row)?;
                        if !namespace.is_empty() {
                            resolved.push_str(&namespace);
                            resolved.push('.');
                        }
                        resolved.push_str(&name);
                    }
                    at += prefix + digits;
                    continue;
                }
            }
            resolved.push(text.as_bytes()[at] as char);
            at += 1;
        }
        if resolved.len() > 4096 {
            return Err("PE CLR method signature text exceeds 4096 bytes".into());
        }
        Ok(resolved)
    }

    pub fn summary(&self) -> String {
        let sections = self
            .sections
            .map_or_else(|| "extended".to_string(), |n| n.to_string());
        format!(
            "{} {} machine=0x{:04x} entry_{}=0x{:x} sections={} header=[{}..{})",
            self.name,
            self.byte_order,
            self.machine,
            self.entry_kind,
            self.entry,
            sections,
            self.header_span.0,
            self.header_span.1,
        )
    }

    pub fn section(&self, index: usize) -> Option<&SectionInfo> {
        self.section_info.get(index)
    }

    pub fn section_at_offset(&self, offset: usize) -> Option<&SectionInfo> {
        self.section_info.iter().find(|section| {
            section.file_backed
                && offset
                    .checked_sub(section.file_offset)
                    .is_some_and(|relative| relative < section.file_size)
        })
    }

    pub fn section_at_address(&self, address: u64) -> Result<&SectionInfo, String> {
        if self.name.starts_with("ELF") && self.elf_file_type == 1 {
            return Err("section address lookup is unavailable for relocatable ELF".into());
        }
        self.section_info
            .iter()
            .find(|section| {
                if self.name.starts_with("ELF") && section.flags & 2 == 0 {
                    return false;
                }
                let span = if self.name.starts_with("PE") {
                    section.virtual_size.max(section.file_size as u64)
                } else {
                    section.virtual_size
                };
                address
                    .checked_sub(section.virtual_address)
                    .is_some_and(|relative| relative < span)
            })
            .ok_or_else(|| "address is not within a section".into())
    }

    pub fn relocation_location(&self) -> &'static str {
        if self.name.starts_with("PE") {
            "rva"
        } else if self.elf_file_type == 1 {
            "section_offset"
        } else if matches!(self.elf_file_type, 2 | 3) {
            "va"
        } else {
            "unknown"
        }
    }

    pub fn relocation_kind(&self, kind: u32) -> &'static str {
        if self.name.starts_with("PE") {
            return match kind {
                1 => "HIGH",
                2 => "LOW",
                3 => "HIGHLOW",
                4 => "HIGHADJ",
                10 => "DIR64",
                _ => "unknown",
            };
        }
        match (self.machine, kind) {
            (3, 1) => "R_386_32",
            (3, 2) => "R_386_PC32",
            (3, 3) => "R_386_GOT32",
            (3, 4) => "R_386_PLT32",
            (3, 5) => "R_386_COPY",
            (3, 6) => "R_386_GLOB_DAT",
            (3, 7) => "R_386_JMP_SLOT",
            (3, 8) => "R_386_RELATIVE",
            (3, 9) => "R_386_GOTOFF",
            (3, 10) => "R_386_GOTPC",
            (3, 11) => "R_386_32PLT",
            (3, 42) => "R_386_IRELATIVE",
            (62, kind) => match kind {
                1 => "R_X86_64_64",
                2 => "R_X86_64_PC32",
                3 => "R_X86_64_GOT32",
                4 => "R_X86_64_PLT32",
                5 => "R_X86_64_COPY",
                6 => "R_X86_64_GLOB_DAT",
                7 => "R_X86_64_JUMP_SLOT",
                8 => "R_X86_64_RELATIVE",
                9 => "R_X86_64_GOTPCREL",
                10 => "R_X86_64_32",
                11 => "R_X86_64_32S",
                37 => "R_X86_64_IRELATIVE",
                _ => "unknown",
            },
            (40, 2) => "R_ARM_ABS32",
            (40, 3) => "R_ARM_REL32",
            (40, 20) => "R_ARM_COPY",
            (40, 21) => "R_ARM_GLOB_DAT",
            (40, 22) => "R_ARM_JUMP_SLOT",
            (40, 23) => "R_ARM_RELATIVE",
            (40, 28) => "R_ARM_CALL",
            (40, 29) => "R_ARM_JUMP24",
            (40, 160) => "R_ARM_IRELATIVE",
            (183, 257) => "R_AARCH64_ABS64",
            (183, 258) => "R_AARCH64_ABS32",
            (183, 260) => "R_AARCH64_PREL64",
            (183, 261) => "R_AARCH64_PREL32",
            (183, 282) => "R_AARCH64_JUMP26",
            (183, 283) => "R_AARCH64_CALL26",
            (183, 1024) => "R_AARCH64_COPY",
            (183, 1025) => "R_AARCH64_GLOB_DAT",
            (183, 1026) => "R_AARCH64_JUMP_SLOT",
            (183, 1027) => "R_AARCH64_RELATIVE",
            (183, 1032) => "R_AARCH64_IRELATIVE",
            (243, 1) => "R_RISCV_32",
            (243, 2) => "R_RISCV_64",
            (243, 3) => "R_RISCV_RELATIVE",
            (243, 4) => "R_RISCV_COPY",
            (243, 5) => "R_RISCV_JUMP_SLOT",
            (243, 17) => "R_RISCV_JAL",
            (243, 18) => "R_RISCV_CALL",
            (243, 19) => "R_RISCV_CALL_PLT",
            (243, 58) => "R_RISCV_IRELATIVE",
            _ => "unknown",
        }
    }

    pub fn relocation_label(&self, relocation: &RelocationInfo) -> &'static str {
        if relocation.relr {
            "RELR_RELATIVE"
        } else {
            self.relocation_kind(relocation.kind)
        }
    }

    pub fn symbol_at_address(
        &self,
        bytes: &[u8],
        address: u64,
        static_table: bool,
    ) -> Result<usize, String> {
        if self.name.starts_with("ELF") && self.elf_file_type == 1 {
            return Err("symbol address lookup is unavailable for relocatable ELF".into());
        }
        let symbols = if static_table {
            self.static_symbols(bytes)?
        } else {
            self.dynamic_symbols(bytes)?
        };
        let mut best = None;
        for (index, symbol) in symbols.iter().enumerate() {
            if symbol.section_index == 0 {
                continue;
            }
            let Some(relative) = address.checked_sub(symbol.address) else {
                continue;
            };
            if (symbol.size == 0 && relative != 0) || (symbol.size != 0 && relative >= symbol.size)
            {
                continue;
            }
            if best.is_none_or(|(_, start)| symbol.address > start) {
                best = Some((index, symbol.address));
            }
        }
        best.map(|(index, _)| index)
            .ok_or_else(|| "no ELF symbol covers address".into())
    }

    pub fn symbol_at_address_at(
        &self,
        bytes: &[u8],
        load_bias: u64,
        address: u64,
        static_table: bool,
    ) -> Result<usize, String> {
        let linked_address = address
            .checked_sub(load_bias)
            .ok_or("ELF VA is below load bias")?;
        self.symbol_at_address(bytes, linked_address, static_table)
    }

    pub fn symbol_view_range(
        &self,
        bytes: &[u8],
        index: usize,
        static_table: bool,
    ) -> Result<(usize, usize, u64), String> {
        if self.name.starts_with("ELF") && self.elf_file_type == 1 {
            return Err("symbol view is unavailable for relocatable ELF".into());
        }
        let symbols = if static_table {
            self.static_symbols(bytes)?
        } else {
            self.dynamic_symbols(bytes)?
        };
        let symbol = symbols.get(index).ok_or({
            if static_table {
                "static symbol index out of range"
            } else {
                "dynamic symbol index out of range"
            }
        })?;
        if symbol.section_index == 0 {
            return Err("ELF symbol is undefined".into());
        }
        if symbol.size == 0 {
            return Err("ELF symbol size is zero".into());
        }
        let count = usize::try_from(symbol.size)
            .map_err(|_| "ELF symbol size outside host address space")?;
        let (start, end) = self.elf_va_range(bytes.len(), symbol.address, count)?;
        Ok((start, end, symbol.address))
    }

    pub fn imports(&self, bytes: &[u8]) -> Result<&[ImportInfo], String> {
        if !self.name.starts_with("PE") {
            return Err("PE imports require a PE image".into());
        }
        match self.pe_imports.get_or_init(|| self.parse_pe_imports(bytes)) {
            Ok(imports) => Ok(imports),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn import_fingerprint(&self, bytes: &[u8]) -> Result<String, String> {
        import_fingerprint_records(self.imports(bytes)?, self.delay_imports(bytes)?)
    }

    pub fn dependency_fingerprint(&self, bytes: &[u8]) -> Result<String, String> {
        if self.name.starts_with("PE") {
            dependency_fingerprint_records(true, self.dependencies(bytes)?, self.delay_dependencies(bytes)?)
        } else {
            dependency_fingerprint_records(false, self.needed_libraries(bytes)?, &[])
        }
    }

    pub fn delay_imports(&self, bytes: &[u8]) -> Result<&[ImportInfo], String> {
        if !self.name.starts_with("PE") {
            return Err("PE delay imports require a PE image".into());
        }
        match self
            .pe_delay_imports
            .get_or_init(|| self.parse_pe_delay_imports(bytes))
        {
            Ok(imports) => Ok(imports),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn certificates(&self, bytes: &[u8]) -> Result<&[CertificateInfo], String> {
        if !self.name.starts_with("PE") {
            return Err("PE certificates require a PE image".into());
        }
        match self
            .pe_certificates
            .get_or_init(|| self.parse_pe_certificates(bytes))
        {
            Ok(certificates) => Ok(certificates),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_pe_certificates(&self, bytes: &[u8]) -> Result<Vec<CertificateInfo>, String> {
        let (offset, size) = match &self.pe_certificate_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        if size > MAX_CERTIFICATE_DIRECTORY_BYTES {
            return Err(format!(
                "PE certificate table exceeds {MAX_CERTIFICATE_DIRECTORY_BYTES} bytes"
            ));
        }
        let start = usize::try_from(offset).map_err(|_| "PE certificate offset out of range")?;
        let size = usize::try_from(size).map_err(|_| "PE certificate size out of range")?;
        if start % 8 != 0 {
            return Err("PE certificate table is not 8-byte aligned".into());
        }
        if offset < self.declared_file_end {
            return Err("PE certificate table overlaps headers or sections".into());
        }
        let end = start
            .checked_add(size)
            .ok_or("PE certificate table range overflow")?;
        if end > bytes.len() {
            return Err("PE certificate table outside captured Source".into());
        }
        let mut entries = Vec::new();
        let mut current = start;
        while current < end {
            if entries.len() >= MAX_CERTIFICATES {
                return Err(format!("PE certificate count exceeds {MAX_CERTIFICATES}"));
            }
            if end - current < 8 {
                return Err("truncated PE certificate entry".into());
            }
            let length = usize::try_from(number(bytes, current, 4, false)?)
                .map_err(|_| "PE certificate length out of range")?;
            if length < 8 {
                return Err("PE certificate entry is shorter than its header".into());
            }
            let aligned = length
                .checked_add(7)
                .ok_or("PE certificate length overflow")?
                & !7;
            let next = current
                .checked_add(aligned)
                .ok_or("PE certificate table range overflow")?;
            if next > end {
                return Err("PE certificate entries exceed directory size".into());
            }
            entries.push(CertificateInfo {
                offset: current + 8,
                size: length - 8,
                revision: number(bytes, current + 4, 2, false)? as u16,
                kind: number(bytes, current + 6, 2, false)? as u16,
            });
            current = next;
        }
        Ok(entries)
    }

    pub fn debug_entries(&self, bytes: &[u8]) -> Result<&[DebugInfo], String> {
        if !self.name.starts_with("PE") {
            return Err("PE debug entries require a PE image".into());
        }
        match self
            .pe_debug_entries
            .get_or_init(|| self.parse_pe_debug_entries(bytes))
        {
            Ok(entries) => Ok(entries),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_pe_debug_entries(&self, bytes: &[u8]) -> Result<Vec<DebugInfo>, String> {
        let (rva, size) = match &self.pe_debug_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        if size > MAX_DEBUG_DIRECTORY_BYTES {
            return Err("PE debug directory exceeds 16 MiB".into());
        }
        let size = usize::try_from(size).map_err(|_| "PE debug directory size out of range")?;
        if !size.is_multiple_of(28) {
            return Err("PE debug directory has a partial entry".into());
        }
        if size / 28 > MAX_DEBUG_ENTRIES {
            return Err("PE debug directory exceeds 4096 entries".into());
        }
        let (start, _) = self.pe_rva_range(bytes.len(), rva, size)?;
        let mut entries = Vec::with_capacity(size / 28);
        for index in 0..size / 28 {
            let at = start + index * 28;
            let timestamp = number(bytes, at + 4, 4, false)? as u32;
            let kind = number(bytes, at + 12, 4, false)? as u32;
            let data_size = number(bytes, at + 16, 4, false)? as usize;
            if data_size > MAX_DEBUG_DATA_BYTES {
                return Err("PE debug data exceeds 16 MiB".into());
            }
            let data_rva = number(bytes, at + 20, 4, false)?;
            let file_pointer = number(bytes, at + 24, 4, false)?;
            let offset = if data_size == 0 {
                0
            } else if file_pointer != 0 {
                let offset = usize::try_from(file_pointer)
                    .map_err(|_| "PE debug data offset out of range")?;
                span(bytes, offset, data_size)
                    .map_err(|_| "PE debug data outside captured Source")?;
                offset
            } else if data_rva != 0 {
                self.pe_rva_range(bytes.len(), data_rva, data_size)?.0
            } else {
                return Err("PE debug entry has no data address".into());
            };
            let mut pdb_path = None;
            let mut pdb_guid = None;
            let mut pdb_age = None;
            if kind == 2 && data_size >= 4 && &bytes[offset..offset + 4] == b"RSDS" {
                if data_size < 25 {
                    return Err("truncated PE CodeView RSDS data".into());
                }
                let guid = &bytes[offset + 4..offset + 20];
                let path_data = &bytes[offset + 24..offset + data_size];
                let limit = path_data.len().min(MAX_PDB_PATH_BYTES + 1);
                let path_end = path_data[..limit]
                    .iter()
                    .position(|byte| *byte == 0)
                    .ok_or(if path_data.len() > MAX_PDB_PATH_BYTES {
                        "PE PDB path exceeds 4096 bytes"
                    } else {
                        "unterminated PE PDB path"
                    })?;
                if path_end == 0 {
                    return Err("empty PE PDB path".into());
                }
                if path_end > MAX_PDB_PATH_BYTES {
                    return Err("PE PDB path exceeds 4096 bytes".into());
                }
                pdb_guid = Some(format!(
                    "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    number(guid, 0, 4, false)?,
                    number(guid, 4, 2, false)?,
                    number(guid, 6, 2, false)?,
                    guid[8],
                    guid[9],
                    guid[10],
                    guid[11],
                    guid[12],
                    guid[13],
                    guid[14],
                    guid[15]
                ));
                pdb_age = Some(number(bytes, offset + 20, 4, false)? as u32);
                pdb_path = Some(section_name(&path_data[..path_end]));
            }
            entries.push(DebugInfo {
                offset,
                size: data_size,
                timestamp,
                kind,
                pdb_path,
                pdb_guid,
                pdb_age,
            });
        }
        Ok(entries)
    }

    pub fn delay_dependencies(&self, bytes: &[u8]) -> Result<&[String], String> {
        if !self.name.starts_with("PE") {
            return Err("PE delay dependencies require a PE image".into());
        }
        match self.pe_delay_dependencies.get_or_init(|| {
            self.pe_delay_import_descriptors(bytes).map(|descriptors| {
                descriptors
                    .into_iter()
                    .map(|(_, _, name, _)| name)
                    .collect()
            })
        }) {
            Ok(names) => Ok(names),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn exports(&self, bytes: &[u8]) -> Result<&[ExportInfo], String> {
        if !self.name.starts_with("PE") {
            return Err("PE exports require a PE image".into());
        }
        match self.pe_exports.get_or_init(|| self.parse_pe_exports(bytes)) {
            Ok(exports) => Ok(exports),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn export_view_range(
        &self,
        bytes: &[u8],
        index: usize,
        count: usize,
    ) -> Result<(usize, usize, u64), String> {
        let export = self
            .exports(bytes)?
            .get(index)
            .ok_or("export index out of range")?;
        if export.kind != "rva" {
            return Err("forwarded export has no direct address".into());
        }
        let (start, end) = self.pe_rva_range(bytes.len(), export.rva, count)?;
        Ok((start, end, export.rva))
    }

    pub fn relocations(&self, bytes: &[u8]) -> Result<&[RelocationInfo], String> {
        let parsed = if self.name.starts_with("PE") {
            self.pe_relocations
                .get_or_init(|| self.parse_pe_relocations(bytes))
        } else {
            self.elf_relocations
                .get_or_init(|| self.parse_elf_relocations(bytes))
        };
        match parsed {
            Ok(relocations) => Ok(relocations),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_pe_relocations(&self, bytes: &[u8]) -> Result<Vec<RelocationInfo>, String> {
        let (directory_rva, directory_size) = match &self.pe_relocation_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        if directory_size > MAX_RELOCATION_DIRECTORY_BYTES {
            return Err("PE base relocation directory exceeds 16 MiB".into());
        }
        let end = directory_rva
            .checked_add(directory_size)
            .ok_or("PE base relocation directory overflow")?;
        if end > u64::from(u32::MAX) + 1 {
            return Err("PE base relocation directory outside RVA space".into());
        }
        let mut cursor = directory_rva;
        let mut blocks = 0_usize;
        let mut slots = 0_usize;
        let mut relocations = Vec::new();
        while cursor < end {
            if blocks == MAX_RELOCATION_BLOCKS {
                return Err("PE base relocation block limit exceeded".into());
            }
            if end - cursor < 8 {
                return Err("truncated PE base relocation block header".into());
            }
            let (header, _) = self.pe_rva_range(bytes.len(), cursor, 8)?;
            let page_rva = number(bytes, header, 4, false)?;
            let block_size = number(bytes, header + 4, 4, false)?;
            if block_size < 8 || block_size % 2 != 0 || block_size > end - cursor {
                return Err("invalid PE base relocation block size".into());
            }
            let body_size = usize::try_from(block_size - 8)
                .map_err(|_| "PE base relocation block outside host address space")?;
            let count = body_size / 2;
            slots = slots
                .checked_add(count)
                .ok_or("PE base relocation slot count overflow")?;
            if slots > MAX_RELOCATION_SLOTS {
                return Err("PE base relocation slot limit exceeded".into());
            }
            let mut index = 0;
            if body_size > 0 {
                let (body, _) = self.pe_rva_range(bytes.len(), cursor + 8, body_size)?;
                while index < count {
                    let entry = number(bytes, body + index * 2, 2, false)? as u16;
                    let kind = (entry >> 12) as u8;
                    let address = page_rva
                        .checked_add(u64::from(entry & 0x0fff))
                        .ok_or("PE base relocation RVA overflow")?;
                    if address > u64::from(u32::MAX) {
                        return Err("PE base relocation RVA outside address space".into());
                    }
                    if kind != 0 {
                        relocations.push(RelocationInfo {
                            address,
                            kind: u32::from(kind),
                            symbol: None,
                            addend: None,
                            relr: false,
                        });
                    }
                    if kind == 4 {
                        if index + 1 >= count {
                            return Err("PE HIGHADJ relocation lacks its pair".into());
                        }
                        index += 1;
                    }
                    index += 1;
                }
            }
            cursor += block_size;
            blocks += 1;
        }
        Ok(relocations)
    }

    fn parse_elf_relocations(&self, bytes: &[u8]) -> Result<Vec<RelocationInfo>, String> {
        let mut tables = self.elf_relocation_sections.clone();
        tables.extend(self.elf_dynamic_relocation_tables(bytes)?);
        tables.retain(|table| table.size > 0);
        tables.sort_by_key(|table| table.file_offset);
        tables.dedup_by(|left, right| {
            left.file_offset == right.file_offset
                && left.size == right.size
                && left.entry_size == right.entry_size
                && left.encoding == right.encoding
        });
        for pair in tables.windows(2) {
            let first_end = pair[0]
                .file_offset
                .checked_add(pair[0].size)
                .ok_or("ELF relocation table range overflow")?;
            if first_end > pair[1].file_offset {
                return Err("overlapping ELF relocation tables".into());
            }
        }
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let big = self.byte_order == "big-endian";
        let mut total_bytes = 0_usize;
        let mut total_entries = 0_usize;
        let mut relocations = Vec::new();
        for table in tables {
            let expected = if table.encoding == RelocationEncoding::Relr {
                width
            } else {
                width
                    * if table.encoding == RelocationEncoding::Rela {
                        3
                    } else {
                        2
                    }
            };
            if table.entry_size != expected || table.size % expected != 0 {
                return Err("invalid ELF relocation entry size".into());
            }
            total_bytes = total_bytes
                .checked_add(table.size)
                .ok_or("ELF relocation bytes overflow")?;
            total_entries = total_entries
                .checked_add(table.size / expected)
                .ok_or("ELF relocation count overflow")?;
            if total_bytes as u64 > MAX_RELOCATION_DIRECTORY_BYTES
                || total_entries > MAX_RELOCATION_SLOTS
            {
                return Err("ELF relocation limit exceeded".into());
            }
            span(bytes, table.file_offset, table.size)?;
            if table.encoding == RelocationEncoding::Relr {
                if !matches!(self.elf_file_type, 2 | 3) {
                    return Err("ELF RELR requires ET_EXEC or ET_DYN".into());
                }
                let mut next = None;
                for index in 0..table.size / width {
                    let entry = number(bytes, table.file_offset + index * width, width, big)?;
                    if entry & 1 == 0 {
                        if entry % width as u64 != 0 {
                            return Err("unaligned ELF RELR address".into());
                        }
                        next = Some(
                            entry
                                .checked_add(width as u64)
                                .ok_or("ELF RELR address overflow")?,
                        );
                        relocations.push(RelocationInfo {
                            address: entry,
                            kind: 0,
                            symbol: None,
                            addend: None,
                            relr: true,
                        });
                    } else {
                        let base = next.ok_or("ELF RELR bitmap without address")?;
                        for bit in 1..width * 8 {
                            if entry & (1_u64 << bit) != 0 {
                                let address = base
                                    .checked_add(((bit - 1) * width) as u64)
                                    .ok_or("ELF RELR address overflow")?;
                                if width == 4 && address > u32::MAX as u64 {
                                    return Err("ELF RELR address outside ELF32 space".into());
                                }
                                relocations.push(RelocationInfo {
                                    address,
                                    kind: 0,
                                    symbol: None,
                                    addend: None,
                                    relr: true,
                                });
                            }
                        }
                        next = Some(
                            base.checked_add(((width * 8 - 1) * width) as u64)
                                .ok_or("ELF RELR address overflow")?,
                        );
                    }
                    if relocations.len() > MAX_RELOCATION_SLOTS {
                        return Err("ELF relocation limit exceeded".into());
                    }
                }
                continue;
            }
            for index in 0..table.size / expected {
                let offset = table.file_offset + index * expected;
                let address = number(bytes, offset, width, big)?;
                let info = number(bytes, offset + width, width, big)?;
                let (kind, symbol) = if width == 4 {
                    ((info & 0xff) as u32, (info >> 8) as u32)
                } else {
                    (info as u32, (info >> 32) as u32)
                };
                let addend = if table.encoding == RelocationEncoding::Rela {
                    let raw = number(bytes, offset + 2 * width, width, big)?;
                    Some(if width == 4 {
                        (raw as u32 as i32) as i64
                    } else {
                        raw as i64
                    })
                } else {
                    None
                };
                if kind != 0 {
                    relocations.push(RelocationInfo {
                        address,
                        kind,
                        symbol: Some(symbol),
                        addend,
                        relr: false,
                    });
                }
            }
        }
        Ok(relocations)
    }

    fn elf_dynamic_relocation_tables(&self, bytes: &[u8]) -> Result<Vec<RelocationTable>, String> {
        let (dynamic_offset, dynamic_size) = match self.elf_dynamic {
            Some(dynamic) => dynamic,
            None => return Ok(Vec::new()),
        };
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let big = self.byte_order == "big-endian";
        let size = usize::try_from(dynamic_size)
            .map_err(|_| "ELF dynamic table outside host address space")?;
        if size == 0 || dynamic_size > MAX_DYNAMIC_BYTES as u64 || size % (2 * width) != 0 {
            return Err("invalid ELF dynamic table size".into());
        }
        span(bytes, dynamic_offset, size)?;
        let mut tags = BTreeMap::new();
        let mut terminated = false;
        for index in 0..size / (2 * width) {
            let offset = dynamic_offset + index * 2 * width;
            let tag = number(bytes, offset, width, big)?;
            if tag == 0 {
                terminated = true;
                break;
            }
            if matches!(tag, 2 | 7 | 8 | 9 | 17 | 18 | 19 | 20 | 23 | 35 | 36 | 37) {
                let value = number(bytes, offset + width, width, big)?;
                if tags.insert(tag, value).is_some() {
                    return Err("duplicate ELF relocation dynamic tag".into());
                }
            }
        }
        if !terminated {
            return Err("ELF dynamic table has no DT_NULL terminator".into());
        }
        let mut tables = Vec::new();
        for (address_tag, size_tag, entry_tag, encoding) in [
            (7, 8, 9, RelocationEncoding::Rela),
            (17, 18, 19, RelocationEncoding::Rel),
        ] {
            let (Some(address), Some(table_size), Some(entry_size)) = (
                tags.get(&address_tag),
                tags.get(&size_tag),
                tags.get(&entry_tag),
            ) else {
                if [address_tag, size_tag, entry_tag]
                    .iter()
                    .any(|tag| tags.contains_key(tag))
                {
                    return Err("incomplete ELF dynamic relocation table".into());
                }
                continue;
            };
            self.push_dynamic_relocation_table(
                bytes.len(),
                *address,
                *table_size,
                *entry_size,
                encoding,
                &mut tables,
            )?;
        }
        let plt_tags = [23, 2, 20];
        if plt_tags.iter().any(|tag| tags.contains_key(tag)) {
            let address = *tags.get(&23).ok_or("incomplete ELF PLT relocation table")?;
            let size = *tags.get(&2).ok_or("incomplete ELF PLT relocation table")?;
            let kind = *tags.get(&20).ok_or("incomplete ELF PLT relocation table")?;
            let encoding = match kind {
                7 => RelocationEncoding::Rela,
                17 => RelocationEncoding::Rel,
                _ => return Err("invalid ELF DT_PLTREL type".into()),
            };
            self.push_dynamic_relocation_table(
                bytes.len(),
                address,
                size,
                (width
                    * if encoding == RelocationEncoding::Rela {
                        3
                    } else {
                        2
                    }) as u64,
                encoding,
                &mut tables,
            )?;
        }
        let relr_tags = [36, 35, 37];
        if relr_tags.iter().any(|tag| tags.contains_key(tag)) {
            let address = *tags.get(&36).ok_or("incomplete ELF RELR dynamic table")?;
            let size = *tags.get(&35).ok_or("incomplete ELF RELR dynamic table")?;
            let entry = *tags.get(&37).ok_or("incomplete ELF RELR dynamic table")?;
            self.push_dynamic_relocation_table(
                bytes.len(),
                address,
                size,
                entry,
                RelocationEncoding::Relr,
                &mut tables,
            )?;
        }
        Ok(tables)
    }

    fn push_dynamic_relocation_table(
        &self,
        captured_len: usize,
        address: u64,
        size: u64,
        entry_size: u64,
        encoding: RelocationEncoding,
        tables: &mut Vec<RelocationTable>,
    ) -> Result<(), String> {
        if size == 0 {
            return Ok(());
        }
        if size > MAX_RELOCATION_DIRECTORY_BYTES {
            return Err("ELF relocation table exceeds 16 MiB".into());
        }
        let size = usize::try_from(size).map_err(|_| "ELF relocation size out of range")?;
        let entry_size =
            usize::try_from(entry_size).map_err(|_| "ELF relocation entry size out of range")?;
        let (file_offset, _) = self.elf_va_range(captured_len, address, size)?;
        tables.push(RelocationTable {
            file_offset,
            size,
            entry_size,
            encoding,
        });
        Ok(())
    }

    pub fn needed_libraries(&self, bytes: &[u8]) -> Result<&[String], String> {
        if !self.name.starts_with("ELF") {
            return Err("ELF needed libraries require an ELF image".into());
        }
        match self.elf_needed.get_or_init(|| self.parse_elf_needed(bytes)) {
            Ok(names) => Ok(names),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn dynamic_symbols(&self, bytes: &[u8]) -> Result<&[DynamicSymbol], String> {
        if !self.name.starts_with("ELF") {
            return Err("ELF dynamic symbols require an ELF image".into());
        }
        match self
            .elf_symbols
            .get_or_init(|| self.parse_elf_symbols(bytes, false))
        {
            Ok(symbols) => Ok(symbols),
            Err(error) => Err(error.clone()),
        }
    }

    pub fn static_symbols(&self, bytes: &[u8]) -> Result<&[DynamicSymbol], String> {
        if !self.name.starts_with("ELF") {
            return Err("ELF static symbols require an ELF image".into());
        }
        match self
            .elf_static_symbols
            .get_or_init(|| self.parse_elf_symbols(bytes, true))
        {
            Ok(symbols) => Ok(symbols),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_elf_symbols(
        &self,
        bytes: &[u8],
        static_table: bool,
    ) -> Result<Vec<DynamicSymbol>, String> {
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let entry_size = if width == 4 { 16 } else { 24 };
        let big = self.byte_order == "big-endian";
        let label = if static_table { "static" } else { "dynamic" };
        let sections = if static_table {
            &self.elf_symtab_sections
        } else {
            &self.elf_dynsym_sections
        };
        let table = match sections.as_slice() {
            [] if static_table => None,
            [] => self.elf_dynamic_symbol_table(bytes)?,
            [(section_index, string_index, actual_entry_size)] => {
                if *actual_entry_size != entry_size {
                    return Err(format!("invalid ELF {label} symbol entry size"));
                }
                if *string_index == 0 || self.elf_section_types.get(*string_index) != Some(&3) {
                    return Err(format!("ELF {label} symbols need a linked SHT_STRTAB"));
                }
                let symbols = &self.section_info[*section_index];
                let strings = &self.section_info[*string_index];
                if symbols.flags & 0x800 != 0 || strings.flags & 0x800 != 0 {
                    return Err(format!(
                        "compressed ELF {label} symbol tables are unsupported"
                    ));
                }
                if !symbols.file_size.is_multiple_of(entry_size) {
                    return Err(format!("ELF {label} symbol table has a partial entry"));
                }
                Some((
                    symbols.file_offset,
                    symbols.file_size / entry_size,
                    strings.file_offset,
                    strings.file_size,
                ))
            }
            _ => return Err(format!("multiple ELF {label} symbol sections")),
        };
        let Some((symbol_start, count, string_start, string_size)) = table else {
            return Ok(Vec::new());
        };
        if count > MAX_DYNAMIC_SYMBOLS {
            return Err(format!("ELF {label} symbols exceed {MAX_DYNAMIC_SYMBOLS}"));
        }
        if string_size > MAX_DYNAMIC_STRING_BYTES {
            return Err("ELF dynamic string table exceeds 16 MiB".into());
        }
        span(bytes, symbol_start, count * entry_size)?;
        let strings = span(bytes, string_start, string_size)?;
        let mut symbols = Vec::with_capacity(count);
        let mut name_bytes_total = 0_usize;
        for index in 0..count {
            let base = symbol_start + index * entry_size;
            let name_offset = number(bytes, base, 4, big)? as usize;
            let (info, other, section_index, address, size) = if width == 4 {
                (
                    bytes[base + 12],
                    bytes[base + 13],
                    number(bytes, base + 14, 2, big)? as u16,
                    number(bytes, base + 4, 4, big)?,
                    number(bytes, base + 8, 4, big)?,
                )
            } else {
                (
                    bytes[base + 4],
                    bytes[base + 5],
                    number(bytes, base + 6, 2, big)? as u16,
                    number(bytes, base + 8, 8, big)?,
                    number(bytes, base + 16, 8, big)?,
                )
            };
            let name = if name_offset == 0 {
                String::new()
            } else {
                let tail = strings
                    .get(name_offset..)
                    .ok_or_else(|| format!("ELF {label} symbol name offset out of range"))?;
                let end = tail
                    .iter()
                    .take(MAX_DYNAMIC_SYMBOL_NAME_BYTES + 1)
                    .position(|byte| *byte == 0)
                    .ok_or_else(|| format!("unterminated or oversized ELF {label} symbol name"))?;
                if end == 0 || end > MAX_DYNAMIC_SYMBOL_NAME_BYTES {
                    return Err(format!("empty or oversized ELF {label} symbol name"));
                }
                name_bytes_total = name_bytes_total
                    .checked_add(end)
                    .ok_or_else(|| format!("ELF {label} symbol names exceed size limit"))?;
                if name_bytes_total > MAX_DYNAMIC_SYMBOL_NAMES_TOTAL_BYTES {
                    return Err(format!("ELF {label} symbol names exceed 16 MiB"));
                }
                section_name(&tail[..end])
            };
            symbols.push(DynamicSymbol {
                name,
                address,
                size,
                binding: info >> 4,
                symbol_type: info & 0x0f,
                visibility: other & 0x03,
                section_index,
            });
        }
        Ok(symbols)
    }

    fn elf_dynamic_symbol_table(
        &self,
        bytes: &[u8],
    ) -> Result<Option<(usize, usize, usize, usize)>, String> {
        let Some((dynamic_offset, dynamic_size)) = self.elf_dynamic else {
            return Ok(None);
        };
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let big = self.byte_order == "big-endian";
        let entry_size = width * 2;
        let dynamic_size = usize::try_from(dynamic_size)
            .map_err(|_| "ELF dynamic table outside host address space")?;
        if dynamic_size == 0 || dynamic_size > MAX_DYNAMIC_BYTES || dynamic_size % entry_size != 0 {
            return Err("invalid ELF dynamic table size".into());
        }
        span(bytes, dynamic_offset, dynamic_size)?;
        let mut symtab = None;
        let mut syment = None;
        let mut strtab = None;
        let mut strsz = None;
        let mut sysv_hash = None;
        let mut gnu_hash = None;
        let mut terminated = false;
        for index in 0..dynamic_size / entry_size {
            let offset = dynamic_offset + index * entry_size;
            let tag = number(bytes, offset, width, big)?;
            let value = number(bytes, offset + width, width, big)?;
            if tag == 0 {
                terminated = true;
                break;
            }
            let slot = match tag {
                4 => &mut sysv_hash,
                5 => &mut strtab,
                6 => &mut symtab,
                10 => &mut strsz,
                11 => &mut syment,
                0x6fff_fef5 => &mut gnu_hash,
                _ => continue,
            };
            if slot.replace(value).is_some() {
                return Err(format!("duplicate ELF dynamic tag 0x{tag:x}"));
            }
        }
        if !terminated {
            return Err("ELF dynamic table has no DT_NULL terminator".into());
        }
        let Some(symtab) = symtab else {
            return Ok(None);
        };
        let symbol_entry_size = if width == 4 { 16 } else { 24 };
        if syment != Some(symbol_entry_size as u64) {
            return Err("invalid ELF DT_SYMENT".into());
        }
        let string_va = strtab.ok_or("ELF dynamic symbols lack DT_STRTAB")?;
        let string_size = usize::try_from(strsz.ok_or("ELF dynamic symbols lack DT_STRSZ")?)
            .map_err(|_| "ELF dynamic string table outside host address space")?;
        if string_size > MAX_DYNAMIC_STRING_BYTES {
            return Err("ELF dynamic string table exceeds 16 MiB".into());
        }
        let count = if let Some(hash_va) = sysv_hash {
            self.elf_sysv_hash_count(bytes, hash_va)?
        } else if let Some(hash_va) = gnu_hash {
            self.elf_gnu_hash_count(bytes, hash_va)?
        } else {
            return Err("ELF dynamic symbol count needs DT_HASH or DT_GNU_HASH".into());
        };
        if count > MAX_DYNAMIC_SYMBOLS {
            return Err(format!("ELF dynamic symbols exceed {MAX_DYNAMIC_SYMBOLS}"));
        }
        let symbol_start = if count == 0 {
            0
        } else {
            self.elf_va_range(bytes.len(), symtab, count * symbol_entry_size)?
                .0
        };
        let string_start = if string_size == 0 {
            0
        } else {
            self.elf_va_range(bytes.len(), string_va, string_size)?.0
        };
        Ok(Some((symbol_start, count, string_start, string_size)))
    }

    fn elf_sysv_hash_count(&self, bytes: &[u8], hash_va: u64) -> Result<usize, String> {
        let (start, _) = self.elf_va_range(bytes.len(), hash_va, 8)?;
        let big = self.byte_order == "big-endian";
        let buckets = usize::try_from(number(bytes, start, 4, big)?)
            .map_err(|_| "ELF hash bucket count out of range")?;
        let chains = usize::try_from(number(bytes, start + 4, 4, big)?)
            .map_err(|_| "ELF hash chain count out of range")?;
        if buckets > MAX_HASH_WORDS || chains > MAX_DYNAMIC_SYMBOLS {
            return Err("ELF hash table exceeds symbol limits".into());
        }
        let bytes_needed = (2 + buckets + chains) * 4;
        self.elf_va_range(bytes.len(), hash_va, bytes_needed)?;
        Ok(chains)
    }

    fn elf_gnu_hash_count(&self, bytes: &[u8], hash_va: u64) -> Result<usize, String> {
        let (start, _) = self.elf_va_range(bytes.len(), hash_va, 16)?;
        let big = self.byte_order == "big-endian";
        let buckets = usize::try_from(number(bytes, start, 4, big)?)
            .map_err(|_| "ELF GNU hash bucket count out of range")?;
        let first_symbol = usize::try_from(number(bytes, start + 4, 4, big)?)
            .map_err(|_| "ELF GNU hash first symbol out of range")?;
        let bloom_words = usize::try_from(number(bytes, start + 8, 4, big)?)
            .map_err(|_| "ELF GNU hash bloom count out of range")?;
        if buckets == 0
            || bloom_words == 0
            || buckets > MAX_HASH_WORDS
            || bloom_words > MAX_HASH_WORDS
            || first_symbol > MAX_DYNAMIC_SYMBOLS
        {
            return Err("ELF GNU hash table exceeds symbol limits".into());
        }
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let bucket_va = hash_va
            .checked_add(16 + (bloom_words * width) as u64)
            .ok_or("ELF GNU hash address overflow")?;
        let (bucket_start, _) = self.elf_va_range(bytes.len(), bucket_va, buckets * 4)?;
        let mut last_bucket = 0_usize;
        for index in 0..buckets {
            let symbol = usize::try_from(number(bytes, bucket_start + index * 4, 4, big)?)
                .map_err(|_| "ELF GNU hash bucket out of range")?;
            if symbol != 0 && (symbol < first_symbol || symbol >= MAX_DYNAMIC_SYMBOLS) {
                return Err("ELF GNU hash bucket refers outside dynamic symbols".into());
            }
            if symbol != 0 && symbol < last_bucket {
                return Err("ELF GNU hash buckets are out of order".into());
            }
            last_bucket = last_bucket.max(symbol);
        }
        if last_bucket == 0 {
            return Ok(first_symbol);
        }
        let chain_va = bucket_va
            .checked_add((buckets * 4 + (last_bucket - first_symbol) * 4) as u64)
            .ok_or("ELF GNU hash address overflow")?;
        let (chain_start, _) = self.elf_va_range(bytes.len(), chain_va, 4)?;
        for symbol in last_bucket..MAX_DYNAMIC_SYMBOLS {
            let offset = chain_start
                .checked_add((symbol - last_bucket) * 4)
                .ok_or("ELF GNU hash chain offset overflow")?;
            let chain = number(bytes, offset, 4, big)?;
            if chain & 1 != 0 {
                let used = (symbol - last_bucket + 1) * 4;
                self.elf_va_range(bytes.len(), chain_va, used)?;
                return Ok(symbol + 1);
            }
        }
        Err("ELF GNU hash chain has no terminator within symbol limit".into())
    }

    pub fn dependencies(&self, bytes: &[u8]) -> Result<&[String], String> {
        if self.name.starts_with("ELF") {
            return self.needed_libraries(bytes);
        }
        match self.pe_dependencies.get_or_init(|| {
            self.pe_import_descriptors(bytes)
                .map(|descriptors| descriptors.into_iter().map(|(_, _, name)| name).collect())
        }) {
            Ok(names) => Ok(names),
            Err(error) => Err(error.clone()),
        }
    }

    fn parse_elf_needed(&self, bytes: &[u8]) -> Result<Vec<String>, String> {
        let (dynamic_offset, dynamic_size) = match self.elf_dynamic {
            Some(table) => table,
            None => return Ok(Vec::new()),
        };
        let width = if self.name == "ELF32" { 4 } else { 8 };
        let big = self.byte_order == "big-endian";
        let entry_size = width * 2;
        let dynamic_size = usize::try_from(dynamic_size)
            .map_err(|_| "ELF dynamic table outside host address space")?;
        if dynamic_size == 0 || dynamic_size > MAX_DYNAMIC_BYTES || dynamic_size % entry_size != 0 {
            return Err("invalid ELF dynamic table size".into());
        }
        span(bytes, dynamic_offset, dynamic_size)?;
        let mut string_va = None;
        let mut string_size = None;
        let mut needed_offsets = Vec::new();
        let mut terminated = false;
        for index in 0..dynamic_size / entry_size {
            let offset = dynamic_offset + index * entry_size;
            let tag = number(bytes, offset, width, big)?;
            let value = number(bytes, offset + width, width, big)?;
            match tag {
                0 => {
                    terminated = true;
                    break;
                }
                1 => {
                    if needed_offsets.len() >= MAX_NEEDED_LIBRARIES {
                        return Err(format!(
                            "ELF needed libraries exceed {MAX_NEEDED_LIBRARIES}"
                        ));
                    }
                    needed_offsets.push(value);
                }
                5 => match string_va {
                    None => string_va = Some(value),
                    Some(_) => return Err("duplicate ELF DT_STRTAB".into()),
                },
                10 => match string_size {
                    None => string_size = Some(value),
                    Some(_) => return Err("duplicate ELF DT_STRSZ".into()),
                },
                _ => {}
            }
        }
        if !terminated {
            return Err("ELF dynamic table has no DT_NULL terminator".into());
        }
        if needed_offsets.is_empty() {
            return Ok(Vec::new());
        }
        let string_va = string_va.ok_or("ELF needed libraries lack DT_STRTAB")?;
        let string_size = string_size.ok_or("ELF needed libraries lack DT_STRSZ")?;
        let string_size = usize::try_from(string_size)
            .map_err(|_| "ELF dynamic string table outside host address space")?;
        if string_size == 0 || string_size > MAX_DYNAMIC_STRING_BYTES {
            return Err("invalid ELF dynamic string table size".into());
        }
        let (string_start, string_end) = self.elf_va_range(bytes.len(), string_va, string_size)?;
        let string_table = &bytes[string_start..string_end];
        let mut names = Vec::with_capacity(needed_offsets.len());
        for offset in needed_offsets {
            let offset =
                usize::try_from(offset).map_err(|_| "ELF needed name offset out of range")?;
            let tail = string_table
                .get(offset..)
                .ok_or("ELF needed name offset out of range")?;
            let end = tail
                .iter()
                .take(MAX_NEEDED_NAME_BYTES + 1)
                .position(|byte| *byte == 0)
                .ok_or("unterminated or oversized ELF needed name")?;
            if end == 0 || end > MAX_NEEDED_NAME_BYTES {
                return Err("empty or oversized ELF needed name".into());
            }
            names.push(section_name(&tail[..end]));
        }
        Ok(names)
    }

    fn parse_pe_exports(&self, bytes: &[u8]) -> Result<Vec<ExportInfo>, String> {
        let (directory_rva, directory_size) = match &self.pe_export_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        if directory_size < 40 {
            return Err("PE export directory is shorter than its header".into());
        }
        let directory_end = directory_rva
            .checked_add(directory_size)
            .ok_or("PE export directory RVA overflow")?;
        if directory_end > u64::from(u32::MAX) + 1 {
            return Err("PE export directory outside PE address space".into());
        }
        let (header, _) = self.pe_rva_range(bytes.len(), directory_rva, 40)?;
        let base = number(bytes, header + 16, 4, false)?;
        let address_count = number(bytes, header + 20, 4, false)? as usize;
        let name_count = number(bytes, header + 24, 4, false)? as usize;
        if address_count > MAX_EXPORT_ADDRESSES || name_count > MAX_EXPORT_NAMES {
            return Err("PE export table exceeds symbol limits".into());
        }
        if name_count > 0 && address_count == 0 {
            return Err("PE export names have no address table".into());
        }
        let address_rva = number(bytes, header + 28, 4, false)?;
        let name_rva = number(bytes, header + 32, 4, false)?;
        let ordinal_rva = number(bytes, header + 36, 4, false)?;
        let mut names = vec![Vec::<String>::new(); address_count];
        let address_table = if address_count == 0 {
            None
        } else {
            Some(
                self.pe_rva_range(bytes.len(), address_rva, address_count * 4)?
                    .0,
            )
        };
        if name_count > 0 {
            let (name_table, _) = self.pe_rva_range(bytes.len(), name_rva, name_count * 4)?;
            let (ordinal_table, _) = self.pe_rva_range(bytes.len(), ordinal_rva, name_count * 2)?;
            for index in 0..name_count {
                let name_address = number(bytes, name_table + index * 4, 4, false)?;
                let ordinal_index = number(bytes, ordinal_table + index * 2, 2, false)? as usize;
                let names_for_ordinal = names
                    .get_mut(ordinal_index)
                    .ok_or("PE export name ordinal index out of range")?;
                names_for_ordinal.push(self.pe_text(bytes, name_address, MAX_EXPORT_TEXT_BYTES)?);
            }
        }
        let mut exports = Vec::with_capacity(address_count.max(name_count));
        if let Some(address_table) = address_table {
            for (index, names_for_ordinal) in names.into_iter().enumerate() {
                let target_rva = number(bytes, address_table + index * 4, 4, false)?;
                if target_rva == 0 {
                    if !names_for_ordinal.is_empty() {
                        return Err("PE export name points to an empty address".into());
                    }
                    continue;
                }
                let ordinal = base
                    .checked_add(index as u64)
                    .ok_or("PE export ordinal overflow")?;
                if ordinal > u64::from(u32::MAX) {
                    return Err("PE export ordinal outside u32 range".into());
                }
                let (target, kind) = if (directory_rva..directory_end).contains(&target_rva) {
                    let available = usize::try_from(directory_end - target_rva)
                        .unwrap_or(usize::MAX)
                        .min(MAX_EXPORT_TEXT_BYTES);
                    (self.pe_text(bytes, target_rva, available)?, "forwarder")
                } else {
                    (format!("0x{target_rva:x}"), "rva")
                };
                if names_for_ordinal.is_empty() {
                    exports.push(ExportInfo {
                        name: format!("#{ordinal}"),
                        named: false,
                        ordinal,
                        rva: target_rva,
                        target,
                        kind,
                    });
                } else {
                    for name in names_for_ordinal {
                        exports.push(ExportInfo {
                            name,
                            named: true,
                            ordinal,
                            rva: target_rva,
                            target: target.clone(),
                            kind,
                        });
                    }
                }
            }
        }
        Ok(exports)
    }

    fn pe_import_descriptors(&self, bytes: &[u8]) -> Result<Vec<(u64, u64, String)>, String> {
        let (directory_rva, directory_size) = match &self.pe_import_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        let directory_size = usize::try_from(directory_size)
            .map_err(|_| "PE import directory outside host address space")?;
        let mut descriptors = Vec::new();
        for descriptor_index in 0..=MAX_IMPORT_DESCRIPTORS {
            let relative = descriptor_index
                .checked_mul(20)
                .ok_or("PE import descriptor offset overflow")?;
            if relative + 20 > directory_size {
                return Err("PE import directory has no null descriptor".into());
            }
            let rva = directory_rva
                .checked_add(relative as u64)
                .ok_or("PE import descriptor RVA overflow")?;
            let (offset, _) = self.pe_rva_range(bytes.len(), rva, 20)?;
            let descriptor = &bytes[offset..offset + 20];
            if descriptor.iter().all(|byte| *byte == 0) {
                return Ok(descriptors);
            }
            if descriptor_index == MAX_IMPORT_DESCRIPTORS {
                return Err(format!(
                    "PE import directory exceeds {MAX_IMPORT_DESCRIPTORS} descriptors"
                ));
            }
            let lookup_rva = number(bytes, offset, 4, false)?;
            let library_rva = number(bytes, offset + 12, 4, false)?;
            let iat_rva = number(bytes, offset + 16, 4, false)?;
            if library_rva == 0 || (lookup_rva == 0 && iat_rva == 0) {
                return Err("PE import descriptor lacks a library or lookup table".into());
            }
            let library = self.pe_text(bytes, library_rva, MAX_IMPORT_LIBRARY_BYTES)?;
            let lookup_rva = if lookup_rva == 0 { iat_rva } else { lookup_rva };
            descriptors.push((lookup_rva, iat_rva, library));
        }
        Err(format!(
            "PE import directory exceeds {MAX_IMPORT_DESCRIPTORS} descriptors"
        ))
    }

    fn pe_delay_import_descriptors(
        &self,
        bytes: &[u8],
    ) -> Result<Vec<(u64, u64, String, bool)>, String> {
        let (directory_rva, directory_size) = match &self.pe_delay_import_directory {
            Ok(Some(directory)) => *directory,
            Ok(None) => return Ok(Vec::new()),
            Err(error) => return Err(error.clone()),
        };
        let directory_size = usize::try_from(directory_size)
            .map_err(|_| "PE delay import directory outside host address space")?;
        let mut descriptors = Vec::new();
        for index in 0..=MAX_IMPORT_DESCRIPTORS {
            let relative = index
                .checked_mul(32)
                .ok_or("PE delay import descriptor offset overflow")?;
            if relative + 32 > directory_size {
                return Err("PE delay import directory has no null descriptor".into());
            }
            let rva = directory_rva
                .checked_add(relative as u64)
                .ok_or("PE delay import descriptor RVA overflow")?;
            let (offset, _) = self.pe_rva_range(bytes.len(), rva, 32)?;
            let descriptor = &bytes[offset..offset + 32];
            if descriptor.iter().all(|byte| *byte == 0) {
                return Ok(descriptors);
            }
            if index == MAX_IMPORT_DESCRIPTORS {
                return Err(format!(
                    "PE delay import directory exceeds {MAX_IMPORT_DESCRIPTORS} descriptors"
                ));
            }
            let attributes = number(bytes, offset, 4, false)?;
            if attributes & !1 != 0 {
                return Err("PE delay import descriptor has reserved attribute bits".into());
            }
            let library_address = number(bytes, offset + 4, 4, false)?;
            let iat_address = number(bytes, offset + 12, 4, false)?;
            let lookup_address = number(bytes, offset + 16, 4, false)?;
            if library_address == 0 || lookup_address == 0 {
                return Err("PE delay import descriptor lacks a library or name table".into());
            }
            let va_based = attributes == 0;
            let library_rva = self.pe_delay_rva(library_address, va_based)?;
            let lookup_rva = self.pe_delay_rva(lookup_address, va_based)?;
            let iat_rva = if iat_address == 0 {
                0
            } else {
                self.pe_delay_rva(iat_address, va_based)?
            };
            let library = self.pe_text(bytes, library_rva, MAX_IMPORT_LIBRARY_BYTES)?;
            descriptors.push((lookup_rva, iat_rva, library, va_based));
        }
        Err(format!(
            "PE delay import directory exceeds {MAX_IMPORT_DESCRIPTORS} descriptors"
        ))
    }

    fn parse_pe_imports(&self, bytes: &[u8]) -> Result<Vec<ImportInfo>, String> {
        let descriptors = self
            .pe_import_descriptors(bytes)?
            .into_iter()
            .map(|(lookup_rva, iat_rva, library)| (lookup_rva, iat_rva, library, false))
            .collect();
        self.parse_pe_import_symbols(bytes, descriptors)
    }

    fn parse_pe_delay_imports(&self, bytes: &[u8]) -> Result<Vec<ImportInfo>, String> {
        self.parse_pe_import_symbols(bytes, self.pe_delay_import_descriptors(bytes)?)
    }

    fn parse_pe_import_symbols(
        &self,
        bytes: &[u8],
        descriptors: Vec<(u64, u64, String, bool)>,
    ) -> Result<Vec<ImportInfo>, String> {
        let mut imports = Vec::new();
        for (lookup_rva, iat_rva, library, va_based) in descriptors {
            let ordinal_flag = 1_u64 << (self.pe_thunk_width * 8 - 1);
            for symbol_index in 0..=MAX_IMPORT_SYMBOLS {
                let delta = symbol_index
                    .checked_mul(self.pe_thunk_width)
                    .ok_or("PE import lookup offset overflow")?;
                let rva = lookup_rva
                    .checked_add(delta as u64)
                    .ok_or("PE import lookup RVA overflow")?;
                let (offset, _) = self.pe_rva_range(bytes.len(), rva, self.pe_thunk_width)?;
                let raw = number(bytes, offset, self.pe_thunk_width, false)?;
                if raw == 0 {
                    break;
                }
                if imports.len() >= MAX_IMPORT_SYMBOLS {
                    return Err(format!("PE imports exceed {MAX_IMPORT_SYMBOLS} symbols"));
                }
                let (symbol, kind) = if raw & ordinal_flag != 0 {
                    if raw & !(ordinal_flag | 0xffff) != 0 {
                        return Err("PE import ordinal has reserved bits set".into());
                    }
                    (format!("#{}", raw & 0xffff), "ordinal")
                } else {
                    let name_rva = self.pe_delay_rva(raw, va_based)?;
                    let name_rva = u32::try_from(name_rva)
                        .map_err(|_| "PE import name RVA outside PE address space")?;
                    self.pe_rva_range(bytes.len(), u64::from(name_rva), 2)?;
                    let symbol =
                        self.pe_text(bytes, u64::from(name_rva) + 2, MAX_IMPORT_SYMBOL_BYTES)?;
                    (symbol, "name")
                };
                imports.push(ImportInfo {
                    library: library.clone(),
                    symbol,
                    kind,
                    iat_rva: if iat_rva == 0 {
                        None
                    } else {
                        Some(u64::from(
                            u32::try_from(
                                iat_rva
                                    .checked_add(delta as u64)
                                    .ok_or("PE import address table RVA overflow")?,
                            )
                            .map_err(|_| "PE import address table RVA outside PE address space")?,
                        ))
                    },
                });
                if symbol_index == MAX_IMPORT_SYMBOLS {
                    return Err("PE import lookup table has no null entry".into());
                }
            }
        }
        Ok(imports)
    }

    fn pe_delay_rva(&self, address: u64, va_based: bool) -> Result<u64, String> {
        if va_based {
            let image_base = self
                .pe_image_base_field
                .ok_or("PE image base is unavailable")?
                .value;
            address
                .checked_sub(image_base)
                .ok_or_else(|| "PE delay import VA is below image base".into())
        } else {
            Ok(address)
        }
    }

    fn pe_text(&self, bytes: &[u8], rva: u64, max_len: usize) -> Result<String, String> {
        let (start, _) = self.pe_rva_range(bytes.len(), rva, 1)?;
        let available =
            if let Some(headers_size) = self.pe_headers_size.filter(|size| rva < *size as u64) {
                headers_size as u64 - rva
            } else {
                let section = self.section_info.iter().find(|section| {
                    rva >= section.virtual_address
                        && rva - section.virtual_address < section.file_size as u64
                });
                let section = section.ok_or("PE text has no file-backed bytes")?;
                section.file_size as u64 - (rva - section.virtual_address)
            };
        let limit = usize::try_from(available)
            .unwrap_or(usize::MAX)
            .min(max_len)
            .min(bytes.len() - start);
        let tail = &bytes[start..start + limit];
        let end = tail
            .iter()
            .position(|byte| *byte == 0)
            .ok_or("unterminated PE text")?;
        if end == 0 {
            return Err("empty PE text".into());
        }
        Ok(section_name(&tail[..end]))
    }

    pub fn pe_rva_range(
        &self,
        captured_len: usize,
        rva: u64,
        count: usize,
    ) -> Result<(usize, usize), String> {
        if !self.name.starts_with("PE") {
            return Err("formats.rva requires a PE image".into());
        }
        if count == 0 {
            return Err("RVA view length must be positive".into());
        }
        let count_u64 = u64::try_from(count).map_err(|_| "RVA length outside address space")?;
        let end = rva.checked_add(count_u64).ok_or("RVA range overflow")?;
        if end > u64::from(u32::MAX) + 1 {
            return Err("RVA range outside PE address space".into());
        }
        let mut mapped = None;
        if let Some(headers_size) = self.pe_headers_size {
            if rva < headers_size as u64 {
                if end > headers_size as u64 {
                    return Err("RVA range crosses PE header boundary".into());
                }
                mapped = Some((
                    usize::try_from(rva).map_err(|_| "RVA outside host address space")?,
                    usize::try_from(end).map_err(|_| "RVA outside host address space")?,
                ));
            }
        }
        for section in &self.section_info {
            let start = section.virtual_address;
            let size = section.virtual_size.max(section.file_size as u64);
            let section_end = start.checked_add(size).ok_or("PE section RVA overflow")?;
            if rva < start || rva >= section_end {
                continue;
            }
            if end > section_end {
                return Err("RVA range crosses PE section boundary".into());
            }
            let within = rva - start;
            if within + count_u64 > section.file_size as u64 {
                return Err("RVA range has no file-backed bytes".into());
            }
            let file_start = section
                .file_offset
                .checked_add(usize::try_from(within).map_err(|_| "RVA outside host address space")?)
                .ok_or("PE file offset overflow")?;
            let file_end = file_start
                .checked_add(count)
                .ok_or("PE file range overflow")?;
            if mapped.replace((file_start, file_end)).is_some() {
                return Err("RVA maps to multiple PE regions".into());
            }
        }
        let (file_start, file_end) = mapped.ok_or("RVA is not mapped to PE file bytes")?;
        if file_end > captured_len {
            return Err("RVA data outside captured Source".into());
        }
        Ok((file_start, file_end))
    }

    pub fn pe_resource_directory_range(
        &self,
        captured_len: usize,
    ) -> Result<(usize, usize, u64), String> {
        if !self.name.starts_with("PE") {
            return Err("PE resources require a PE image".into());
        }
        let (field, size) = self
            .pe_resource_directory
            .as_ref()
            .map_err(Clone::clone)?
            .ok_or("PE resource directory is absent")?;
        if size < 16 || size > 16 * 1024 * 1024 {
            return Err("PE resource directory size is outside the 16 B to 16 MiB limit".into());
        }
        let size = usize::try_from(size).map_err(|_| "PE resource directory size overflow")?;
        let (start, end) = self.pe_rva_range(captured_len, field.value, size)?;
        Ok((start, end, field.value))
    }

    pub fn resources(&self, bytes: &[u8]) -> Result<&[ResourceInfo], String> {
        self.pe_resources
            .get_or_init(|| self.parse_pe_resources(bytes))
            .as_ref()
            .map(Vec::as_slice)
            .map_err(Clone::clone)
    }

    pub fn resource_index(
        &self,
        bytes: &[u8],
        kind: &str,
        name: &str,
        language: &str,
    ) -> Result<usize, String> {
        self.resources(bytes)?
            .iter()
            .position(|entry| {
                entry.kind == kind && entry.name == name && entry.language == language
            })
            .ok_or_else(|| "PE resource not found".into())
    }

    fn parse_pe_resources(&self, bytes: &[u8]) -> Result<Vec<ResourceInfo>, String> {
        let (start, end, _) = match &self.pe_resource_directory {
            Ok(None) if self.name.starts_with("PE") => return Ok(Vec::new()),
            _ => self.pe_resource_directory_range(bytes.len())?,
        };
        let root = &bytes[start..end];
        let mut visited = 0;
        let mut resources = Vec::new();
        for (kind, kind_target) in pe_resource_entries(root, 0, &mut visited)? {
            let kind = pe_resource_label(root, kind)?;
            let name_offset = pe_resource_subdirectory(kind_target)?;
            for (name, name_target) in pe_resource_entries(root, name_offset, &mut visited)? {
                let name = pe_resource_label(root, name)?;
                let language_offset = pe_resource_subdirectory(name_target)?;
                for (language, data_target) in
                    pe_resource_entries(root, language_offset, &mut visited)?
                {
                    if data_target & 0x8000_0000 != 0 {
                        return Err("PE resource language points to a directory".into());
                    }
                    let language = pe_resource_label(root, language)?;
                    let data_at = (data_target & 0x7fff_ffff) as usize;
                    let entry = root
                        .get(data_at..data_at.checked_add(16).ok_or("PE resource offset overflow")?)
                        .ok_or("PE resource data entry outside directory")?;
                    if resources.len() >= 10_000 {
                        return Err("PE resource entry limit exceeded".into());
                    }
                    resources.push(ResourceInfo {
                        kind: kind.clone(),
                        name: name.clone(),
                        language,
                        rva: u32::from_le_bytes(entry[0..4].try_into().unwrap()) as u64,
                        size: u32::from_le_bytes(entry[4..8].try_into().unwrap()) as usize,
                        codepage: u32::from_le_bytes(entry[8..12].try_into().unwrap()),
                    });
                }
            }
        }
        Ok(resources)
    }

    pub fn resource_data_range(
        &self,
        bytes: &[u8],
        index: usize,
    ) -> Result<(usize, usize, u64), String> {
        let resource = self
            .resources(bytes)?
            .get(index)
            .ok_or("PE resource index out of range")?;
        if resource.size == 0 || resource.size > 16 * 1024 * 1024 {
            return Err("PE resource data size is outside the 1 B to 16 MiB limit".into());
        }
        let (start, end) = self.pe_rva_range(bytes.len(), resource.rva, resource.size)?;
        Ok((start, end, resource.rva))
    }

    pub fn pe_offset_rva(&self, captured_len: usize, offset: usize) -> Result<u64, String> {
        if !self.name.starts_with("PE") {
            return Err("formats.offset_rva requires a PE image".into());
        }
        if offset >= captured_len {
            return Err("PE file offset outside captured Source".into());
        }
        let mut address = self
            .pe_headers_size
            .filter(|size| offset < *size)
            .map(|_| offset as u64);
        for section in &self.section_info {
            if offset < section.file_offset {
                continue;
            }
            let within = offset - section.file_offset;
            if within >= section.file_size {
                continue;
            }
            let candidate = section
                .virtual_address
                .checked_add(within as u64)
                .ok_or("PE section RVA overflow")?;
            if address.replace(candidate).is_some() {
                return Err("PE file offset maps to multiple regions".into());
            }
        }
        let address = address.ok_or("PE file offset is not mapped to an RVA")?;
        if self.pe_rva_range(captured_len, address, 1)?.0 != offset {
            return Err("PE file offset has ambiguous RVA mapping".into());
        }
        Ok(address)
    }

    pub fn pe_image_base(&self) -> Result<u64, String> {
        if !self.name.starts_with("PE") {
            return Err("formats.image_base requires a PE image".into());
        }
        self.pe_image_base_field
            .map(|field| field.value)
            .ok_or_else(|| "PE image base is unavailable".into())
    }

    pub fn pe_va_range(
        &self,
        captured_len: usize,
        va: u64,
        count: usize,
    ) -> Result<(usize, usize), String> {
        self.pe_va_range_at(captured_len, self.pe_image_base()?, va, count)
    }

    pub fn pe_va_range_at(
        &self,
        captured_len: usize,
        load_base: u64,
        va: u64,
        count: usize,
    ) -> Result<(usize, usize), String> {
        let last = u64::try_from(count.saturating_sub(1))
            .map_err(|_| "PE VA length outside address space")?;
        va.checked_add(last).ok_or("PE VA range overflow")?;
        let rva = va
            .checked_sub(load_base)
            .ok_or("PE VA is below load base")?;
        self.pe_rva_range(captured_len, rva, count)
    }

    pub fn pe_offset_va(&self, captured_len: usize, offset: usize) -> Result<u64, String> {
        self.pe_offset_va_at(captured_len, self.pe_image_base()?, offset)
    }

    pub fn pe_offset_va_at(
        &self,
        captured_len: usize,
        load_base: u64,
        offset: usize,
    ) -> Result<u64, String> {
        load_base
            .checked_add(self.pe_offset_rva(captured_len, offset)?)
            .ok_or_else(|| "PE VA overflow".into())
    }

    pub fn x86_entry_window(&self, captured_len: usize) -> Result<(usize, usize, u32), String> {
        let (start, end, bitness) = self.x86_entry_region(captured_len)?;
        let count = (end - start).min(15);
        let range = if self.name.starts_with("PE") {
            self.pe_rva_range(captured_len, self.entry, count)?
        } else {
            self.elf_va_range(captured_len, self.entry, count)?
        };
        Ok((range.0, range.1, bitness))
    }

    pub fn x86_entry_region(&self, captured_len: usize) -> Result<(usize, usize, u32), String> {
        let bitness = match (self.name, self.machine, self.byte_order) {
            ("PE32", 0x014c, _) | ("ELF32", 3, "little-endian") => 32,
            ("PE32+", 0x8664, _) | ("ELF64", 62, "little-endian") => 64,
            _ => {
                return Err(
                    "asm.entry supports only matching little-endian x86 PE/ELF images".into(),
                )
            }
        };
        let address = self.entry;
        let count = if self.name.starts_with("PE") {
            let (start, _) = self.pe_rva_range(captured_len, address, 1)?;
            let section = self
                .section_info
                .iter()
                .find(|section| {
                    let end = section
                        .virtual_address
                        .saturating_add(section.virtual_size.max(section.file_size as u64));
                    address >= section.virtual_address && address < end
                })
                .ok_or("PE entry is not in an executable section")?;
            if section.flags & 0x2000_0000 == 0 {
                return Err("PE entry section is not executable".into());
            }
            let within = address - section.virtual_address;
            let remaining = section.file_size as u64 - within;
            usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(captured_len - start)
        } else {
            let (start, _) = self.elf_va_range(captured_len, address, 1)?;
            let segment = self
                .elf_load_segments
                .iter()
                .find(|segment| {
                    let end = segment.virtual_address.saturating_add(segment.memory_size);
                    address >= segment.virtual_address && address < end
                })
                .ok_or("ELF entry is not in an executable load segment")?;
            if segment.flags & 1 == 0 {
                return Err("ELF entry load segment is not executable".into());
            }
            let within = address - segment.virtual_address;
            let remaining = segment.file_size - within;
            usize::try_from(remaining)
                .unwrap_or(usize::MAX)
                .min(captured_len - start)
        };
        let (start, _) = if self.name.starts_with("PE") {
            self.pe_rva_range(captured_len, address, 1)?
        } else {
            self.elf_va_range(captured_len, address, 1)?
        };
        let end = start
            .checked_add(count)
            .ok_or("entry file range overflow")?;
        Ok((start, end, bitness))
    }

    pub fn elf_va_range(
        &self,
        captured_len: usize,
        va: u64,
        count: usize,
    ) -> Result<(usize, usize), String> {
        if !self.name.starts_with("ELF") {
            return Err("formats.va requires an ELF image".into());
        }
        if count == 0 {
            return Err("VA view length must be positive".into());
        }
        let count_u64 = u64::try_from(count).map_err(|_| "VA length outside address space")?;
        let end = va.checked_add(count_u64).ok_or("VA range overflow")?;
        if self.name == "ELF32" && end > u64::from(u32::MAX) + 1 {
            return Err("VA range outside ELF32 address space".into());
        }
        let mut mapped = None;
        for segment in &self.elf_load_segments {
            let segment_end = segment
                .virtual_address
                .checked_add(segment.memory_size)
                .ok_or("ELF segment VA overflow")?;
            if va < segment.virtual_address || va >= segment_end {
                continue;
            }
            if end > segment_end {
                return Err("VA range crosses ELF load segment boundary".into());
            }
            let within = va - segment.virtual_address;
            if within.checked_add(count_u64).ok_or("VA range overflow")? > segment.file_size {
                return Err("VA range has no file-backed bytes".into());
            }
            let file_start = segment
                .file_offset
                .checked_add(usize::try_from(within).map_err(|_| "VA outside host address space")?)
                .ok_or("ELF file offset overflow")?;
            let file_end = file_start
                .checked_add(count)
                .ok_or("ELF file range overflow")?;
            if mapped.replace((file_start, file_end)).is_some() {
                return Err("VA maps to multiple ELF load segments".into());
            }
        }
        let (file_start, file_end) = mapped.ok_or("VA is not mapped to ELF file bytes")?;
        if file_end > captured_len {
            return Err("VA data outside captured Source".into());
        }
        Ok((file_start, file_end))
    }

    pub fn elf_offset_va(&self, captured_len: usize, offset: usize) -> Result<u64, String> {
        if !self.name.starts_with("ELF") {
            return Err("formats.offset_va requires an ELF image".into());
        }
        if offset >= captured_len {
            return Err("ELF file offset outside captured Source".into());
        }
        let mut address = None;
        for segment in &self.elf_load_segments {
            if offset < segment.file_offset {
                continue;
            }
            let within = offset - segment.file_offset;
            if within as u64 >= segment.file_size || within as u64 >= segment.memory_size {
                continue;
            }
            let candidate = segment
                .virtual_address
                .checked_add(within as u64)
                .ok_or("ELF segment VA overflow")?;
            if address.replace(candidate).is_some() {
                return Err("ELF file offset maps to multiple load segments".into());
            }
        }
        let address = address.ok_or("ELF file offset is not mapped to a VA")?;
        if self.elf_va_range(captured_len, address, 1)?.0 != offset {
            return Err("ELF file offset has ambiguous VA mapping".into());
        }
        Ok(address)
    }

    pub fn elf_va_range_at(
        &self,
        captured_len: usize,
        load_bias: u64,
        va: u64,
        count: usize,
    ) -> Result<(usize, usize), String> {
        let last = u64::try_from(count.saturating_sub(1))
            .map_err(|_| "ELF VA length outside address space")?;
        va.checked_add(last).ok_or("ELF VA range overflow")?;
        let linked_va = va
            .checked_sub(load_bias)
            .ok_or("ELF VA is below load bias")?;
        self.elf_va_range(captured_len, linked_va, count)
    }

    pub fn elf_offset_va_at(
        &self,
        captured_len: usize,
        load_bias: u64,
        offset: usize,
    ) -> Result<u64, String> {
        load_bias
            .checked_add(self.elf_offset_va(captured_len, offset)?)
            .ok_or_else(|| "ELF VA overflow".into())
    }
}

fn flag_status(flags: Option<u64>, mask: u64) -> &'static str {
    match flags {
        Some(flags) if flags & mask != 0 => "present",
        Some(_) => "absent",
        None => "unknown",
    }
}

fn section_name(bytes: &[u8]) -> String {
    let mut name = String::new();
    for byte in bytes {
        if (0x20..=0x7e).contains(byte) {
            name.push(*byte as char);
        } else {
            name.push_str(&format!("\\x{byte:02x}"));
        }
    }
    name
}

pub fn probe(bytes: &[u8]) -> Result<FormatReport, String> {
    if bytes.starts_with(b"MZ") {
        probe_pe(bytes)
    } else if bytes.starts_with(b"\x7fELF") {
        probe_elf(bytes)
    } else {
        Err("unknown binary format".into())
    }
}

pub struct EthernetFrame {
    pub ether_type: u16,
    pub payload_start: usize,
}

pub fn ethernet_frame(bytes: &[u8]) -> Result<EthernetFrame, String> {
    if bytes.len() < 14 { return Err("truncated Ethernet header".into()); }
    let mut ether_type = u16::from_be_bytes([bytes[12], bytes[13]]);
    let mut payload_start = 14_usize;
    let mut tags = 0;
    while matches!(ether_type, 0x8100 | 0x88a8 | 0x9100) {
        if tags >= 4 { return Err("Ethernet exceeds four VLAN tags".into()); }
        if bytes.len() - payload_start < 4 { return Err("truncated Ethernet VLAN tag".into()); }
        ether_type = u16::from_be_bytes([bytes[payload_start + 2], bytes[payload_start + 3]]);
        payload_start += 4;
        tags += 1;
    }
    if ether_type < 0x0600 { return Err("Ethernet II EtherType required".into()); }
    Ok(EthernetFrame { ether_type, payload_start })
}

pub struct Ipv4Packet {
    pub header_size: usize,
    pub total_size: usize,
    pub protocol: u8,
    pub fragment_offset: u16,
    pub more_fragments: bool,
    pub source: [u8; 4],
    pub destination: [u8; 4],
}

pub fn ipv4_packet(bytes: &[u8]) -> Result<Ipv4Packet, String> {
    if bytes.len() < 20 { return Err("truncated IPv4 header".into()); }
    if bytes[0] >> 4 != 4 { return Err("not an IPv4 packet".into()); }
    let header_size = ((bytes[0] & 0x0f) as usize) * 4;
    if header_size < 20 || header_size > bytes.len() { return Err("invalid IPv4 header length".into()); }
    let total_size = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if total_size < header_size || total_size > bytes.len() {
        return Err("IPv4 total length outside captured Source".into());
    }
    let fragment = u16::from_be_bytes([bytes[6], bytes[7]]);
    Ok(Ipv4Packet {
        header_size, total_size, protocol: bytes[9],
        fragment_offset: (fragment & 0x1fff) * 8,
        more_fragments: fragment & 0x2000 != 0,
        source: bytes[12..16].try_into().unwrap(),
        destination: bytes[16..20].try_into().unwrap(),
    })
}

pub struct Ipv6Packet {
    pub payload_start: usize,
    pub total_size: usize,
    pub next_header: u8,
    pub hop_limit: u8,
    pub fragment_offset: u16,
    pub more_fragments: bool,
    pub source: [u8; 16],
    pub destination: [u8; 16],
}

pub fn ipv6_packet(bytes: &[u8]) -> Result<Ipv6Packet, String> {
    if bytes.len() < 40 { return Err("truncated IPv6 header".into()); }
    if bytes[0] >> 4 != 6 { return Err("not an IPv6 packet".into()); }
    let payload_size = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let total_size = 40 + payload_size;
    if total_size > bytes.len() { return Err("IPv6 payload length outside captured Source".into()); }
    if payload_size == 0 && bytes[6] == 0 {
        return Err("IPv6 jumbograms are not supported".into());
    }
    let mut next_header = bytes[6];
    let mut start = 40;
    let mut count = 0;
    let mut fragment_offset = 0;
    let mut more_fragments = false;
    while matches!(next_header, 0 | 43 | 44 | 51 | 60) {
        if count == 16 { return Err("IPv6 exceeds sixteen extension headers".into()); }
        if total_size - start < 2 { return Err("truncated IPv6 extension header".into()); }
        let size = match next_header {
            44 => 8,
            51 => (bytes[start + 1] as usize + 2) * 4,
            _ => (bytes[start + 1] as usize + 1) * 8,
        };
        if size < 8 || (next_header == 51 && (size < 16 || size % 8 != 0)) || size > total_size - start {
            return Err("IPv6 extension length outside declared payload".into());
        }
        if next_header == 44 {
            let fragment = u16::from_be_bytes([bytes[start + 2], bytes[start + 3]]);
            fragment_offset = fragment & 0xfff8;
            more_fragments = fragment & 1 != 0;
        }
        next_header = bytes[start];
        start += size;
        count += 1;
        if fragment_offset != 0 { break; }
    }
    Ok(Ipv6Packet {
        payload_start: start, total_size, next_header, hop_limit: bytes[7],
        fragment_offset, more_fragments,
        source: bytes[8..24].try_into().unwrap(),
        destination: bytes[24..40].try_into().unwrap(),
    })
}

pub struct GlibcChunk {
    pub previous_size: u64,
    pub size: u64,
    pub flags: u64,
    pub body_start: usize,
    pub body_end: usize,
}

pub fn glibc_chunk(bytes: &[u8], offset: i64, bitness: i64) -> Result<GlibcChunk, String> {
    let word = match bitness {
        32 => 4_usize,
        64 => 8_usize,
        _ => return Err("glibc chunk bitness must be 32 or 64".into()),
    };
    let offset = usize::try_from(offset).map_err(|_| "glibc chunk offset out of range")?;
    if offset > bytes.len() || bytes.len() - offset < 2 * word {
        return Err("truncated glibc chunk header".into());
    }
    let read = |at: usize| -> u64 {
        let mut value = 0_u64;
        for (index, byte) in bytes[at..at + word].iter().enumerate() {
            value |= (*byte as u64) << (index * 8);
        }
        value
    };
    let previous_size = read(offset);
    let raw_size = read(offset + word);
    let size = raw_size & !7;
    if size < (4 * word) as u64 || size % (2 * word) as u64 != 0 {
        return Err("invalid glibc chunk size".into());
    }
    let body_end = offset.checked_add(usize::try_from(size).map_err(|_| "glibc chunk size out of range")?)
        .ok_or("glibc chunk size out of range")?;
    Ok(GlibcChunk {
        previous_size, size, flags: raw_size & 7,
        body_start: offset + 2 * word, body_end,
    })
}

/// Read the next chunk's PREV_INUSE bit. A clear bit indicates the current chunk
/// is free in the boundary-tag chain; a set bit does not prove allocation,
/// because glibc can retain it for tcache and fastbin entries.
pub fn glibc_chunk_next_prev_inuse(bytes: &[u8], offset: i64, bitness: i64) -> Result<bool, String> {
    let current = glibc_chunk(bytes, offset, bitness)?;
    if current.flags & 2 != 0 {
        return Err("mmap glibc chunk has no adjacent chunk".into());
    }
    let next_offset = i64::try_from(current.body_end).map_err(|_| "glibc chunk size out of range")?;
    let next = glibc_chunk(bytes, next_offset, bitness)?;
    Ok(next.flags & 1 != 0)
}

pub struct TransportSegment {
    pub source_port: u16,
    pub destination_port: u16,
    pub payload_start: usize,
    pub payload_end: usize,
    pub tcp_flags: u8,
}

pub fn tcp_segment(bytes: &[u8]) -> Result<TransportSegment, String> {
    if bytes.len() < 20 { return Err("truncated TCP header".into()); }
    let header_size = ((bytes[12] >> 4) as usize) * 4;
    if header_size < 20 || header_size > bytes.len() { return Err("invalid TCP header length".into()); }
    Ok(TransportSegment {
        source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
        payload_start: header_size, payload_end: bytes.len(), tcp_flags: bytes[13],
    })
}

pub fn udp_datagram(bytes: &[u8]) -> Result<TransportSegment, String> {
    if bytes.len() < 8 { return Err("truncated UDP header".into()); }
    let length = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    if length < 8 || length > bytes.len() { return Err("UDP length outside captured Source".into()); }
    Ok(TransportSegment {
        source_port: u16::from_be_bytes([bytes[0], bytes[1]]),
        destination_port: u16::from_be_bytes([bytes[2], bytes[3]]),
        payload_start: 8, payload_end: length, tcp_flags: 0,
    })
}

pub struct DnsQuestion {
    pub name: String,
    pub kind: u16,
    pub class: u16,
}

pub struct DnsAnswer {
    pub name: String,
    pub kind: u16,
    pub class: u16,
    pub ttl: u32,
    pub data_start: usize,
    pub data_end: usize,
}

pub struct DnsMessage {
    pub id: u16,
    pub flags: u16,
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsAnswer>,
}

fn dns_name(bytes: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut cursor = *offset;
    let mut jumped = false;
    let mut hops = 0;
    let mut expanded = 1_usize;
    let mut labels = Vec::new();
    loop {
        let length = *bytes.get(cursor).ok_or("truncated DNS name")?;
        if length & 0xc0 == 0xc0 {
            let low = *bytes.get(cursor + 1).ok_or("truncated DNS compression pointer")?;
            let target = (((length & 0x3f) as usize) << 8) | low as usize;
            if target >= cursor || hops == 32 {
                return Err("invalid DNS compression pointer".into());
            }
            if !jumped { *offset = cursor + 2; jumped = true; }
            cursor = target;
            hops += 1;
            continue;
        }
        if length & 0xc0 != 0 { return Err("invalid DNS label length".into()); }
        if length == 0 {
            if !jumped { *offset = cursor + 1; }
            break;
        }
        let end = cursor + 1 + length as usize;
        let label = bytes.get(cursor + 1..end).ok_or("truncated DNS name")?;
        expanded += label.len() + 1;
        if expanded > 255 { return Err("DNS name exceeds 255 bytes".into()); }
        let mut rendered = String::new();
        for byte in label {
            if byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'_') {
                rendered.push(*byte as char);
            } else {
                rendered.push_str(&format!("\\x{byte:02x}"));
            }
        }
        labels.push(rendered);
        cursor = end;
    }
    Ok(if labels.is_empty() { ".".into() } else { labels.join(".") })
}

pub fn dns_message(bytes: &[u8]) -> Result<DnsMessage, String> {
    if bytes.len() < 12 { return Err("truncated DNS header".into()); }
    if bytes.len() > 65535 { return Err("DNS message exceeds 65535 bytes".into()); }
    let read16 = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let counts = [read16(4) as usize, read16(6) as usize,
                  read16(8) as usize, read16(10) as usize];
    if counts.iter().sum::<usize>() > 4096 { return Err("DNS exceeds 4096 records".into()); }
    let mut offset = 12;
    let mut questions = Vec::with_capacity(counts[0]);
    let mut answers = Vec::with_capacity(counts[1]);
    for _ in 0..counts[0] {
        let name = dns_name(bytes, &mut offset)?;
        if bytes.len() - offset < 4 { return Err("truncated DNS question".into()); }
        questions.push(DnsQuestion { name, kind: read16(offset), class: read16(offset + 2) });
        offset += 4;
    }
    for index in 0..(counts[1] + counts[2] + counts[3]) {
        let name = dns_name(bytes, &mut offset)?;
        if bytes.len() - offset < 10 { return Err("truncated DNS resource record".into()); }
        let kind = read16(offset);
        let class = read16(offset + 2);
        let ttl = u32::from_be_bytes(bytes[offset + 4..offset + 8].try_into().unwrap());
        let size = read16(offset + 8) as usize;
        offset += 10;
        let end = offset + size;
        if end > bytes.len() { return Err("DNS resource data outside captured Source".into()); }
        if index < counts[1] {
            answers.push(DnsAnswer { name, kind, class, ttl, data_start: offset, data_end: end });
        }
        offset = end;
    }
    Ok(DnsMessage { id: read16(0), flags: read16(2), questions, answers })
}

pub struct TlsHelloExtension {
    pub kind: u16,
    pub data_start: usize,
    pub data_end: usize,
}

pub struct TlsClientHello {
    pub record_version: u16,
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<TlsHelloExtension>,
    pub server_name: String,
    pub alpn: Vec<String>,
}

fn tls_server_name(data: &[u8]) -> Result<String, String> {
    if data.len() < 2 { return Err("truncated TLS server_name list".into()); }
    let length = u16::from_be_bytes([data[0], data[1]]) as usize;
    if length == 0 || length != data.len() - 2 { return Err("invalid TLS server_name list length".into()); }
    let mut offset = 2;
    let mut host = String::new();
    while offset < data.len() {
        if data.len() - offset < 3 { return Err("truncated TLS server_name".into()); }
        let kind = data[offset];
        let size = u16::from_be_bytes([data[offset + 1], data[offset + 2]]) as usize;
        offset += 3;
        let name = data.get(offset..offset + size).ok_or("truncated TLS server_name")?;
        if kind == 0 {
            if !host.is_empty() || size == 0 || size > 255 ||
                !name.iter().all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.')) {
                return Err("invalid TLS host_name".into());
            }
            host = String::from_utf8(name.to_vec()).map_err(|_| "invalid TLS host_name")?;
        }
        offset += size;
    }
    Ok(host)
}

fn tls_alpn(data: &[u8]) -> Result<Vec<String>, String> {
    if data.len() < 2 { return Err("truncated TLS ALPN list".into()); }
    let length = u16::from_be_bytes([data[0], data[1]]) as usize;
    if length == 0 || length != data.len() - 2 { return Err("invalid TLS ALPN list length".into()); }
    let mut offset = 2;
    let mut names = Vec::new();
    while offset < data.len() {
        let size = data[offset] as usize;
        offset += 1;
        let value = data.get(offset..offset + size).ok_or("truncated TLS ALPN name")?;
        if size == 0 {
            return Err("invalid TLS ALPN name".into());
        }
        let mut rendered = String::new();
        for byte in value {
            if byte.is_ascii_graphic() && *byte != b'\\' {
                rendered.push(*byte as char);
            } else {
                rendered.push_str(&format!("\\x{byte:02x}"));
            }
        }
        names.push(rendered);
        offset += size;
    }
    Ok(names)
}

pub fn tls_client_hello(bytes: &[u8]) -> Result<TlsClientHello, String> {
    if bytes.len() < 9 { return Err("truncated TLS record or handshake".into()); }
    if bytes[0] != 22 { return Err("TLS record is not a handshake".into()); }
    let read16 = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let record_version = read16(1);
    let record_size = read16(3) as usize;
    if record_size > 16384 || bytes.len() < 5 + record_size {
        return Err("TLS record length outside captured Source".into());
    }
    if bytes[5] != 1 { return Err("TLS handshake is not ClientHello".into()); }
    let hello_size = ((bytes[6] as usize) << 16) | ((bytes[7] as usize) << 8) | bytes[8] as usize;
    let end = 9 + hello_size;
    if end > 5 + record_size { return Err("TLS ClientHello spans records or is truncated".into()); }
    let mut offset = 9;
    if end - offset < 35 { return Err("truncated TLS ClientHello".into()); }
    let legacy_version = read16(offset);
    offset += 34; // legacy_version and random
    let session_size = bytes[offset] as usize;
    offset += 1;
    if session_size > 32 || end - offset < session_size + 2 {
        return Err("invalid TLS session ID length".into());
    }
    offset += session_size;
    let cipher_bytes = read16(offset) as usize;
    offset += 2;
    if cipher_bytes == 0 || cipher_bytes % 2 != 0 || end - offset < cipher_bytes + 1 {
        return Err("invalid TLS cipher suite length".into());
    }
    let cipher_suites = (offset..offset + cipher_bytes).step_by(2).map(read16).collect();
    offset += cipher_bytes;
    let compression_size = bytes[offset] as usize;
    offset += 1;
    if compression_size == 0 || end - offset < compression_size {
        return Err("invalid TLS compression methods length".into());
    }
    offset += compression_size;
    let mut extensions = Vec::new();
    let mut server_name = String::new();
    let mut alpn = Vec::new();
    if offset < end {
        if end - offset < 2 { return Err("truncated TLS extension list".into()); }
        let extension_bytes = read16(offset) as usize;
        offset += 2;
        if extension_bytes != end - offset { return Err("invalid TLS extension list length".into()); }
        while offset < end {
            if end - offset < 4 { return Err("truncated TLS extension".into()); }
            let kind = read16(offset);
            let size = read16(offset + 2) as usize;
            offset += 4;
            if size > end - offset { return Err("TLS extension data outside ClientHello".into()); }
            if extensions.len() == 512 { return Err("TLS ClientHello exceeds 512 extensions".into()); }
            if kind == 0 {
                if extensions.iter().any(|extension: &TlsHelloExtension| extension.kind == 0) {
                    return Err("duplicate TLS server_name extension".into());
                }
                server_name = tls_server_name(&bytes[offset..offset + size])?;
            } else if kind == 16 {
                if extensions.iter().any(|extension: &TlsHelloExtension| extension.kind == 16) {
                    return Err("duplicate TLS ALPN extension".into());
                }
                alpn = tls_alpn(&bytes[offset..offset + size])?;
            }
            extensions.push(TlsHelloExtension { kind, data_start: offset, data_end: offset + size });
            offset += size;
        }
    }
    Ok(TlsClientHello { record_version, legacy_version, cipher_suites, extensions, server_name, alpn })
}

pub struct PcapPacket {
    pub start: usize,
    pub end: usize,
    pub timestamp_ns: u64,
    pub original_size: u32,
}

pub struct PcapCapture {
    pub link_type: u32,
    pub packets: Vec<PcapPacket>,
}

pub fn pcap_capture(bytes: &[u8]) -> Result<PcapCapture, String> {
    if bytes.len() < 24 {
        return Err("truncated PCAP file header".into());
    }
    let (big, nano) = match &bytes[..4] {
        b"\xa1\xb2\xc3\xd4" => (true, false),
        b"\xa1\xb2\x3c\x4d" => (true, true),
        b"\xd4\xc3\xb2\xa1" => (false, false),
        b"\x4d\x3c\xb2\xa1" => (false, true),
        _ => return Err("not a PCAP capture".into()),
    };
    let read16 = |offset: usize| -> u16 {
        let raw: [u8; 2] = bytes[offset..offset + 2].try_into().unwrap();
        if big { u16::from_be_bytes(raw) } else { u16::from_le_bytes(raw) }
    };
    let read32 = |offset: usize| -> u32 {
        let raw: [u8; 4] = bytes[offset..offset + 4].try_into().unwrap();
        if big { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
    };
    if read16(4) != 2 || read16(6) != 4 {
        return Err("unsupported PCAP version".into());
    }
    let snaplen = read32(16);
    if snaplen == 0 || snaplen > 16 * 1024 * 1024 {
        return Err("PCAP snapshot length out of range".into());
    }
    let link_type = read32(20) & 0xffff;
    let mut packets = Vec::new();
    let mut cursor = 24_usize;
    while cursor < bytes.len() {
        if bytes.len() - cursor < 16 {
            return Err("truncated PCAP packet header".into());
        }
        let seconds = read32(cursor) as u64;
        let fraction = read32(cursor + 4) as u64;
        let captured = read32(cursor + 8);
        let original_size = read32(cursor + 12);
        let scale = if nano { 1_000_000_000 } else { 1_000_000 };
        if fraction >= scale {
            return Err("invalid PCAP packet timestamp".into());
        }
        if captured > snaplen {
            return Err("PCAP packet exceeds snapshot length".into());
        }
        let start = cursor + 16;
        let end = start.checked_add(captured as usize)
            .ok_or("PCAP packet size overflow")?;
        if end > bytes.len() {
            return Err("PCAP packet extends beyond captured Source".into());
        }
        if packets.len() >= 100_000 {
            return Err("PCAP exceeds 100000 packets".into());
        }
        packets.push(PcapPacket {
            start,
            end,
            timestamp_ns: seconds * 1_000_000_000 + fraction * if nano { 1 } else { 1_000 },
            original_size,
        });
        cursor = end;
    }
    Ok(PcapCapture { link_type, packets })
}

pub struct PcapNgPacket {
    pub start: usize,
    pub end: usize,
    pub original_size: u32,
    pub link_type: u16,
    pub interface_id: u32,
    pub section_index: u64,
    pub timestamp_ticks: Option<u64>,
    pub timestamp_resolution: u8,
    pub timestamp_offset_seconds: i64,
}

pub fn pcapng_timestamp_ns(packet: &PcapNgPacket) -> Result<u64, String> {
    let ticks = packet.timestamp_ticks.ok_or("PCAPNG packet has no timestamp")? as u128;
    let resolution = packet.timestamp_resolution;
    let nanos = if resolution & 0x80 != 0 {
        (ticks * 1_000_000_000) >> (resolution & 0x7f)
    } else if resolution <= 9 {
        ticks * 10_u128.pow((9 - resolution) as u32)
    } else if resolution - 9 > 38 {
        0
    } else {
        ticks / 10_u128.pow((resolution - 9) as u32)
    };
    let adjusted = nanos as i128 + packet.timestamp_offset_seconds as i128 * 1_000_000_000;
    u64::try_from(adjusted).map_err(|_| "PCAPNG timestamp outside u64 nanoseconds".into())
}

pub fn pcapng_packets(bytes: &[u8]) -> Result<Vec<PcapNgPacket>, String> {
    struct Interface { link_type: u16, snaplen: u32, resolution: u8, offset_seconds: i64 }
    let mut packets = Vec::new();
    let mut interfaces: Vec<Interface> = Vec::new();
    let mut cursor = 0_usize;
    let mut big = false;
    let mut seen_section = false;
    let mut section_index = 0_u64;
    let mut blocks = 0_usize;
    while cursor < bytes.len() {
        if bytes.len() - cursor < 12 { return Err("truncated PCAPNG block header".into()); }
        let section = &bytes[cursor..cursor + 4] == b"\x0a\x0d\x0d\x0a";
        if section {
            if bytes.len() - cursor < 28 { return Err("truncated PCAPNG section header".into()); }
            big = match &bytes[cursor + 8..cursor + 12] {
                b"\x1a\x2b\x3c\x4d" => true,
                b"\x4d\x3c\x2b\x1a" => false,
                _ => return Err("invalid PCAPNG byte-order magic".into()),
            };
        } else if !seen_section {
            return Err("not a PCAPNG capture".into());
        }
        let read16 = |offset: usize| -> u16 {
            let raw: [u8; 2] = bytes[offset..offset + 2].try_into().unwrap();
            if big { u16::from_be_bytes(raw) } else { u16::from_le_bytes(raw) }
        };
        let read32 = |offset: usize| -> u32 {
            let raw: [u8; 4] = bytes[offset..offset + 4].try_into().unwrap();
            if big { u32::from_be_bytes(raw) } else { u32::from_le_bytes(raw) }
        };
        let length = read32(cursor + 4) as usize;
        if length < 12 || length & 3 != 0 || length > bytes.len() - cursor {
            return Err("invalid PCAPNG block length".into());
        }
        let end = cursor + length;
        if read32(end - 4) as usize != length {
            return Err("PCAPNG block length trailer mismatch".into());
        }
        if blocks >= 200_000 { return Err("PCAPNG exceeds 200000 blocks".into()); }
        blocks += 1;
        let kind = read32(cursor);
        match kind {
            0x0a0d0d0a => {
                if length < 28 { return Err("truncated PCAPNG section header".into()); }
                if read16(cursor + 12) != 1 || read16(cursor + 14) != 0 {
                    return Err("unsupported PCAPNG version".into());
                }
                if seen_section { section_index += 1; }
                seen_section = true;
                interfaces.clear();
            }
            1 => {
                if length < 20 { return Err("truncated PCAPNG interface block".into()); }
                if interfaces.len() >= 1024 { return Err("PCAPNG exceeds 1024 interfaces per section".into()); }
                let mut resolution = 6_u8;
                let mut offset_seconds = 0_i64;
                let mut seen_resolution = false;
                let mut seen_offset = false;
                let mut option = cursor + 16;
                let limit = end - 4;
                while option < limit {
                    if limit - option < 4 { return Err("truncated PCAPNG interface option".into()); }
                    let kind = read16(option);
                    let size = read16(option + 2) as usize;
                    option += 4;
                    let padded = (size + 3) & !3;
                    if padded > limit - option { return Err("PCAPNG interface option exceeds block".into()); }
                    if kind == 0 {
                        if size != 0 || option != limit { return Err("invalid PCAPNG end option".into()); }
                        break;
                    }
                    if kind == 9 {
                        if size != 1 || seen_resolution { return Err("invalid PCAPNG timestamp resolution option".into()); }
                        resolution = bytes[option];
                        seen_resolution = true;
                    } else if kind == 14 {
                        if size != 8 || seen_offset { return Err("invalid PCAPNG timestamp offset option".into()); }
                        let raw: [u8; 8] = bytes[option..option + 8].try_into().unwrap();
                        offset_seconds = if big { i64::from_be_bytes(raw) } else { i64::from_le_bytes(raw) };
                        seen_offset = true;
                    }
                    option += padded;
                }
                interfaces.push(Interface {
                    link_type: read16(cursor + 8), snaplen: read32(cursor + 12),
                    resolution, offset_seconds,
                });
            }
            6 | 3 => {
                if length < if kind == 6 { 32 } else { 16 } {
                    return Err("truncated PCAPNG packet block".into());
                }
                let interface_id = if kind == 6 { read32(cursor + 8) } else { 0 };
                let interface = interfaces.get(interface_id as usize)
                    .ok_or("PCAPNG packet references unknown interface")?;
                let original_size = read32(cursor + if kind == 6 { 24 } else { 8 });
                let captured = if kind == 6 {
                    read32(cursor + 20)
                } else if interface.snaplen == 0 {
                    original_size
                } else {
                    original_size.min(interface.snaplen)
                };
                if captured > 16 * 1024 * 1024 ||
                    (interface.snaplen != 0 && captured > interface.snaplen) {
                    return Err("PCAPNG packet exceeds capture limit".into());
                }
                let start = cursor + if kind == 6 { 28 } else { 12 };
                let padded = (captured as usize + 3) & !3;
                if padded > end - 4 - start || (kind == 3 && padded != end - 4 - start) {
                    return Err("PCAPNG packet extends beyond block".into());
                }
                if packets.len() >= 100_000 { return Err("PCAPNG exceeds 100000 packets".into()); }
                let timestamp_ticks = if kind == 6 {
                    Some(((read32(cursor + 12) as u64) << 32) | read32(cursor + 16) as u64)
                } else { None };
                packets.push(PcapNgPacket {
                    start,
                    end: start + captured as usize,
                    original_size,
                    link_type: interface.link_type,
                    interface_id,
                    section_index,
                    timestamp_ticks,
                    timestamp_resolution: interface.resolution,
                    timestamp_offset_seconds: interface.offset_seconds,
                });
            }
            _ => {}
        }
        cursor = end;
    }
    if !seen_section { return Err("not a PCAPNG capture".into()); }
    Ok(packets)
}

pub struct ArchiveMember {
    pub name: String,
    pub start: usize,
    pub end: usize,
}

fn archive_decimal(field: &[u8]) -> Result<usize, String> {
    let trimmed = field.iter().copied().take_while(|byte| *byte != b' ').collect::<Vec<_>>();
    if trimmed.is_empty() || trimmed.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err("invalid archive decimal field".into());
    }
    trimmed.into_iter().try_fold(0_usize, |value, digit| {
        value.checked_mul(10).and_then(|value| value.checked_add((digit - b'0') as usize))
            .ok_or_else(|| "archive decimal field overflow".into())
    })
}

pub fn archive_members(bytes: &[u8]) -> Result<Vec<ArchiveMember>, String> {
    if bytes.starts_with(b"!<thin>\n") {
        return Err("thin archives with external members are unsupported".into());
    }
    if !bytes.starts_with(b"!<arch>\n") {
        return Err("not an ar archive".into());
    }
    let mut members = Vec::new();
    let mut names: Option<&[u8]> = None;
    let mut cursor = 8_usize;
    while cursor < bytes.len() {
        let header = bytes.get(cursor..cursor.checked_add(60).ok_or("archive offset overflow")?)
            .ok_or("truncated archive member header")?;
        if &header[58..60] != b"`\n" {
            return Err("invalid archive member header terminator".into());
        }
        let size = archive_decimal(&header[48..58])?;
        let start = cursor.checked_add(60).ok_or("archive offset overflow")?;
        let end = start.checked_add(size).ok_or("archive member size overflow")?;
        if end > bytes.len() {
            return Err("archive member extends beyond captured Source".into());
        }
        let raw = header[..16].split(|byte| *byte == b' ').next().unwrap_or(&[]);
        let mut data_start = start;
        let name = if raw == b"//" {
            if size > 16 * 1024 * 1024 { return Err("archive name table exceeds 16 MiB".into()); }
            names = Some(&bytes[start..end]);
            None
        } else if raw == b"/" || raw == b"/SYM64/" || raw.starts_with(b"__.SYMDEF") {
            None
        } else if let Some(length) = raw.strip_prefix(b"#1/") {
            let length = archive_decimal(length)?;
            if length > size || length > 4096 { return Err("invalid BSD archive member name length".into()); }
            data_start += length;
            let name = bytes[start..data_start].split(|byte| *byte == 0).next().unwrap_or(&[]);
            Some(name)
        } else if raw.starts_with(b"/") {
            if !raw[1..].iter().all(u8::is_ascii_digit) {
                return Err("invalid archive long-name reference".into());
            }
            let offset = archive_decimal(&raw[1..])?;
            let table = names.ok_or("archive long-name table is missing")?;
            let suffix = table.get(offset..).ok_or("archive long-name offset out of range")?;
            let length = suffix.iter().position(|byte| *byte == b'\n')
                .ok_or("unterminated archive long name")?;
            let name = suffix[..length].strip_suffix(b"/").unwrap_or(&suffix[..length]);
            if name.len() > 4096 { return Err("archive member name exceeds 4096 bytes".into()); }
            Some(name)
        } else {
            Some(raw.strip_suffix(b"/").unwrap_or(raw))
        };
        if let Some(name) = name {
            if name.is_empty() { return Err("empty archive member name".into()); }
            if members.len() >= 10_000 { return Err("archive exceeds 10000 members".into()); }
            let name = String::from_utf8(name.to_vec())
                .map_err(|_| "invalid archive member name UTF-8")?;
            members.push(ArchiveMember { name, start: data_start, end });
        }
        if size & 1 != 0 {
            match bytes.get(end) {
                Some(b'\n') => {}
                Some(_) => return Err("invalid archive member alignment byte".into()),
                None => return Err("missing archive member alignment byte".into()),
            }
        }
        cursor = end.checked_add(size & 1).ok_or("archive alignment overflow")?;
    }
    Ok(members)
}

fn span(bytes: &[u8], offset: usize, width: usize) -> Result<&[u8], String> {
    let end = offset.checked_add(width).ok_or("format offset overflow")?;
    bytes
        .get(offset..end)
        .ok_or_else(|| format!("truncated binary header at offset {offset}"))
}

fn number(bytes: &[u8], offset: usize, width: usize, big: bool) -> Result<u64, String> {
    let data = span(bytes, offset, width)?;
    Ok(if big {
        data.iter().fold(0_u64, |n, b| (n << 8) | u64::from(*b))
    } else {
        data.iter()
            .enumerate()
            .fold(0_u64, |n, (i, b)| n | (u64::from(*b) << (8 * i)))
    })
}

fn parse_elf_bind_now(
    bytes: &[u8],
    dynamic: Option<(usize, u64)>,
    width: usize,
    big: bool,
) -> ElfBindNow {
    let Some((start, raw_size)) = dynamic else {
        return ElfBindNow::Unknown;
    };
    let Ok(size) = usize::try_from(raw_size) else {
        return ElfBindNow::Unknown;
    };
    let entry_size = width * 2;
    if size == 0
        || size > MAX_DYNAMIC_BYTES
        || !size.is_multiple_of(entry_size)
        || span(bytes, start, size).is_err()
    {
        return ElfBindNow::Unknown;
    }
    let decoder = match (width, big) {
        (4, false) => "u32le",
        (4, true) => "u32be",
        (8, false) => "u64le",
        _ => "u64be",
    };
    let mut marker = None;
    let mut flags = None;
    let mut flags_1 = None;
    let mut terminated = false;
    for index in 0..size / entry_size {
        let offset = start + index * entry_size;
        let Ok(tag) = number(bytes, offset, width, big) else {
            return ElfBindNow::Unknown;
        };
        if tag == 0 {
            terminated = true;
            break;
        }
        if !matches!(tag, 24 | 30 | 0x6fff_fffb) {
            continue;
        }
        let Ok(value) = number(bytes, offset + width, width, big) else {
            return ElfBindNow::Unknown;
        };
        let field = NumericField {
            offset: if tag == 24 { offset } else { offset + width },
            width,
            value: if tag == 24 { tag } else { value },
            decoder,
        };
        let slot = match tag {
            24 => &mut marker,
            30 => &mut flags,
            _ => &mut flags_1,
        };
        if slot.replace(field).is_some() {
            return ElfBindNow::Unknown;
        }
    }
    if !terminated {
        return ElfBindNow::Unknown;
    }
    if let Some(field) = marker
        .or_else(|| flags.filter(|field| field.value & 8 != 0))
        .or_else(|| flags_1.filter(|field| field.value & 1 != 0))
    {
        ElfBindNow::Present(field)
    } else {
        ElfBindNow::Absent(flags_1.or(flags))
    }
}

fn pe_directory_indicator(
    bytes: &[u8],
    optional: usize,
    optional_size: usize,
    count_offset: usize,
    first_directory_offset: usize,
    index: usize,
    name: &str,
) -> Result<Option<NumericField>, String> {
    if optional_size < count_offset + 4 {
        return Err("PE optional header has no data-directory count".into());
    }
    if number(bytes, optional + count_offset, 4, false)? <= index as u64 {
        return Ok(None);
    }
    let directory_offset = first_directory_offset + index * 8;
    if optional_size < directory_offset + 8 {
        return Err(format!("PE {name} directory lies outside optional header"));
    }
    let offset = optional + directory_offset;
    let rva = number(bytes, offset, 4, false)?;
    let size = number(bytes, offset + 4, 4, false)?;
    match (rva, size) {
        (0, 0) => Ok(None),
        (0, _) | (_, 0) => Err(format!("incomplete PE {name} directory")),
        _ => Ok(Some(NumericField {
            offset,
            width: 4,
            value: rva,
            decoder: "u32le",
        })),
    }
}

fn pe_resource_entries(
    root: &[u8],
    offset: usize,
    visited: &mut usize,
) -> Result<Vec<(u32, u32)>, String> {
    let header = root
        .get(offset..offset.checked_add(16).ok_or("PE resource offset overflow")?)
        .ok_or("PE resource directory header outside directory")?;
    let named = u16::from_le_bytes([header[12], header[13]]) as usize;
    let numbered = u16::from_le_bytes([header[14], header[15]]) as usize;
    let count = named + numbered;
    *visited = visited
        .checked_add(count)
        .ok_or("PE resource entry count overflow")?;
    if *visited > 10_000 {
        return Err("PE resource entry limit exceeded".into());
    }
    let entries_at = offset + 16;
    let bytes = root
        .get(entries_at..entries_at.checked_add(count * 8).ok_or("PE resource table overflow")?)
        .ok_or("PE resource entries outside directory")?;
    Ok(bytes
        .chunks_exact(8)
        .map(|entry| {
            (
                u32::from_le_bytes(entry[0..4].try_into().unwrap()),
                u32::from_le_bytes(entry[4..8].try_into().unwrap()),
            )
        })
        .collect())
}

fn pe_resource_subdirectory(target: u32) -> Result<usize, String> {
    if target & 0x8000_0000 == 0 {
        return Err("PE resource entry does not point to a directory".into());
    }
    Ok((target & 0x7fff_ffff) as usize)
}

fn pe_resource_label(root: &[u8], value: u32) -> Result<String, String> {
    if value & 0x8000_0000 == 0 {
        if value > u16::MAX as u32 {
            return Err("PE resource numeric identifier exceeds 16 bits".into());
        }
        return Ok(format!("#{value}"));
    }
    let offset = (value & 0x7fff_ffff) as usize;
    let length = root
        .get(offset..offset.checked_add(2).ok_or("PE resource name offset overflow")?)
        .ok_or("PE resource name outside directory")?;
    let units = u16::from_le_bytes([length[0], length[1]]) as usize;
    if units > 4096 {
        return Err("PE resource name exceeds 4096 UTF-16 units".into());
    }
    let start = offset + 2;
    let raw = root
        .get(start..start.checked_add(units * 2).ok_or("PE resource name size overflow")?)
        .ok_or("PE resource name outside directory")?;
    let text: Vec<u16> = raw
        .chunks_exact(2)
        .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
        .collect();
    String::from_utf16(&text).map_err(|_| "PE resource name is invalid UTF-16".into())
}

fn probe_pe(bytes: &[u8]) -> Result<FormatReport, String> {
    span(bytes, 0, 64)?;
    let pe_offset = usize::try_from(number(bytes, 0x3c, 4, false)?)
        .map_err(|_| "PE offset outside address space")?;
    if pe_offset < 64 {
        return Err("PE offset overlaps DOS header".into());
    }
    if span(bytes, pe_offset, 4)? != b"PE\0\0" {
        return Err("missing PE signature".into());
    }
    let coff = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    span(bytes, coff, 20)?;
    let machine = number(bytes, coff, 2, false)? as u16;
    let sections = number(bytes, coff + 2, 2, false)? as u16;
    let optional_size = number(bytes, coff + 16, 2, false)? as usize;
    let optional = coff.checked_add(20).ok_or("PE offset overflow")?;
    let section_table = optional
        .checked_add(optional_size)
        .ok_or("PE offset overflow")?;
    span(bytes, optional, optional_size)?;
    if optional_size < 20 {
        return Err("PE optional header too short".into());
    }
    let name = match number(bytes, optional, 2, false)? {
        0x10b => "PE32",
        0x20b => "PE32+",
        _ => return Err("unknown PE optional header magic".into()),
    };
    let mut pe_header_fields = Vec::with_capacity(10);
    for (name, relative, width) in [
        ("time_date_stamp", 4, 4),
        ("pointer_to_symbol_table", 8, 4),
        ("number_of_symbols", 12, 4),
        ("file_characteristics", 18, 2),
    ] {
        pe_header_fields.push((name, NumericField {
            offset: coff + relative,
            width,
            value: number(bytes, coff + relative, width, false)?,
            decoder: if width == 2 { "u16le" } else { "u32le" },
        }));
    }
    for (name, relative, width) in [
        ("section_alignment", 32, 4),
        ("file_alignment", 36, 4),
        ("size_of_image", 56, 4),
        ("size_of_headers", 60, 4),
        ("checksum", 64, 4),
        ("subsystem", 68, 2),
    ] {
        if optional_size >= relative + width {
            pe_header_fields.push((name, NumericField {
                offset: optional + relative,
                width,
                value: number(bytes, optional + relative, width, false)?,
                decoder: if width == 2 { "u16le" } else { "u32le" },
            }));
        }
    }
    let pe_dll_characteristics_field = if optional_size >= 72 {
        Some(NumericField {
            offset: optional + 70,
            width: 2,
            value: number(bytes, optional + 70, 2, false)?,
            decoder: "u16le",
        })
    } else {
        None
    };
    let pe_headers_size = if optional_size >= 64 {
        Some(number(bytes, optional + 60, 4, false)? as usize)
    } else {
        None
    };
    let image_base_offset = if name == "PE32" { 28 } else { 24 };
    let image_base_width = if name == "PE32" { 4 } else { 8 };
    let pe_image_base_field = if optional_size >= image_base_offset + image_base_width {
        Some(NumericField {
            offset: optional + image_base_offset,
            width: image_base_width,
            value: number(bytes, optional + image_base_offset, image_base_width, false)?,
            decoder: if name == "PE32" { "u32le" } else { "u64le" },
        })
    } else {
        None
    };
    let (directory_count_offset, export_directory_offset, import_directory_offset, pe_thunk_width) =
        if name == "PE32" {
            (92, 96, 104, 4)
        } else {
            (108, 112, 120, 8)
        };
    let pe_export_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 1 {
            return Ok(None);
        }
        if optional_size < export_directory_offset + 8 {
            return Err("PE export directory lies outside optional header".into());
        }
        let rva = number(bytes, optional + export_directory_offset, 4, false)?;
        let size = number(bytes, optional + export_directory_offset + 4, 4, false)?;
        match (rva, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE export directory".into()),
            _ => Ok(Some((rva, size))),
        }
    })();
    let pe_import_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 2 {
            return Ok(None);
        }
        if optional_size < import_directory_offset + 8 {
            return Err("PE import directory lies outside optional header".into());
        }
        let rva = number(bytes, optional + import_directory_offset, 4, false)?;
        let size = number(bytes, optional + import_directory_offset + 4, 4, false)?;
        match (rva, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE import directory".into()),
            _ => Ok(Some((rva, size))),
        }
    })();
    let pe_delay_import_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 14 {
            return Ok(None);
        }
        let directory_offset = export_directory_offset + 13 * 8;
        if optional_size < directory_offset + 8 {
            return Err("PE delay import directory lies outside optional header".into());
        }
        let rva = number(bytes, optional + directory_offset, 4, false)?;
        let size = number(bytes, optional + directory_offset + 4, 4, false)?;
        match (rva, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE delay import directory".into()),
            _ => Ok(Some((rva, size))),
        }
    })();
    let pe_relocation_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 6 {
            return Ok(None);
        }
        let relocation_offset = export_directory_offset + 5 * 8;
        if optional_size < relocation_offset + 8 {
            return Err("PE base relocation directory lies outside optional header".into());
        }
        let rva = number(bytes, optional + relocation_offset, 4, false)?;
        let size = number(bytes, optional + relocation_offset + 4, 4, false)?;
        match (rva, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE base relocation directory".into()),
            _ => Ok(Some((rva, size))),
        }
    })();
    let pe_certificate_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 5 {
            return Ok(None);
        }
        let directory_offset = export_directory_offset + 4 * 8;
        if optional_size < directory_offset + 8 {
            return Err("PE certificate directory lies outside optional header".into());
        }
        let file_offset = number(bytes, optional + directory_offset, 4, false)?;
        let size = number(bytes, optional + directory_offset + 4, 4, false)?;
        match (file_offset, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE certificate directory".into()),
            _ => Ok(Some((file_offset, size))),
        }
    })();
    let pe_debug_directory = (|| -> Result<Option<(u64, u64)>, String> {
        if optional_size < directory_count_offset + 4 {
            return Err("PE optional header has no data-directory count".into());
        }
        if number(bytes, optional + directory_count_offset, 4, false)? < 7 {
            return Ok(None);
        }
        let directory_offset = export_directory_offset + 6 * 8;
        if optional_size < directory_offset + 8 {
            return Err("PE debug directory lies outside optional header".into());
        }
        let rva = number(bytes, optional + directory_offset, 4, false)?;
        let size = number(bytes, optional + directory_offset + 4, 4, false)?;
        match (rva, size) {
            (0, 0) => Ok(None),
            (0, _) | (_, 0) => Err("incomplete PE debug directory".into()),
            _ => Ok(Some((rva, size))),
        }
    })();
    let pe_resource_directory = pe_directory_indicator(
        bytes,
        optional,
        optional_size,
        directory_count_offset,
        export_directory_offset,
        2,
        "resource",
    )
    .and_then(|field| {
        field
            .map(|field| Ok((field, number(bytes, field.offset + 4, 4, false)?)))
            .transpose()
    });
    let pe_tls_directory = pe_directory_indicator(
        bytes,
        optional,
        optional_size,
        directory_count_offset,
        export_directory_offset,
        9,
        "TLS",
    );
    let pe_clr_directory = pe_directory_indicator(
        bytes,
        optional,
        optional_size,
        directory_count_offset,
        export_directory_offset,
        14,
        "CLR",
    );
    let entry = number(bytes, optional + 16, 4, false)?;
    let table_size = usize::from(sections)
        .checked_mul(40)
        .ok_or("PE section table too large")?;
    span(bytes, section_table, table_size)?;
    let end = section_table
        .checked_add(table_size)
        .ok_or("PE offset overflow")?;
    let mut section_info = Vec::with_capacity(usize::from(sections));
    let mut declared_file_end = u64::try_from(end.max(pe_headers_size.unwrap_or(0)))
        .map_err(|_| "PE header extent outside address space")?;
    for index in 0..usize::from(sections) {
        let offset = section_table + index * 40;
        let name_bytes = span(bytes, offset, 8)?;
        let name_end = name_bytes.iter().position(|b| *b == 0).unwrap_or(8);
        let file_size = number(bytes, offset + 16, 4, false)? as usize;
        let file_offset = number(bytes, offset + 20, 4, false)? as usize;
        let section_end = file_offset
            .checked_add(file_size)
            .ok_or("PE section range overflow")?;
        if file_size > 0 {
            declared_file_end = declared_file_end.max(
                u64::try_from(section_end)
                    .map_err(|_| "PE section extent outside address space")?,
            );
        }
        let flags = number(bytes, offset + 36, 4, false)?;
        section_info.push(SectionInfo {
            name: Some(section_name(&name_bytes[..name_end])),
            virtual_size: number(bytes, offset + 8, 4, false)?,
            virtual_address: number(bytes, offset + 12, 4, false)?,
            file_size,
            file_offset,
            flags,
            flags_field: NumericField {
                offset: offset + 36,
                width: 4,
                value: flags,
                decoder: "u32le",
            },
            writable: flags & 0x8000_0000 != 0,
            executable: flags & 0x2000_0000 != 0,
            file_backed: file_size > 0,
        });
    }
    Ok(FormatReport {
        name,
        byte_order: "little-endian",
        machine,
        entry,
        entry_kind: "rva",
        sections: Some(u64::from(sections)),
        header_span: (0, end),
        declared_file_end,
        machine_field: NumericField {
            offset: coff,
            width: 2,
            value: u64::from(machine),
            decoder: "u16le",
        },
        entry_field: NumericField {
            offset: optional + 16,
            width: 4,
            value: entry,
            decoder: "u32le",
        },
        sections_field: NumericField {
            offset: coff + 2,
            width: 2,
            value: u64::from(sections),
            decoder: "u16le",
        },
        section_info,
        pe_header_fields,
        pe_dll_characteristics_field,
        elf_stack_flags_field: None,
        elf_bind_now: ElfBindNow::Unknown,
        elf_relro_segment: false,
        elf_program_headers_present: false,
        elf_load_segments: Vec::new(),
        elf_dynamic: None,
        elf_note_segments: Vec::new(),
        elf_notes: Arc::new(OnceLock::new()),
        elf_core_files: Arc::new(OnceLock::new()),
        elf_core_auxv: Arc::new(OnceLock::new()),
        elf_core_threads: Arc::new(OnceLock::new()),
        elf_file_type: 0,
        elf_section_types: Vec::new(),
        elf_dynsym_sections: Vec::new(),
        elf_symbols: Arc::new(OnceLock::new()),
        elf_symtab_sections: Vec::new(),
        elf_static_symbols: Arc::new(OnceLock::new()),
        elf_relocation_sections: Vec::new(),
        elf_relocations: Arc::new(OnceLock::new()),
        elf_needed: Arc::new(OnceLock::new()),
        pe_headers_size,
        pe_image_base_field,
        pe_import_directory,
        pe_delay_import_directory,
        pe_export_directory,
        pe_resource_directory,
        pe_resources: Arc::new(OnceLock::new()),
        pe_relocation_directory,
        pe_certificate_directory,
        pe_debug_directory,
        pe_tls_directory,
        pe_tls_callbacks: Arc::new(OnceLock::new()),
        pe_clr_directory,
        pe_clr_metadata: Arc::new(OnceLock::new()),
        pe_thunk_width,
        pe_dependencies: Arc::new(OnceLock::new()),
        pe_imports: Arc::new(OnceLock::new()),
        pe_delay_imports: Arc::new(OnceLock::new()),
        pe_delay_dependencies: Arc::new(OnceLock::new()),
        pe_exports: Arc::new(OnceLock::new()),
        pe_relocations: Arc::new(OnceLock::new()),
        pe_certificates: Arc::new(OnceLock::new()),
        pe_debug_entries: Arc::new(OnceLock::new()),
    })
}

fn scan_elf_build_id_notes(
    notes: &[u8],
    big: bool,
    total_entries: &mut usize,
    found: &mut Option<Vec<u8>>,
) -> Result<(), String> {
    let mut cursor = 0_usize;
    while cursor < notes.len() {
        if notes.len() - cursor < 12 {
            return Err("truncated ELF note header".into());
        }
        *total_entries = total_entries
            .checked_add(1)
            .ok_or("ELF note entry limit exceeded")?;
        if *total_entries > MAX_ELF_NOTE_ENTRIES {
            return Err("ELF note entry limit exceeded".into());
        }
        let name_size = number(notes, cursor, 4, big)? as usize;
        let data_size = number(notes, cursor + 4, 4, big)? as usize;
        let kind = number(notes, cursor + 8, 4, big)?;
        cursor += 12;
        let padded_name = name_size.checked_add(3).ok_or("ELF note range overflow")? & !3;
        if padded_name > notes.len() - cursor {
            return Err("truncated ELF note name".into());
        }
        let name = &notes[cursor..cursor + name_size];
        cursor += padded_name;
        let padded_data = data_size.checked_add(3).ok_or("ELF note range overflow")? & !3;
        if padded_data > notes.len() - cursor {
            return Err("truncated ELF note data".into());
        }
        let data = &notes[cursor..cursor + data_size];
        cursor += padded_data;
        if kind == 3 && name == b"GNU\0" {
            if data.is_empty() {
                return Err("ELF build ID is empty".into());
            }
            if data.len() > MAX_ELF_BUILD_ID_BYTES {
                return Err("ELF build ID exceeds 64 bytes".into());
            }
            if found.as_ref().is_some_and(|previous| previous != data) {
                return Err("conflicting ELF build IDs".into());
            }
            *found = Some(data.to_vec());
        }
    }
    Ok(())
}

fn probe_elf(bytes: &[u8]) -> Result<FormatReport, String> {
    span(bytes, 0, 16)?;
    let (name, header_size, entry_width, shoff_offset, shentsize_offset, shnum_offset) =
        match bytes[4] {
            1 => ("ELF32", 52_usize, 4_usize, 32_usize, 46_usize, 48_usize),
            2 => ("ELF64", 64_usize, 8_usize, 40_usize, 58_usize, 60_usize),
            _ => return Err("invalid ELF class".into()),
        };
    let big = match bytes[5] {
        1 => false,
        2 => true,
        _ => return Err("invalid ELF byte order".into()),
    };
    if bytes[6] != 1 {
        return Err("invalid ELF version".into());
    }
    span(bytes, 0, header_size)?;
    if number(bytes, 20, 4, big)? != 1 {
        return Err("invalid ELF header version".into());
    }
    let ehsize_offset = if entry_width == 4 { 40 } else { 52 };
    if number(bytes, ehsize_offset, 2, big)? != header_size as u64 {
        return Err("invalid ELF header size".into());
    }
    let machine = number(bytes, 18, 2, big)? as u16;
    let elf_file_type = number(bytes, 16, 2, big)? as u16;
    let entry = number(bytes, 24, entry_width, big)?;
    let shoff = usize::try_from(number(bytes, shoff_offset, entry_width, big)?)
        .map_err(|_| "ELF section table outside address space")?;
    let shentsize = number(bytes, shentsize_offset, 2, big)? as usize;
    let shnum = number(bytes, shnum_offset, 2, big)? as usize;
    let (sections, sections_field, end) = if shoff == 0 {
        if shnum != 0 {
            return Err("ELF sections without a section table".into());
        }
        (
            Some(0),
            NumericField {
                offset: shnum_offset,
                width: 2,
                value: 0,
                decoder: if big { "u16be" } else { "u16le" },
            },
            header_size,
        )
    } else {
        let expected_entry_size = if entry_width == 4 { 40 } else { 64 };
        if shentsize != expected_entry_size {
            return Err("invalid ELF section entry size".into());
        }
        let (count, sections_field) = if shnum == 0 {
            // Extended section count is stored in sh_size of section header zero.
            span(bytes, shoff, shentsize)?;
            let size_offset = if entry_width == 4 { 20 } else { 32 };
            let field_offset = shoff + size_offset;
            let value = number(bytes, field_offset, entry_width, big)?;
            let count =
                usize::try_from(value).map_err(|_| "ELF section count outside address space")?;
            (
                count,
                NumericField {
                    offset: field_offset,
                    width: entry_width,
                    value,
                    decoder: match (entry_width, big) {
                        (4, false) => "u32le",
                        (4, true) => "u32be",
                        (8, false) => "u64le",
                        _ => "u64be",
                    },
                },
            )
        } else {
            (
                shnum,
                NumericField {
                    offset: shnum_offset,
                    width: 2,
                    value: shnum as u64,
                    decoder: if big { "u16be" } else { "u16le" },
                },
            )
        };
        let table_size = count
            .checked_mul(shentsize)
            .ok_or("ELF section table too large")?;
        span(bytes, shoff, table_size)?;
        let end = shoff.checked_add(table_size).ok_or("ELF offset overflow")?;
        (Some(count as u64), sections_field, end.max(header_size))
    };
    let count = usize::try_from(sections.unwrap())
        .map_err(|_| "ELF section count outside address space")?;
    if count > MAX_SECTIONS {
        return Err(format!("ELF section count exceeds {MAX_SECTIONS}"));
    }
    let mut section_info = Vec::with_capacity(count);
    let mut declared_file_end =
        u64::try_from(end).map_err(|_| "ELF header extent outside address space")?;
    let mut name_indices = Vec::with_capacity(count);
    let mut elf_section_types = Vec::with_capacity(count);
    let mut elf_dynsym_sections = Vec::new();
    let mut elf_symtab_sections = Vec::new();
    let mut elf_relocation_sections = Vec::new();
    if count > 0 {
        let (address_at, offset_at, size_at, link_at) = if entry_width == 4 {
            (12, 16, 20, 24)
        } else {
            (16, 24, 32, 40)
        };
        for index in 0..count {
            let offset = shoff + index * shentsize;
            let kind = number(bytes, offset + 4, 4, big)?;
            elf_section_types.push(kind as u32);
            let virtual_size = number(bytes, offset + size_at, entry_width, big)?;
            let file_size = usize::try_from(virtual_size)
                .map_err(|_| "ELF section size outside address space")?;
            let file_offset = usize::try_from(number(bytes, offset + offset_at, entry_width, big)?)
                .map_err(|_| "ELF section offset outside address space")?;
            if kind == 11 || kind == 2 {
                let entry_at = if entry_width == 4 { 36 } else { 56 };
                let entry_size =
                    usize::try_from(number(bytes, offset + entry_at, entry_width, big)?)
                        .map_err(|_| "ELF symbol entry size out of range")?;
                let link = usize::try_from(number(bytes, offset + link_at, 4, big)?)
                    .map_err(|_| "ELF symbol string table index out of range")?;
                if kind == 11 {
                    elf_dynsym_sections.push((index, link, entry_size));
                } else {
                    elf_symtab_sections.push((index, link, entry_size));
                }
            }
            if kind == 4 || kind == 9 || kind == 19 {
                let entry_at = if entry_width == 4 { 36 } else { 56 };
                let entry_size =
                    usize::try_from(number(bytes, offset + entry_at, entry_width, big)?)
                        .map_err(|_| "ELF relocation entry size out of range")?;
                elf_relocation_sections.push(RelocationTable {
                    file_offset,
                    size: file_size,
                    entry_size,
                    encoding: match kind {
                        4 => RelocationEncoding::Rela,
                        9 => RelocationEncoding::Rel,
                        _ => RelocationEncoding::Relr,
                    },
                });
            }
            if index != 0 && kind != 8 {
                let section_end = file_offset
                    .checked_add(file_size)
                    .ok_or("ELF section range overflow")?;
                if file_size > 0 {
                    declared_file_end = declared_file_end.max(
                        u64::try_from(section_end)
                            .map_err(|_| "ELF section extent outside address space")?,
                    );
                }
            }
            name_indices.push(number(bytes, offset, 4, big)? as usize);
            let flags = number(bytes, offset + 8, entry_width, big)?;
            section_info.push(SectionInfo {
                name: None,
                virtual_size,
                virtual_address: number(bytes, offset + address_at, entry_width, big)?,
                file_offset,
                file_size: if index == 0 || kind == 8 {
                    0
                } else {
                    file_size
                },
                flags,
                flags_field: NumericField {
                    offset: offset + 8,
                    width: entry_width,
                    value: flags,
                    decoder: match (entry_width, big) {
                        (4, false) => "u32le",
                        (4, true) => "u32be",
                        (8, false) => "u64le",
                        (8, true) => "u64be",
                        _ => unreachable!(),
                    },
                },
                writable: flags & 1 != 0,
                executable: flags & 4 != 0,
                file_backed: index != 0 && kind != 8 && file_size > 0,
            });
        }
        let raw_name_index =
            number(bytes, if entry_width == 4 { 50 } else { 62 }, 2, big)? as usize;
        let name_section = if raw_name_index == 0xffff {
            let link_offset = shoff + link_at;
            usize::try_from(number(bytes, link_offset, 4, big)?)
                .map_err(|_| "ELF section name index outside address space")?
        } else {
            raw_name_index
        };
        if name_section >= count {
            return Err("ELF section name table index out of range".into());
        }
        if name_section != 0 {
            let table_info = &section_info[name_section];
            if let Ok(table) = span(bytes, table_info.file_offset, table_info.file_size) {
                for (info, name_index) in section_info.iter_mut().zip(name_indices) {
                    if let Some(tail) = table.get(name_index..) {
                        if let Some(end) = tail.iter().position(|b| *b == 0) {
                            info.name = Some(section_name(&tail[..end]));
                        }
                    }
                }
            }
        }
    } else if number(bytes, if entry_width == 4 { 50 } else { 62 }, 2, big)? != 0 {
        return Err("ELF section names without a section table".into());
    }
    let phoff_offset = if entry_width == 4 { 28 } else { 32 };
    let phentsize_offset = if entry_width == 4 { 42 } else { 54 };
    let phnum_offset = if entry_width == 4 { 44 } else { 56 };
    let phoff = usize::try_from(number(bytes, phoff_offset, entry_width, big)?)
        .map_err(|_| "ELF program table outside address space")?;
    let phentsize = number(bytes, phentsize_offset, 2, big)? as usize;
    let raw_phnum = number(bytes, phnum_offset, 2, big)? as usize;
    let phnum = if raw_phnum == 0xffff {
        if shoff == 0 || shentsize == 0 {
            return Err("extended ELF program count needs section header zero".into());
        }
        let info_offset = if entry_width == 4 { 28 } else { 44 };
        let info_at = shoff
            .checked_add(info_offset)
            .ok_or("ELF offset overflow")?;
        usize::try_from(number(bytes, info_at, 4, big)?)
            .map_err(|_| "ELF program count outside address space")?
    } else {
        raw_phnum
    };
    if phnum > MAX_SEGMENTS {
        return Err(format!("ELF program count exceeds {MAX_SEGMENTS}"));
    }
    let mut elf_load_segments = Vec::new();
    let mut elf_dynamic = None;
    let mut elf_note_segments = Vec::new();
    let mut elf_stack_flags_field = None;
    let mut elf_relro_segment = false;
    let mut header_end = end;
    if phnum > 0 {
        let expected_size = if entry_width == 4 { 32 } else { 56 };
        if phoff == 0 || phentsize != expected_size {
            return Err("invalid ELF program header table".into());
        }
        let table_size = phnum
            .checked_mul(phentsize)
            .ok_or("ELF program table too large")?;
        span(bytes, phoff, table_size)?;
        header_end = header_end.max(phoff.checked_add(table_size).ok_or("ELF offset overflow")?);
        declared_file_end = declared_file_end
            .max(u64::try_from(header_end).map_err(|_| "ELF header extent outside address space")?);
        for index in 0..phnum {
            let offset = phoff + index * phentsize;
            let kind = number(bytes, offset, 4, big)?;
            let (file_at, file_size_at) = if entry_width == 4 { (4, 16) } else { (8, 32) };
            let raw_file_offset = number(bytes, offset + file_at, entry_width, big)?;
            let file_size = number(bytes, offset + file_size_at, entry_width, big)?;
            if kind != 0 && file_size > 0 {
                declared_file_end = declared_file_end.max(
                    raw_file_offset
                        .checked_add(file_size)
                        .ok_or("ELF segment file range overflow")?,
                );
            }
            if kind == 0x6474_e551 {
                let flags_at = offset + if entry_width == 4 { 24 } else { 4 };
                elf_stack_flags_field = Some(NumericField {
                    offset: flags_at,
                    width: 4,
                    value: number(bytes, flags_at, 4, big)?,
                    decoder: if big { "u32be" } else { "u32le" },
                });
            }
            if kind == 0x6474_e552 {
                let size_at = offset + if entry_width == 4 { 20 } else { 40 };
                elf_relro_segment |= number(bytes, size_at, entry_width, big)? > 0;
            }
            if kind == 4 && file_size > 0 {
                elf_note_segments.push((raw_file_offset, file_size));
            }
            if kind != 1 && kind != 2 {
                continue;
            }
            let (va_at, memory_size_at) = if entry_width == 4 { (8, 20) } else { (16, 40) };
            let file_offset = usize::try_from(raw_file_offset)
                .map_err(|_| "ELF segment file offset outside address space")?;
            let virtual_address = number(bytes, offset + va_at, entry_width, big)?;
            let memory_size = number(bytes, offset + memory_size_at, entry_width, big)?;
            let flags_at = if entry_width == 4 { 24 } else { 4 };
            let flags = number(bytes, offset + flags_at, 4, big)? as u32;
            (file_offset as u64)
                .checked_add(file_size)
                .ok_or("ELF segment file range overflow")?;
            if kind == 1 {
                if file_size > memory_size {
                    return Err("ELF load segment file size exceeds memory size".into());
                }
                let virtual_end = virtual_address
                    .checked_add(memory_size)
                    .ok_or("ELF segment VA overflow")?;
                if entry_width == 4 && virtual_end > u64::from(u32::MAX) + 1 {
                    return Err("ELF load segment outside ELF32 address space".into());
                }
                elf_load_segments.push(LoadSegment {
                    file_offset,
                    file_size,
                    virtual_address,
                    memory_size,
                    flags,
                });
            } else if elf_dynamic.replace((file_offset, file_size)).is_some() {
                return Err("multiple ELF PT_DYNAMIC segments".into());
            }
        }
    }
    Ok(FormatReport {
        name,
        byte_order: if big { "big-endian" } else { "little-endian" },
        machine,
        entry,
        entry_kind: "va",
        sections,
        header_span: (0, header_end),
        declared_file_end,
        machine_field: NumericField {
            offset: 18,
            width: 2,
            value: u64::from(machine),
            decoder: if big { "u16be" } else { "u16le" },
        },
        entry_field: NumericField {
            offset: 24,
            width: entry_width,
            value: entry,
            decoder: match (entry_width, big) {
                (4, false) => "u32le",
                (4, true) => "u32be",
                (8, false) => "u64le",
                _ => "u64be",
            },
        },
        sections_field,
        section_info,
        pe_header_fields: Vec::new(),
        pe_dll_characteristics_field: None,
        elf_stack_flags_field,
        elf_bind_now: parse_elf_bind_now(bytes, elf_dynamic, entry_width, big),
        elf_relro_segment,
        elf_program_headers_present: phnum > 0,
        elf_load_segments,
        elf_dynamic,
        elf_note_segments,
        elf_notes: Arc::new(OnceLock::new()),
        elf_core_files: Arc::new(OnceLock::new()),
        elf_core_auxv: Arc::new(OnceLock::new()),
        elf_core_threads: Arc::new(OnceLock::new()),
        elf_file_type,
        elf_section_types,
        elf_dynsym_sections,
        elf_symbols: Arc::new(OnceLock::new()),
        elf_symtab_sections,
        elf_static_symbols: Arc::new(OnceLock::new()),
        elf_relocation_sections,
        elf_relocations: Arc::new(OnceLock::new()),
        elf_needed: Arc::new(OnceLock::new()),
        pe_headers_size: None,
        pe_image_base_field: None,
        pe_import_directory: Ok(None),
        pe_delay_import_directory: Ok(None),
        pe_export_directory: Ok(None),
        pe_resource_directory: Ok(None),
        pe_resources: Arc::new(OnceLock::new()),
        pe_relocation_directory: Ok(None),
        pe_certificate_directory: Ok(None),
        pe_debug_directory: Ok(None),
        pe_tls_directory: Ok(None),
        pe_tls_callbacks: Arc::new(OnceLock::new()),
        pe_clr_directory: Ok(None),
        pe_clr_metadata: Arc::new(OnceLock::new()),
        pe_thunk_width: 0,
        pe_dependencies: Arc::new(OnceLock::new()),
        pe_imports: Arc::new(OnceLock::new()),
        pe_delay_imports: Arc::new(OnceLock::new()),
        pe_delay_dependencies: Arc::new(OnceLock::new()),
        pe_exports: Arc::new(OnceLock::new()),
        pe_relocations: Arc::new(OnceLock::new()),
        pe_certificates: Arc::new(OnceLock::new()),
        pe_debug_entries: Arc::new(OnceLock::new()),
    })
}

#[cfg(test)]
mod tests {
    use super::{dependency_fingerprint_records, import_fingerprint_records, probe, section_name, ImportInfo};
    use std::panic::{catch_unwind, AssertUnwindSafe};

    fn exercise_mutated_format(bytes: &[u8]) {
        if let Ok(report) = probe(bytes) {
            let _ = report.summary();
            let _ = report.overlay_range(bytes.len());
            let _ = report.field("entry");
            let _ = report.section(0);
            let _ = report.dependencies(bytes);
            let _ = report.dependency_fingerprint(bytes);
            for name in [
                "pe.dynamic_base",
                "pe.nx_compat",
                "pe.guard_cf",
                "pe.high_entropy_va",
                "elf.et_dyn",
                "elf.gnu_stack_nx",
                "elf.gnu_relro",
                "elf.bind_now",
                "elf.relro_now",
                "elf.load_rwx",
            ] {
                let _ = report.signal(name);
            }
            if report.name.starts_with("PE") {
                let _ = report.certificates(bytes);
                let _ = report.imports(bytes);
                let _ = report.delay_imports(bytes);
                let _ = report.import_fingerprint(bytes);
                let _ = report.delay_dependencies(bytes);
                let _ = report.exports(bytes);
                let _ = report.relocations(bytes);
                for rva in [0, 1, 0x1000, u64::from(u32::MAX)] {
                    let _ = report.pe_rva_range(bytes.len(), rva, 1);
                }
            } else {
                let _ = report.relocations(bytes);
                let _ = report.dynamic_symbols(bytes);
                for va in [0, 1, report.entry, u64::MAX] {
                    let _ = report.elf_va_range(bytes.len(), va, 1);
                }
                let _ = report.needed_libraries(bytes);
            }
        }
    }

    fn elf64_with_needed() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x200];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x400100_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400100_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[120..124].copy_from_slice(&2_u32.to_le_bytes());
        bytes[128..136].copy_from_slice(&0x120_u64.to_le_bytes());
        bytes[136..144].copy_from_slice(&0x400120_u64.to_le_bytes());
        bytes[152..160].copy_from_slice(&80_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&80_u64.to_le_bytes());
        for (index, (tag, value)) in [(5, 0x400180), (10, 32), (1, 1), (1, 11), (0, 0)]
            .into_iter()
            .enumerate()
        {
            let offset = 0x120 + index * 16;
            bytes[offset..offset + 8].copy_from_slice(&(tag as u64).to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&(value as u64).to_le_bytes());
        }
        bytes[0x180..0x195].copy_from_slice(b"\0libc.so.6\0libm.so.6\0");
        bytes
    }

    fn elf64_with_dynsym(sections: bool, gnu_only: bool) -> Vec<u8> {
        let mut bytes = elf64_with_needed();
        bytes.resize(0x500, 0);
        bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[96..104].copy_from_slice(&0x400_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&0x400_u64.to_le_bytes());
        bytes[152..160].copy_from_slice(&112_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&112_u64.to_le_bytes());
        let hash_tag = if gnu_only { 0x6fff_fef5 } else { 4 };
        let hash_va = if gnu_only { 0x400320 } else { 0x400300 };
        for (index, (tag, value)) in [
            (6_u64, 0x400200_u64),
            (11, 24),
            (5, 0x400280),
            (10, 14),
            (hash_tag, hash_va),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 0x120 + index * 16;
            bytes[base..base + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[base + 8..base + 16].copy_from_slice(&value.to_le_bytes());
        }
        for (index, (name, info, section, address, size)) in [
            (0_u32, 0_u8, 0_u16, 0_u64, 0_u64),
            (1, 0x12, 0, 0, 0),
            (6, 0x12, 1, 0x401000, 12),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 0x200 + index * 24;
            bytes[base..base + 4].copy_from_slice(&name.to_le_bytes());
            bytes[base + 4] = info;
            bytes[base + 6..base + 8].copy_from_slice(&section.to_le_bytes());
            bytes[base + 8..base + 16].copy_from_slice(&address.to_le_bytes());
            bytes[base + 16..base + 24].copy_from_slice(&size.to_le_bytes());
        }
        bytes[0x280..0x28e].copy_from_slice(b"\0puts\0inspect\0");
        bytes[0x300..0x304].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&3_u32.to_le_bytes());
        bytes[0x308..0x30c].copy_from_slice(&1_u32.to_le_bytes());
        for (index, value) in [1_u32, 1, 1, 5].into_iter().enumerate() {
            bytes[0x320 + index * 4..0x324 + index * 4].copy_from_slice(&value.to_le_bytes());
        }
        bytes[0x338..0x33c].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x33c..0x340].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[0x340..0x344].copy_from_slice(&0x101_u32.to_le_bytes());
        if sections {
            bytes[40..48].copy_from_slice(&0x380_u64.to_le_bytes());
            bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
            bytes[60..62].copy_from_slice(&3_u16.to_le_bytes());
            let dynsym = 0x380 + 64;
            bytes[dynsym + 4..dynsym + 8].copy_from_slice(&11_u32.to_le_bytes());
            bytes[dynsym + 24..dynsym + 32].copy_from_slice(&0x200_u64.to_le_bytes());
            bytes[dynsym + 32..dynsym + 40].copy_from_slice(&72_u64.to_le_bytes());
            bytes[dynsym + 40..dynsym + 44].copy_from_slice(&2_u32.to_le_bytes());
            bytes[dynsym + 56..dynsym + 64].copy_from_slice(&24_u64.to_le_bytes());
            let dynstr = 0x380 + 128;
            bytes[dynstr + 4..dynstr + 8].copy_from_slice(&3_u32.to_le_bytes());
            bytes[dynstr + 24..dynstr + 32].copy_from_slice(&0x280_u64.to_le_bytes());
            bytes[dynstr + 32..dynstr + 40].copy_from_slice(&14_u64.to_le_bytes());
        }
        bytes
    }

    fn elf32_be_with_dynsym() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x300];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[1, 2, 1]);
        bytes[16..18].copy_from_slice(&3_u16.to_be_bytes());
        bytes[18..20].copy_from_slice(&3_u16.to_be_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&52_u32.to_be_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_be_bytes());
        bytes[42..44].copy_from_slice(&32_u16.to_be_bytes());
        bytes[44..46].copy_from_slice(&2_u16.to_be_bytes());
        for (index, (kind, offset, va, size)) in [
            (1_u32, 0x100_u32, 0x1000_u32, 0x200_u32),
            (2, 0x120, 0x1020, 48),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 52 + index * 32;
            bytes[base..base + 4].copy_from_slice(&kind.to_be_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&offset.to_be_bytes());
            bytes[base + 8..base + 12].copy_from_slice(&va.to_be_bytes());
            bytes[base + 16..base + 20].copy_from_slice(&size.to_be_bytes());
            bytes[base + 20..base + 24].copy_from_slice(&size.to_be_bytes());
            bytes[base + 24..base + 28].copy_from_slice(&5_u32.to_be_bytes());
        }
        for (index, (tag, value)) in [
            (6_u32, 0x1080_u32),
            (11, 16),
            (5, 0x10c0),
            (10, 14),
            (4, 0x10e0),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let base = 0x120 + index * 8;
            bytes[base..base + 4].copy_from_slice(&tag.to_be_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&value.to_be_bytes());
        }
        for (index, (name, section, address)) in [(0_u32, 0_u16, 0_u32), (1, 0, 0), (6, 1, 0x2000)]
            .into_iter()
            .enumerate()
        {
            let base = 0x180 + index * 16;
            bytes[base..base + 4].copy_from_slice(&name.to_be_bytes());
            bytes[base + 4..base + 8].copy_from_slice(&address.to_be_bytes());
            bytes[base + 12] = if index == 0 { 0 } else { 0x12 };
            bytes[base + 14..base + 16].copy_from_slice(&section.to_be_bytes());
        }
        bytes[0x1c0..0x1ce].copy_from_slice(b"\0puts\0inspect\0");
        bytes[0x1e0..0x1e4].copy_from_slice(&1_u32.to_be_bytes());
        bytes[0x1e4..0x1e8].copy_from_slice(&3_u32.to_be_bytes());
        bytes
    }

    #[test]
    fn elf_dynamic_symbols_follow_sections_sysv_and_gnu_hash() {
        for (sections, gnu_only) in [(true, false), (false, false), (false, true)] {
            let bytes = elf64_with_dynsym(sections, gnu_only);
            let report = probe(&bytes).unwrap();
            let symbols = report.dynamic_symbols(&bytes).unwrap();
            assert_eq!(symbols.len(), 3);
            assert_eq!(symbols[0].name, "");
            assert_eq!(symbols[1].name, "puts");
            assert_eq!(symbols[1].role(), "undefined");
            assert_eq!(symbols[1].type_name(), "function");
            assert_eq!(symbols[2].name, "inspect");
            assert_eq!(symbols[2].role(), "exported");
            assert_eq!(symbols[2].address, 0x401000);
            assert_eq!(symbols[2].size, 12);
        }
        let bytes = elf32_be_with_dynsym();
        let report = probe(&bytes).unwrap();
        let symbols = report.dynamic_symbols(&bytes).unwrap();
        assert_eq!(report.name, "ELF32");
        assert_eq!(report.byte_order, "big-endian");
        assert_eq!(symbols.len(), 3);
        assert_eq!(symbols[1].name, "puts");
        assert_eq!(symbols[2].name, "inspect");
        assert_eq!(symbols[2].address, 0x2000);
    }

    #[test]
    fn symbol_lookup_uses_defined_ranges_and_nearest_start() {
        let mut bytes = elf64_with_dynsym(true, false);
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_at_address(&bytes, 0x401005, false).unwrap(),
            2
        );
        let bias = 0x8000_0000_0000_0000_u64;
        assert_eq!(
            report
                .symbol_at_address_at(&bytes, bias, bias + 0x401005, false)
                .unwrap(),
            2
        );
        assert_eq!(
            report
                .symbol_at_address_at(&bytes, bias, bias - 1, false)
                .unwrap_err(),
            "ELF VA is below load bias"
        );
        assert_eq!(
            report
                .symbol_at_address(&bytes, 0x40100c, false)
                .unwrap_err(),
            "no ELF symbol covers address"
        );
        assert_eq!(
            report.symbol_at_address(&bytes, 0, false).unwrap_err(),
            "no ELF symbol covers address"
        );

        let second = 0x200 + 24;
        bytes[second + 6..second + 8].copy_from_slice(&1_u16.to_le_bytes());
        bytes[second + 8..second + 16].copy_from_slice(&0x401004_u64.to_le_bytes());
        bytes[second + 16..second + 24].copy_from_slice(&4_u64.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_at_address(&bytes, 0x401005, false).unwrap(),
            1
        );
        assert_eq!(
            report.symbol_at_address(&bytes, 0x401008, false).unwrap(),
            2
        );

        bytes[second + 16..second + 24].copy_from_slice(&0_u64.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_at_address(&bytes, 0x401004, false).unwrap(),
            1
        );
        assert_eq!(
            report.symbol_at_address(&bytes, 0x401005, false).unwrap(),
            2
        );

        bytes[16..18].copy_from_slice(&1_u16.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report
                .symbol_at_address(&bytes, 0x401005, false)
                .unwrap_err(),
            "symbol address lookup is unavailable for relocatable ELF"
        );
    }

    #[test]
    fn symbol_view_requires_defined_file_backed_bytes() {
        let mut bytes = elf64_with_dynsym(true, false);
        let address_at = 0x200 + 2 * 24 + 8;
        bytes[address_at..address_at + 8].copy_from_slice(&0x400350_u64.to_le_bytes());
        bytes[0x350..0x35c].copy_from_slice(&[0x90; 12]);
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_view_range(&bytes, 2, false).unwrap(),
            (0x350, 0x35c, 0x400350)
        );
        assert_eq!(
            report.symbol_view_range(&bytes, 1, false).unwrap_err(),
            "ELF symbol is undefined"
        );
        assert_eq!(
            report.symbol_view_range(&bytes, 3, false).unwrap_err(),
            "dynamic symbol index out of range"
        );

        bytes[0x200 + 2 * 24 + 16..0x200 + 2 * 24 + 24].copy_from_slice(&0_u64.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_view_range(&bytes, 2, false).unwrap_err(),
            "ELF symbol size is zero"
        );

        bytes[16..18].copy_from_slice(&1_u16.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.symbol_view_range(&bytes, 2, false).unwrap_err(),
            "symbol view is unavailable for relocatable ELF"
        );
    }

    #[test]
    fn elf_dynamic_symbols_reject_bad_links_names_and_missing_counts() {
        let mut bad_link = elf64_with_dynsym(true, false);
        bad_link[0x3e8..0x3ec].copy_from_slice(&3_u32.to_le_bytes());
        let report = probe(&bad_link).unwrap();
        assert!(report
            .dynamic_symbols(&bad_link)
            .unwrap_err()
            .contains("SHT_STRTAB"));

        let mut bad_name = elf64_with_dynsym(true, false);
        bad_name[0x218..0x21c].copy_from_slice(&100_u32.to_le_bytes());
        let report = probe(&bad_name).unwrap();
        assert!(report
            .dynamic_symbols(&bad_name)
            .unwrap_err()
            .contains("name offset"));

        let mut no_hash = elf64_with_dynsym(false, false);
        no_hash[0x160..0x168].copy_from_slice(&42_u64.to_le_bytes());
        let report = probe(&no_hash).unwrap();
        assert!(report
            .dynamic_symbols(&no_hash)
            .unwrap_err()
            .contains("DT_HASH"));

        let mut bad_chain = elf64_with_dynsym(false, true);
        bad_chain[0x340..0x344].copy_from_slice(&0x100_u32.to_le_bytes());
        let report = probe(&bad_chain).unwrap();
        assert!(report.dynamic_symbols(&bad_chain).is_err());

        let mut bad_buckets = elf64_with_dynsym(false, true);
        bad_buckets[0x320..0x324].copy_from_slice(&2_u32.to_le_bytes());
        bad_buckets[0x338..0x33c].copy_from_slice(&2_u32.to_le_bytes());
        bad_buckets[0x33c..0x340].copy_from_slice(&1_u32.to_le_bytes());
        let report = probe(&bad_buckets).unwrap();
        assert!(report
            .dynamic_symbols(&bad_buckets)
            .unwrap_err()
            .contains("out of order"));
    }

    fn elf64_with_relocations(sections: bool) -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x400];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&2_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x400100_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&0x200_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&0x200_u64.to_le_bytes());
        bytes[120..124].copy_from_slice(&2_u32.to_le_bytes());
        bytes[128..136].copy_from_slice(&0x120_u64.to_le_bytes());
        bytes[136..144].copy_from_slice(&0x400120_u64.to_le_bytes());
        bytes[152..160].copy_from_slice(&128_u64.to_le_bytes());
        bytes[160..168].copy_from_slice(&128_u64.to_le_bytes());
        for (index, (tag, value)) in [
            (7_u64, 0x400200_u64),
            (8, 48),
            (9, 24),
            (23, 0x400230),
            (2, 24),
            (20, 7),
            (0, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let offset = 0x120 + index * 16;
            bytes[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
        }
        for (index, (address, info, addend)) in [
            (0x404000_u64, 8_u64, 0x1234_i64),
            (0x404008, (1_u64 << 32) | 6, -4),
            (0x404010, (2_u64 << 32) | 7, 0),
        ]
        .into_iter()
        .enumerate()
        {
            let offset = 0x200 + index * 24;
            bytes[offset..offset + 8].copy_from_slice(&address.to_le_bytes());
            bytes[offset + 8..offset + 16].copy_from_slice(&info.to_le_bytes());
            bytes[offset + 16..offset + 24].copy_from_slice(&addend.to_le_bytes());
        }
        if sections {
            bytes[40..48].copy_from_slice(&0x300_u64.to_le_bytes());
            bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
            bytes[60..62].copy_from_slice(&3_u16.to_le_bytes());
            for (index, (offset, size)) in
                [(0x200_u64, 48_u64), (0x230, 24)].into_iter().enumerate()
            {
                let base = 0x340 + index * 64;
                bytes[base + 4..base + 8].copy_from_slice(&4_u32.to_le_bytes());
                bytes[base + 24..base + 32].copy_from_slice(&offset.to_le_bytes());
                bytes[base + 32..base + 40].copy_from_slice(&size.to_le_bytes());
                bytes[base + 56..base + 64].copy_from_slice(&24_u64.to_le_bytes());
            }
        }
        bytes
    }

    fn elf64_with_relr(section: bool, dynamic: bool) -> Vec<u8> {
        let mut bytes = elf64_with_relocations(section);
        bytes.resize(0x500, 0);
        for (index, entry) in [0x405000_u64, 0b1011, 0b101].into_iter().enumerate() {
            bytes[0x280 + index * 8..0x288 + index * 8].copy_from_slice(&entry.to_le_bytes());
        }
        if section {
            bytes[60..62].copy_from_slice(&4_u16.to_le_bytes());
            let base = 0x3c0;
            bytes[base + 4..base + 8].copy_from_slice(&19_u32.to_le_bytes());
            bytes[base + 24..base + 32].copy_from_slice(&0x280_u64.to_le_bytes());
            bytes[base + 32..base + 40].copy_from_slice(&24_u64.to_le_bytes());
            bytes[base + 56..base + 64].copy_from_slice(&8_u64.to_le_bytes());
        }
        if dynamic {
            bytes[152..160].copy_from_slice(&160_u64.to_le_bytes());
            bytes[160..168].copy_from_slice(&160_u64.to_le_bytes());
            for (index, (tag, value)) in [(36_u64, 0x400280_u64), (35, 24), (37, 8), (0, 0)]
                .into_iter()
                .enumerate()
            {
                let offset = 0x120 + (6 + index) * 16;
                bytes[offset..offset + 8].copy_from_slice(&tag.to_le_bytes());
                bytes[offset + 8..offset + 16].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes
    }

    #[test]
    fn elf64_relocations_follow_sections_or_dynamic_tables() {
        for sections in [false, true] {
            let bytes = elf64_with_relocations(sections);
            let report = probe(&bytes).unwrap();
            let relocations = report.relocations(&bytes).unwrap();
            assert_eq!(relocations.len(), 3);
            assert_eq!(report.relocation_location(), "va");
            assert_eq!(report.relocation_kind(8), "R_X86_64_RELATIVE");
            assert_eq!(relocations[0].address, 0x404000);
            assert_eq!(relocations[0].kind, 8);
            assert_eq!(relocations[0].symbol, Some(0));
            assert_eq!(relocations[0].addend, Some(0x1234));
            assert_eq!(relocations[1].kind, 6);
            assert_eq!(relocations[1].symbol, Some(1));
            assert_eq!(relocations[1].addend, Some(-4));
            assert_eq!(relocations[2].kind, 7);
            assert_eq!(relocations[2].symbol, Some(2));
        }
    }

    #[test]
    fn relocation_labels_follow_elf_machine_and_keep_unknown_codes_unknown() {
        let mut report = probe(&elf64_with_relocations(false)).unwrap();
        for (machine, kind, expected) in [
            (3, 1, "R_386_32"),
            (3, 42, "R_386_IRELATIVE"),
            (40, 28, "R_ARM_CALL"),
            (62, 37, "R_X86_64_IRELATIVE"),
            (183, 1027, "R_AARCH64_RELATIVE"),
            (183, 283, "R_AARCH64_CALL26"),
            (243, 3, "R_RISCV_RELATIVE"),
            (243, 19, "R_RISCV_CALL_PLT"),
            (243, 1027, "unknown"),
            (0xffff, 1, "unknown"),
        ] {
            report.machine = machine;
            assert_eq!(report.relocation_kind(kind), expected);
        }
    }

    #[test]
    fn elf_relocations_reject_incomplete_tables() {
        let mut malformed = elf64_with_relocations(false);
        malformed[0x120 + 2 * 16 + 8..0x120 + 2 * 16 + 16].copy_from_slice(&8_u64.to_le_bytes());
        assert_eq!(
            probe(&malformed)
                .unwrap()
                .relocations(&malformed)
                .unwrap_err(),
            "invalid ELF relocation entry size"
        );
        let bytes = elf64_with_relocations(false);
        let truncated = &bytes[..0x230];
        assert!(probe(truncated).unwrap().relocations(truncated).is_err());
    }

    #[test]
    fn elf64_relr_decodes_sections_and_dynamic_tables_once() {
        for (section, dynamic) in [(true, false), (false, true), (true, true)] {
            let bytes = elf64_with_relr(section, dynamic);
            let report = probe(&bytes).unwrap();
            let relocations = report.relocations(&bytes).unwrap();
            assert_eq!(relocations.len(), 7);
            assert_eq!(
                relocations
                    .iter()
                    .filter(|entry| entry.relr)
                    .map(|entry| entry.address)
                    .collect::<Vec<_>>(),
                [0x405000, 0x405008, 0x405018, 0x405208]
            );
            assert_eq!(report.relocation_label(&relocations[3]), "RELR_RELATIVE");
            assert_eq!(relocations[3].symbol, None);
            assert_eq!(relocations[3].addend, None);
        }
    }

    #[test]
    fn elf64_relr_rejects_malformed_tables() {
        let mut bytes = elf64_with_relr(false, true);
        bytes[0x280..0x288].copy_from_slice(&3_u64.to_le_bytes());
        assert_eq!(
            probe(&bytes).unwrap().relocations(&bytes).unwrap_err(),
            "ELF RELR bitmap without address"
        );
        let mut bytes = elf64_with_relr(true, false);
        bytes[0x3f8..0x400].copy_from_slice(&16_u64.to_le_bytes());
        assert_eq!(
            probe(&bytes).unwrap().relocations(&bytes).unwrap_err(),
            "invalid ELF relocation entry size"
        );
        let mut bytes = elf64_with_relr(false, true);
        bytes[0x1a0..0x1a8].copy_from_slice(&0_u64.to_le_bytes());
        assert_eq!(
            probe(&bytes).unwrap().relocations(&bytes).unwrap_err(),
            "incomplete ELF RELR dynamic table"
        );
    }

    #[test]
    fn elf32_relr_decodes_both_byte_orders() {
        fn put(bytes: &mut [u8], offset: usize, value: u32, big: bool) {
            let encoded = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            bytes[offset..offset + 4].copy_from_slice(&encoded);
        }
        fn put16(bytes: &mut [u8], offset: usize, value: u16, big: bool) {
            let encoded = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            bytes[offset..offset + 2].copy_from_slice(&encoded);
        }
        for big in [false, true] {
            let mut bytes = vec![0_u8; 0x200];
            bytes[0..4].copy_from_slice(b"\x7fELF");
            bytes[4..7].copy_from_slice(&[1, if big { 2 } else { 1 }, 1]);
            put16(&mut bytes, 16, 3, big);
            put16(&mut bytes, 18, 3, big);
            put(&mut bytes, 20, 1, big);
            put(&mut bytes, 32, 0x80, big);
            put16(&mut bytes, 40, 52, big);
            put16(&mut bytes, 46, 40, big);
            put16(&mut bytes, 48, 2, big);
            put(&mut bytes, 0xa8 + 4, 19, big);
            put(&mut bytes, 0xa8 + 16, 0x150, big);
            put(&mut bytes, 0xa8 + 20, 12, big);
            put(&mut bytes, 0xa8 + 36, 4, big);
            for (index, entry) in [0x1000, 0b1011, 0b101].into_iter().enumerate() {
                put(&mut bytes, 0x150 + index * 4, entry, big);
            }
            let report = probe(&bytes).unwrap();
            assert_eq!(
                report
                    .relocations(&bytes)
                    .unwrap()
                    .iter()
                    .map(|entry| entry.address)
                    .collect::<Vec<_>>(),
                [0x1000, 0x1004, 0x100c, 0x1084]
            );
        }
    }

    #[test]
    fn elf32_rel_and_rela_support_both_byte_orders() {
        fn put(bytes: &mut [u8], offset: usize, value: u64, width: usize, big: bool) {
            let word = if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            };
            let range = if big { 8 - width..8 } else { 0..width };
            bytes[offset..offset + width].copy_from_slice(&word[range]);
        }
        for big in [false, true] {
            for rela in [false, true] {
                let mut bytes = vec![0_u8; 0x200];
                bytes[0..4].copy_from_slice(b"\x7fELF");
                bytes[4..7].copy_from_slice(&[1, if big { 2 } else { 1 }, 1]);
                put(&mut bytes, 16, 1, 2, big);
                put(&mut bytes, 18, 3, 2, big);
                put(&mut bytes, 20, 1, 4, big);
                put(&mut bytes, 32, 0x80, 4, big);
                put(&mut bytes, 40, 52, 2, big);
                put(&mut bytes, 46, 40, 2, big);
                put(&mut bytes, 48, 2, 2, big);
                let section = 0xa8;
                let entry_size = if rela { 12 } else { 8 };
                put(&mut bytes, section + 4, if rela { 4 } else { 9 }, 4, big);
                put(&mut bytes, section + 16, 0x150, 4, big);
                put(&mut bytes, section + 20, entry_size, 4, big);
                put(&mut bytes, section + 36, entry_size, 4, big);
                put(&mut bytes, 0x150, 0x10, 4, big);
                put(&mut bytes, 0x154, (2 << 8) | 1, 4, big);
                if rela {
                    put(&mut bytes, 0x158, u64::from(u32::MAX - 3), 4, big);
                }
                let report = probe(&bytes).unwrap();
                let relocations = report.relocations(&bytes).unwrap();
                assert_eq!(report.relocation_location(), "section_offset");
                assert_eq!(relocations.len(), 1);
                assert_eq!(relocations[0].address, 0x10);
                assert_eq!(relocations[0].kind, 1);
                assert_eq!(relocations[0].symbol, Some(2));
                assert_eq!(relocations[0].addend, rela.then_some(-4));
            }
        }
    }

    #[test]
    fn elf_needed_libraries_follow_dynamic_string_table() {
        let bytes = elf64_with_needed();
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.needed_libraries(&bytes).unwrap(),
            ["libc.so.6", "libm.so.6"]
        );
        assert_eq!(report.needed_libraries(&bytes).unwrap().len(), 2);
        let mut invalid = bytes.clone();
        invalid[0x120 + 3 * 16 + 8..0x120 + 3 * 16 + 16].copy_from_slice(&99_u64.to_le_bytes());
        assert_eq!(
            probe(&invalid)
                .unwrap()
                .needed_libraries(&invalid)
                .unwrap_err(),
            "ELF needed name offset out of range"
        );
        let mut unterminated = bytes.clone();
        unterminated[0x120 + 4 * 16..0x120 + 4 * 16 + 8].copy_from_slice(&1_u64.to_le_bytes());
        assert_eq!(
            probe(&unterminated)
                .unwrap()
                .needed_libraries(&unterminated)
                .unwrap_err(),
            "ELF dynamic table has no DT_NULL terminator"
        );
        let short = &bytes[..0x150];
        assert!(probe(short).unwrap().needed_libraries(short).is_err());
        assert_eq!(
            report.dependencies(&bytes).unwrap(),
            ["libc.so.6", "libm.so.6"]
        );
    }

    fn elf64_with_load() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x200];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        bytes[80..88].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[96..104].copy_from_slice(&16_u64.to_le_bytes());
        bytes[104..112].copy_from_slice(&32_u64.to_le_bytes());
        bytes[0x100..0x104].copy_from_slice(b"GAK\0");
        bytes
    }

    #[test]
    fn elf_load_segment_fields_are_bounded_and_preserve_declared_values() {
        let bytes = elf64_with_load();
        let report = probe(&bytes).unwrap();
        assert_eq!(report.load_count().unwrap(), 1);
        assert_eq!(report.load_field_u64(0, "load_offset_u64").unwrap(), 0x100);
        assert_eq!(report.load_field_u64(0, "load_file_size_u64").unwrap(), 16);
        assert_eq!(report.load_field_u64(0, "load_address_u64").unwrap(), 0x401000);
        assert_eq!(report.load_field_u64(0, "load_memory_size_u64").unwrap(), 32);
        assert_eq!(report.load_field_u64(0, "load_flags_u64").unwrap(), 5);
        assert_eq!(report.load_index_at_address(0x401000).unwrap(), 0);
        assert_eq!(report.load_index_at_address(0x401010).unwrap(), 0);
        assert_eq!(report.load_index_at_address(0x40101f).unwrap(), 0);
        assert_eq!(
            report.load_index_at_address(0x401020).unwrap_err(),
            "no ELF load segment covers address"
        );
        assert_eq!(
            report.load_index_at_address(u64::MAX).unwrap_err(),
            "no ELF load segment covers address"
        );
        assert_eq!(report.load_data_range(bytes.len(), 0).unwrap(), (0x100, 0x110, 0x401000));
        assert!(report.load_data_range(0x108, 0).unwrap_err().contains("captured Source"));
        assert!(report.load_field_u64(1, "load_address_u64").unwrap_err().contains("index"));
        assert!(report.load_data_range(bytes.len(), 1).unwrap_err().contains("index"));
        let mut empty = bytes;
        empty[96..104].fill(0);
        assert!(probe(&empty).unwrap().load_data_range(empty.len(), 0)
            .unwrap_err().contains("no file-backed bytes"));
    }

    #[test]
    fn elf_overlay_starts_after_all_declared_file_ranges() {
        let mut bytes = elf64_with_load();
        bytes.truncate(0x110);
        let report = probe(&bytes).unwrap();
        assert_eq!(report.overlay_range(bytes.len()).unwrap(), (0x110, 0x110));
        bytes.extend_from_slice(b"TAIL");
        assert_eq!(
            probe(&bytes).unwrap().overlay_range(bytes.len()).unwrap(),
            (0x110, 0x114)
        );

        let short = &bytes[..0x10f];
        assert_eq!(
            probe(short)
                .unwrap()
                .overlay_range(short.len())
                .unwrap_err(),
            "declared binary extent outside captured Source"
        );

        // A PT_NOTE after PT_LOAD is still declared file content, not an overlay.
        let mut noted = bytes;
        noted[56..58].copy_from_slice(&2_u16.to_le_bytes());
        noted[120..124].copy_from_slice(&4_u32.to_le_bytes());
        noted[128..136].copy_from_slice(&0x112_u64.to_le_bytes());
        noted[152..160].copy_from_slice(&2_u64.to_le_bytes());
        assert_eq!(
            probe(&noted).unwrap().overlay_range(noted.len()).unwrap(),
            (0x114, 0x114)
        );
    }

    #[test]
    fn elf32_big_endian_load_segment_maps_entry_bytes() {
        let mut bytes = vec![0_u8; 0x200];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[1, 2, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[24..28].copy_from_slice(&0x0804_8000_u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&52_u32.to_be_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_be_bytes());
        bytes[42..44].copy_from_slice(&32_u16.to_be_bytes());
        bytes[44..46].copy_from_slice(&1_u16.to_be_bytes());
        bytes[52..56].copy_from_slice(&1_u32.to_be_bytes());
        bytes[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
        bytes[60..64].copy_from_slice(&0x0804_8000_u32.to_be_bytes());
        bytes[68..72].copy_from_slice(&4_u32.to_be_bytes());
        bytes[72..76].copy_from_slice(&8_u32.to_be_bytes());
        bytes[0x100..0x104].copy_from_slice(b"GAK\0");
        let report = probe(&bytes).unwrap();
        assert_eq!(report.entry, 0x0804_8000);
        assert_eq!(report.header_span, (0, 84));
        assert_eq!(
            report.elf_va_range(bytes.len(), report.entry, 4).unwrap(),
            (0x100, 0x104)
        );
        assert_eq!(
            report.elf_offset_va(bytes.len(), 0x100).unwrap(),
            report.entry
        );
        assert!(report.elf_offset_va(bytes.len(), 0x110).is_err());
        let mut overflow = bytes;
        overflow[60..64].copy_from_slice(&0xffff_fff0_u32.to_be_bytes());
        overflow[72..76].copy_from_slice(&32_u32.to_be_bytes());
        assert_eq!(
            probe(&overflow).err().unwrap(),
            "ELF load segment outside ELF32 address space"
        );
    }

    #[test]
    fn elf_load_segments_map_only_captured_file_bytes() {
        let bytes = elf64_with_load();
        let report = probe(&bytes).unwrap();
        assert_eq!(report.header_span, (0, 120));
        assert_eq!(
            report.elf_va_range(bytes.len(), report.entry, 4).unwrap(),
            (0x100, 0x104)
        );
        assert_eq!(
            report.elf_va_range(bytes.len(), 0x401010, 1).unwrap_err(),
            "VA range has no file-backed bytes"
        );
        assert_eq!(
            report.elf_va_range(0x105, report.entry, 16).unwrap_err(),
            "VA data outside captured Source"
        );
        assert_eq!(
            report.elf_va_range(bytes.len(), 0x40100f, 2).unwrap_err(),
            "VA range has no file-backed bytes"
        );
        assert_eq!(
            report
                .elf_va_range(bytes.len(), report.entry, 0)
                .unwrap_err(),
            "VA view length must be positive"
        );
    }

    #[test]
    fn elf_program_headers_reject_malformed_or_ambiguous_mapping() {
        let bytes = elf64_with_load();
        let mut wrong_size = bytes.clone();
        wrong_size[54..56].copy_from_slice(&48_u16.to_le_bytes());
        assert_eq!(
            probe(&wrong_size).err().unwrap(),
            "invalid ELF program header table"
        );
        let mut wrong_filesz = bytes.clone();
        wrong_filesz[96..104].copy_from_slice(&33_u64.to_le_bytes());
        assert_eq!(
            probe(&wrong_filesz).err().unwrap(),
            "ELF load segment file size exceeds memory size"
        );
        assert!(probe(&bytes[..100]).is_err());
        let mut overlap = bytes;
        overlap[56..58].copy_from_slice(&2_u16.to_le_bytes());
        overlap[120..124].copy_from_slice(&1_u32.to_le_bytes());
        overlap[128..136].copy_from_slice(&0x110_u64.to_le_bytes());
        overlap[136..144].copy_from_slice(&0x401008_u64.to_le_bytes());
        overlap[152..160].copy_from_slice(&8_u64.to_le_bytes());
        overlap[160..168].copy_from_slice(&8_u64.to_le_bytes());
        let report = probe(&overlap).unwrap();
        assert_eq!(
            report.elf_va_range(overlap.len(), 0x401008, 1).unwrap_err(),
            "VA maps to multiple ELF load segments"
        );

        let mut extended = elf64_with_load();
        extended[40..48].copy_from_slice(&0x180_u64.to_le_bytes());
        extended[56..58].copy_from_slice(&0xffff_u16.to_le_bytes());
        extended[58..60].copy_from_slice(&64_u16.to_le_bytes());
        extended[0x180 + 32..0x180 + 40].copy_from_slice(&1_u64.to_le_bytes());
        extended[0x180 + 44..0x180 + 48].copy_from_slice(&1_u32.to_le_bytes());
        let report = probe(&extended).unwrap();
        assert_eq!(
            report
                .elf_va_range(extended.len(), report.entry, 4)
                .unwrap(),
            (0x100, 0x104)
        );
    }

    #[test]
    fn mutated_and_truncated_pe_elf_inputs_do_not_panic() {
        let mut elf = vec![0_u8; 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4..7].copy_from_slice(&[2, 1, 1]);
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        let seeds = [
            pe_with_imports(false),
            pe_with_delay_imports(true),
            pe_with_legacy_delay_imports(false),
            pe_with_exports(true),
            elf,
            elf64_with_load(),
            elf64_with_needed(),
        ];
        for (seed_index, seed) in seeds.iter().enumerate() {
            for length in 0..=seed.len() {
                assert!(
                    catch_unwind(AssertUnwindSafe(|| exercise_mutated_format(
                        &seed[..length]
                    )))
                    .is_ok(),
                    "seed {seed_index} truncated at {length} panicked"
                );
            }
            for offset in 0..seed.len() {
                for replacement in [0, 1, 0x7f, 0x80, 0xff] {
                    let mut bytes = seed.clone();
                    bytes[offset] = replacement;
                    assert!(
                        catch_unwind(AssertUnwindSafe(|| exercise_mutated_format(&bytes))).is_ok(),
                        "seed {seed_index} byte {offset} value {replacement:#04x} panicked"
                    );
                }
            }
            for offset in 0..seed.len().saturating_sub(3) {
                for replacement in [0_u32, 1, u32::MAX] {
                    let mut bytes = seed.clone();
                    bytes[offset..offset + 4].copy_from_slice(&replacement.to_le_bytes());
                    assert!(
                        catch_unwind(AssertUnwindSafe(|| exercise_mutated_format(&bytes))).is_ok(),
                        "seed {seed_index} dword {offset} value {replacement:#010x} panicked"
                    );
                }
            }
        }
        let rounds = std::env::var("GALEIKAN_FORMAT_MUTATIONS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(4096)
            .min(1_000_000);
        let mut state = 0x5e28_6f31_a4c9_7b0d_u64;
        for case in 0..rounds {
            let seed_index = case % seeds.len();
            let mut bytes = seeds[seed_index].clone();
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let changes = 1 + (state as usize % 8);
            for _ in 0..changes {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let offset = state as usize % bytes.len();
                bytes[offset] ^= (state >> 24) as u8;
            }
            if state & 3 == 0 {
                bytes.truncate(state as usize % (bytes.len() + 1));
            }
            assert!(
                catch_unwind(AssertUnwindSafe(|| exercise_mutated_format(&bytes))).is_ok(),
                "seed {seed_index} mutation {case} panicked"
            );
        }
    }

    fn pe_with_exports(plus: bool) -> Vec<u8> {
        let optional_size = if plus { 0xf0 } else { 0xe0 };
        let optional = 0x98;
        let section_table = optional + optional_size;
        let mut bytes = vec![0_u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&(optional_size as u16).to_le_bytes());
        bytes[optional..optional + 2]
            .copy_from_slice(&(if plus { 0x20b_u16 } else { 0x10b_u16 }).to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        let count_at = if plus { 108 } else { 92 };
        let export_at = if plus { 112 } else { 96 };
        bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&1_u32.to_le_bytes());
        bytes[optional + export_at..optional + export_at + 4]
            .copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + export_at + 4..optional + export_at + 8]
            .copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[section_table..section_table + 6].copy_from_slice(b".edata");
        bytes[section_table + 8..section_table + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&5_u32.to_le_bytes());
        bytes[0x214..0x218].copy_from_slice(&3_u32.to_le_bytes());
        bytes[0x218..0x21c].copy_from_slice(&2_u32.to_le_bytes());
        bytes[0x21c..0x220].copy_from_slice(&0x1040_u32.to_le_bytes());
        bytes[0x220..0x224].copy_from_slice(&0x1060_u32.to_le_bytes());
        bytes[0x224..0x228].copy_from_slice(&0x1070_u32.to_le_bytes());
        bytes[0x240..0x244].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[0x244..0x248].copy_from_slice(&0x1080_u32.to_le_bytes());
        bytes[0x248..0x24c].copy_from_slice(&0x3000_u32.to_le_bytes());
        bytes[0x260..0x264].copy_from_slice(&0x10a0_u32.to_le_bytes());
        bytes[0x264..0x268].copy_from_slice(&0x10a8_u32.to_le_bytes());
        bytes[0x272..0x274].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x280..0x28d].copy_from_slice(b"OTHER.Target\0");
        bytes[0x2a0..0x2a6].copy_from_slice(b"Alpha\0");
        bytes[0x2a8..0x2ad].copy_from_slice(b"Beta\0");
        bytes
    }

    #[test]
    fn pe_signals_report_declared_flags_and_missing_metadata() {
        let mut bytes = pe_with_exports(true);
        bytes[0x98 + 70..0x98 + 72].copy_from_slice(&0x4160_u16.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(report.signal("pe.dynamic_base").unwrap(), "present");
        assert_eq!(report.signal("pe.nx_compat").unwrap(), "present");
        assert_eq!(report.signal("pe.guard_cf").unwrap(), "present");
        assert_eq!(report.signal("pe.high_entropy_va").unwrap(), "present");
        let field = report.field("dll_characteristics").unwrap();
        assert_eq!(
            (field.offset, field.width, field.value),
            (0x98 + 70, 2, 0x4160)
        );
        bytes[0x98 + 70..0x98 + 72].fill(0);
        assert_eq!(
            probe(&bytes).unwrap().signal("pe.nx_compat").unwrap(),
            "absent"
        );
        bytes[0x94..0x96].copy_from_slice(&20_u16.to_le_bytes());
        let short = probe(&bytes).unwrap();
        assert_eq!(short.signal("pe.nx_compat").unwrap(), "unknown");
        assert!(short.field("dll_characteristics").is_none());
        assert_eq!(short.signal("elf.gnu_relro").unwrap(), "not_applicable");
        assert!(short
            .signal("pe.unknown")
            .unwrap_err()
            .contains("unknown format signal"));
        let mut pe32 = pe_with_exports(false);
        pe32[0x98 + 70..0x98 + 72].copy_from_slice(&0x0020_u16.to_le_bytes());
        assert_eq!(
            probe(&pe32).unwrap().signal("pe.high_entropy_va").unwrap(),
            "not_applicable"
        );
    }

    #[test]
    fn pe_header_fields_and_coff_signals_preserve_source_offsets() {
        let mut bytes = pe_with_exports(false);
        bytes[0x88..0x8c].copy_from_slice(&0x5f37_59df_u32.to_le_bytes());
        bytes[0x96..0x98].copy_from_slice(&0x2021_u16.to_le_bytes());
        bytes[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[0x98 + 36..0x98 + 40].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x98 + 56..0x98 + 60].copy_from_slice(&0x3000_u32.to_le_bytes());
        bytes[0x98 + 64..0x98 + 68].copy_from_slice(&0x1122_3344_u32.to_le_bytes());
        bytes[0x98 + 68..0x98 + 70].copy_from_slice(&3_u16.to_le_bytes());
        let report = probe(&bytes).unwrap();
        for (name, offset, width, value) in [
            ("time_date_stamp", 0x88, 4, 0x5f37_59df),
            ("pointer_to_symbol_table", 0x8c, 4, 0),
            ("number_of_symbols", 0x90, 4, 0),
            ("file_characteristics", 0x96, 2, 0x2021),
            ("section_alignment", 0x98 + 32, 4, 0x1000),
            ("file_alignment", 0x98 + 36, 4, 0x200),
            ("size_of_image", 0x98 + 56, 4, 0x3000),
            ("size_of_headers", 0x98 + 60, 4, 0x200),
            ("checksum", 0x98 + 64, 4, 0x1122_3344),
            ("subsystem", 0x98 + 68, 2, 3),
        ] {
            let field = report.field(name).unwrap();
            assert_eq!((field.offset, field.width, field.value), (offset, width, value), "{name}");
        }
        for name in ["pe.dll", "pe.large_address_aware", "pe.relocations_stripped"] {
            assert_eq!(report.signal(name).unwrap(), "present");
            assert_eq!(report.signal_field(name).unwrap().offset, 0x96);
        }
        bytes[0x96..0x98].fill(0);
        let clear = probe(&bytes).unwrap();
        assert_eq!(clear.signal("pe.dll").unwrap(), "absent");
        assert_eq!(clear.signal("pe.relocations_stripped").unwrap(), "absent");
        assert!(clear.field("nonexistent").is_none());
        bytes[0x94..0x96].copy_from_slice(&20_u16.to_le_bytes());
        assert!(probe(&bytes).unwrap().field("subsystem").is_none());
        let elf = probe(&elf64_with_load()).unwrap();
        assert!(elf.field("time_date_stamp").is_none());
        assert_eq!(elf.signal("pe.dll").unwrap(), "not_applicable");
    }

    #[test]
    fn pe_tls_and_clr_directory_signals_keep_header_evidence() {
        for plus in [false, true] {
            let mut bytes = pe_with_exports(plus);
            let first = if plus { 112 } else { 96 };
            let count = if plus { 108 } else { 92 };
            bytes[0x98 + count..0x98 + count + 4].copy_from_slice(&15_u32.to_le_bytes());
            let tls = 0x98 + first + 9 * 8;
            let clr = 0x98 + first + 14 * 8;
            bytes[tls..tls + 4].copy_from_slice(&0x1100_u32.to_le_bytes());
            bytes[tls + 4..tls + 8].copy_from_slice(&24_u32.to_le_bytes());
            bytes[clr..clr + 4].copy_from_slice(&0x1200_u32.to_le_bytes());
            bytes[clr + 4..clr + 8].copy_from_slice(&72_u32.to_le_bytes());
            let report = probe(&bytes).unwrap();
            assert_eq!(report.signal("pe.tls_directory").unwrap(), "present");
            assert_eq!(report.signal("pe.clr_directory").unwrap(), "present");
            let evidence = report.signal_field("pe.tls_directory").unwrap();
            assert_eq!(
                (evidence.offset, evidence.width, evidence.value),
                (tls, 4, 0x1100)
            );
            let evidence = report.signal_field("pe.clr_directory").unwrap();
            assert_eq!(
                (evidence.offset, evidence.width, evidence.value),
                (clr, 4, 0x1200)
            );
            bytes[tls + 4..tls + 8].fill(0);
            bytes[clr..clr + 8].fill(0);
            let incomplete = probe(&bytes).unwrap();
            assert_eq!(incomplete.signal("pe.tls_directory").unwrap(), "unknown");
            assert_eq!(incomplete.signal("pe.clr_directory").unwrap(), "absent");
        }
    }

    #[test]
    fn pe_resource_directory_view_maps_declared_bytes_and_rejects_invalid_ranges() {
        for plus in [false, true] {
            let mut bytes = pe_with_exports(plus);
            let first = if plus { 112 } else { 96 };
            let count = if plus { 108 } else { 92 };
            bytes[0x98 + count..0x98 + count + 4].copy_from_slice(&3_u32.to_le_bytes());
            let directory = 0x98 + first + 2 * 8;
            bytes[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
            bytes[directory + 4..directory + 8].copy_from_slice(&24_u32.to_le_bytes());
            bytes[0x2c0..0x2d8].copy_from_slice(&[0x42; 24]);
            let report = probe(&bytes).unwrap();
            assert_eq!(report.signal("pe.resource_directory").unwrap(), "present");
            assert_eq!(
                report.signal_field("pe.resource_directory").unwrap().offset,
                directory
            );
            assert_eq!(
                report.pe_resource_directory_range(bytes.len()).unwrap(),
                (0x2c0, 0x2d8, 0x10c0)
            );

            bytes[directory..directory + 8].fill(0);
            let absent = probe(&bytes).unwrap();
            assert_eq!(absent.signal("pe.resource_directory").unwrap(), "absent");
            assert!(absent.pe_resource_directory_range(bytes.len()).is_err());

            bytes[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
            let incomplete = probe(&bytes).unwrap();
            assert_eq!(incomplete.signal("pe.resource_directory").unwrap(), "unknown");
            assert!(incomplete.pe_resource_directory_range(bytes.len()).is_err());

            bytes[directory + 4..directory + 8].copy_from_slice(&24_u32.to_le_bytes());
            assert!(probe(&bytes)
                .unwrap()
                .pe_resource_directory_range(0x2c8)
                .is_err());
            bytes[directory + 4..directory + 8]
                .copy_from_slice(&(16 * 1024 * 1024 + 1_u32).to_le_bytes());
            assert!(probe(&bytes)
                .unwrap()
                .pe_resource_directory_range(bytes.len())
                .is_err());
        }
        let elf = probe(&elf64_with_load()).unwrap();
        assert_eq!(elf.signal("pe.resource_directory").unwrap(), "not_applicable");
        assert!(elf.pe_resource_directory_range(0x400).is_err());
    }

    #[test]
    fn pe_resources_enumerate_named_entries_and_map_payloads() {
        for plus in [false, true] {
            let mut bytes = pe_with_exports(plus);
            let first = if plus { 112 } else { 96 };
            let count = if plus { 108 } else { 92 };
            let directory = 0x98 + first + 2 * 8;
            bytes[0x98 + count..0x98 + count + 4].copy_from_slice(&3_u32.to_le_bytes());
            bytes[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
            bytes[directory + 4..directory + 8].copy_from_slice(&0x100_u32.to_le_bytes());
            let root = &mut bytes[0x2c0..0x3c0];
            root[14..16].copy_from_slice(&1_u16.to_le_bytes());
            root[16..20].copy_from_slice(&10_u32.to_le_bytes());
            root[20..24].copy_from_slice(&0x8000_0020_u32.to_le_bytes());
            root[0x20 + 12..0x20 + 14].copy_from_slice(&1_u16.to_le_bytes());
            root[0x30..0x34].copy_from_slice(&0x8000_0080_u32.to_le_bytes());
            root[0x34..0x38].copy_from_slice(&0x8000_0040_u32.to_le_bytes());
            root[0x40 + 14..0x40 + 16].copy_from_slice(&1_u16.to_le_bytes());
            root[0x50..0x54].copy_from_slice(&1033_u32.to_le_bytes());
            root[0x54..0x58].copy_from_slice(&0x60_u32.to_le_bytes());
            root[0x60..0x64].copy_from_slice(&0x1080_u32.to_le_bytes());
            root[0x64..0x68].copy_from_slice(&4_u32.to_le_bytes());
            root[0x68..0x6c].copy_from_slice(&1200_u32.to_le_bytes());
            let name: Vec<u16> = "Résumé🔒".encode_utf16().collect();
            root[0x80..0x82].copy_from_slice(&(name.len() as u16).to_le_bytes());
            for (index, unit) in name.iter().enumerate() {
                root[0x82 + index * 2..0x84 + index * 2].copy_from_slice(&unit.to_le_bytes());
            }
            bytes[0x280..0x284].copy_from_slice(b"GAK!");
            let report = probe(&bytes).unwrap();
            let resources = report.resources(&bytes).unwrap();
            assert_eq!(resources.len(), 1);
            assert_eq!((&*resources[0].kind, &*resources[0].name, &*resources[0].language), ("#10", "Résumé🔒", "#1033"));
            assert_eq!((resources[0].rva, resources[0].size, resources[0].codepage), (0x1080, 4, 1200));
            assert_eq!(report.resource_index(&bytes, "#10", "Résumé🔒", "#1033").unwrap(), 0);
            assert!(report.resource_index(&bytes, "#10", "Résumé🔒", "#1031").is_err());
            assert_eq!(report.resource_data_range(&bytes, 0).unwrap(), (0x280, 0x284, 0x1080));
            assert!(report.resource_data_range(&bytes, 1).is_err());

            bytes[0x2c0 + 0x60..0x2c0 + 0x64].copy_from_slice(&0x3000_u32.to_le_bytes());
            assert!(probe(&bytes).unwrap().resource_data_range(&bytes, 0).is_err());
            bytes[0x2c0 + 0x60..0x2c0 + 0x64].copy_from_slice(&0x1080_u32.to_le_bytes());
            bytes[0x2c0 + 0x64..0x2c0 + 0x68].fill(0);
            assert!(probe(&bytes).unwrap().resource_data_range(&bytes, 0).is_err());
            bytes[0x2c0 + 0x64..0x2c0 + 0x68].copy_from_slice(&4_u32.to_le_bytes());

            bytes[0x2c0 + 0x54..0x2c0 + 0x58].copy_from_slice(&0x8000_0060_u32.to_le_bytes());
            assert!(probe(&bytes).unwrap().resources(&bytes).is_err());
            bytes[0x2c0 + 0x54..0x2c0 + 0x58].copy_from_slice(&0x60_u32.to_le_bytes());
            bytes[0x2c0 + 0x82..0x2c0 + 0x84].copy_from_slice(&0xd800_u16.to_le_bytes());
            assert!(probe(&bytes).unwrap().resources(&bytes).is_err());
        }
    }

    #[test]
    fn pe_tls_callbacks_map_va_table_and_reject_bad_bounds() {
        for plus in [false, true] {
            let mut bytes = pe_with_exports(plus);
            let optional = 0x98;
            let first = if plus { 112 } else { 96 };
            let count = if plus { 108 } else { 92 };
            let width = if plus { 8 } else { 4 };
            let base = if plus { 0x140000000_u64 } else { 0x400000_u64 };
            let base_at = optional + if plus { 24 } else { 28 };
            bytes[base_at..base_at + width].copy_from_slice(&base.to_le_bytes()[..width]);
            bytes[optional + count..optional + count + 4].copy_from_slice(&10_u32.to_le_bytes());
            let directory = optional + first + 9 * 8;
            bytes[directory..directory + 4].copy_from_slice(&0x1040_u32.to_le_bytes());
            let size = if plus { 40_u32 } else { 24_u32 };
            bytes[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
            let callbacks_at = 0x240 + 3 * width;
            bytes[callbacks_at..callbacks_at + width]
                .copy_from_slice(&(base + 0x1080).to_le_bytes()[..width]);
            for (index, address) in [base + 0x1100, base + 0x1200, 0].into_iter().enumerate() {
                let at = 0x280 + index * width;
                bytes[at..at + width].copy_from_slice(&address.to_le_bytes()[..width]);
            }
            let report = probe(&bytes).unwrap();
            assert_eq!(
                report.tls_callbacks(&bytes).unwrap(),
                [base + 0x1100, base + 0x1200]
            );
            bytes[directory + 4..directory + 8].copy_from_slice(&(size - 1).to_le_bytes());
            assert!(probe(&bytes)
                .unwrap()
                .tls_callbacks(&bytes)
                .unwrap_err()
                .contains("shorter"));
            bytes[directory + 4..directory + 8].copy_from_slice(&size.to_le_bytes());
            bytes[callbacks_at..callbacks_at + width]
                .copy_from_slice(&(base - 1).to_le_bytes()[..width]);
            assert!(probe(&bytes)
                .unwrap()
                .tls_callbacks(&bytes)
                .unwrap_err()
                .contains("below image base"));
        }
    }

    #[test]
    fn pe_clr_fields_validate_header_and_report_declared_values() {
        for plus in [false, true] {
            let mut bytes = pe_with_exports(plus);
            let first = if plus { 112 } else { 96 };
            let count = if plus { 108 } else { 92 };
            bytes[0x98 + count..0x98 + count + 4].copy_from_slice(&15_u32.to_le_bytes());
            let directory = 0x98 + first + 14 * 8;
            bytes[directory..directory + 4].copy_from_slice(&0x1100_u32.to_le_bytes());
            bytes[directory + 4..directory + 8].copy_from_slice(&72_u32.to_le_bytes());
            let header = 0x300;
            bytes[header..header + 4].copy_from_slice(&72_u32.to_le_bytes());
            bytes[header + 4..header + 6].copy_from_slice(&2_u16.to_le_bytes());
            bytes[header + 6..header + 8].copy_from_slice(&5_u16.to_le_bytes());
            bytes[header + 8..header + 12].copy_from_slice(&0x1180_u32.to_le_bytes());
            bytes[header + 12..header + 16].copy_from_slice(&0x80_u32.to_le_bytes());
            bytes[header + 16..header + 20].copy_from_slice(&9_u32.to_le_bytes());
            bytes[header + 20..header + 24].copy_from_slice(&0x06000001_u32.to_le_bytes());
            let report = probe(&bytes).unwrap();
            for (name, value) in [
                ("clr_runtime_major", 2),
                ("clr_runtime_minor", 5),
                ("clr_metadata_rva", 0x1180),
                ("clr_metadata_size", 0x80),
                ("clr_flags", 9),
                ("clr_entry_point", 0x06000001),
            ] {
                assert_eq!(report.clr_field(&bytes, name).unwrap(), value, "{name}");
            }
            bytes[directory + 4..directory + 8].copy_from_slice(&71_u32.to_le_bytes());
            assert!(probe(&bytes)
                .unwrap()
                .clr_field(&bytes, "clr_flags")
                .unwrap_err()
                .contains("shorter"));
            bytes[directory + 4..directory + 8].copy_from_slice(&72_u32.to_le_bytes());
            bytes[header..header + 4].copy_from_slice(&71_u32.to_le_bytes());
            assert!(probe(&bytes)
                .unwrap()
                .clr_field(&bytes, "clr_flags")
                .unwrap_err()
                .contains("invalid PE CLR header size"));
        }
    }

    #[test]
    fn pe_clr_metadata_lists_bounded_streams() {
        let mut bytes = pe_with_exports(true);
        let directory = 0x98 + 112 + 14 * 8;
        bytes[0x98 + 108..0x98 + 112].copy_from_slice(&15_u32.to_le_bytes());
        bytes[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
        bytes[directory + 4..directory + 8].copy_from_slice(&72_u32.to_le_bytes());
        bytes[0x2c0..0x2c4].copy_from_slice(&72_u32.to_le_bytes());
        bytes[0x2c8..0x2cc].copy_from_slice(&0x1100_u32.to_le_bytes());
        bytes[0x2cc..0x2d0].copy_from_slice(&0x100_u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(b"BSJB");
        bytes[0x30c..0x310].copy_from_slice(&12_u32.to_le_bytes());
        bytes[0x310..0x31b].copy_from_slice(b"v4.0.30319\0");
        bytes[0x31e..0x320].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x320..0x324].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x324..0x328].copy_from_slice(&36_u32.to_le_bytes());
        bytes[0x328..0x32c].copy_from_slice(b"#~\0\0");
        bytes[0x32c..0x330].copy_from_slice(&0xc0_u32.to_le_bytes());
        bytes[0x330..0x334].copy_from_slice(&8_u32.to_le_bytes());
        bytes[0x334..0x340].copy_from_slice(b"#Strings\0\0\0\0");
        bytes[0x388..0x390].copy_from_slice(&0x1_0000_0044_u64.to_le_bytes());
        bytes[0x398..0x39c].copy_from_slice(&7_u32.to_le_bytes());
        bytes[0x39c..0x3a0].copy_from_slice(&11_u32.to_le_bytes());
        bytes[0x3a0..0x3a4].copy_from_slice(&1_u32.to_le_bytes());
        let report = probe(&bytes).unwrap();
        let metadata = report.clr_metadata(&bytes).unwrap();
        assert_eq!(metadata.version, "v4.0.30319");
        let streams = &metadata.streams;
        assert_eq!(streams.len(), 2);
        assert_eq!(
            (streams[0].name.as_str(), streams[0].rva, streams[0].size),
            ("#~", 0x1180, 36)
        );
        assert_eq!(
            (streams[1].name.as_str(), streams[1].rva, streams[1].size),
            ("#Strings", 0x11c0, 8)
        );
        assert_eq!(report.clr_table(&bytes, 2).unwrap(), (true, 7));
        assert_eq!(report.clr_table(&bytes, 6).unwrap(), (true, 11));
        assert_eq!(report.clr_table(&bytes, 32).unwrap(), (true, 1));
        assert_eq!(report.clr_table(&bytes, 5).unwrap(), (false, 0));
        assert!(report.clr_table(&bytes, 64).is_err());
        bytes[0x32c..0x330].copy_from_slice(&0xff_u32.to_le_bytes());
        assert!(probe(&bytes)
            .unwrap()
            .clr_metadata(&bytes)
            .err()
            .unwrap()
            .contains("outside metadata root"));
    }

    #[test]
    fn pe_section_wx_signal_points_to_the_declared_section_flags() {
        let mut bytes = pe_with_exports(true);
        let flags_offset = 0x98 + 0xf0 + 36;
        bytes[flags_offset..flags_offset + 4].copy_from_slice(&0xe000_0020_u32.to_le_bytes());
        let report = probe(&bytes).unwrap();
        let section = report.section(0).unwrap();
        assert!(section.writable && section.executable);
        assert_eq!(report.signal("pe.section_wx").unwrap(), "present");
        let field = report.signal_field("pe.section_wx").unwrap();
        assert_eq!(
            (field.offset, field.width, field.value),
            (flags_offset, 4, 0xe000_0020)
        );
        assert_eq!(field.decoder, "u32le");

        bytes[flags_offset..flags_offset + 4].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert!(!report.section(0).unwrap().writable);
        assert_eq!(report.signal("pe.section_wx").unwrap(), "absent");
        assert!(report.signal_field("pe.section_wx").is_none());
        assert_eq!(
            probe(&elf_with_signals())
                .unwrap()
                .signal("pe.section_wx")
                .unwrap(),
            "not_applicable"
        );
    }

    fn elf_with_signals() -> Vec<u8> {
        let mut bytes = vec![0_u8; 64 + 3 * 56];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[16..18].copy_from_slice(&3_u16.to_le_bytes());
        bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
        bytes[56..58].copy_from_slice(&3_u16.to_le_bytes());
        bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
        bytes[64 + 32..64 + 40].copy_from_slice(&1_u64.to_le_bytes());
        bytes[64 + 40..64 + 48].copy_from_slice(&1_u64.to_le_bytes());
        bytes[120..124].copy_from_slice(&0x6474_e551_u32.to_le_bytes());
        bytes[124..128].copy_from_slice(&6_u32.to_le_bytes());
        bytes[176..180].copy_from_slice(&0x6474_e552_u32.to_le_bytes());
        bytes[176 + 40..176 + 48].copy_from_slice(&16_u64.to_le_bytes());
        bytes
    }

    fn elf64_with_bind_now(tag: u64, value: u64) -> Vec<u8> {
        let mut bytes = elf_with_signals();
        bytes.resize(0x220, 0);
        bytes[56..58].copy_from_slice(&4_u16.to_le_bytes());
        let header = 64 + 3 * 56;
        bytes[header..header + 4].copy_from_slice(&2_u32.to_le_bytes());
        bytes[header + 8..header + 16].copy_from_slice(&0x200_u64.to_le_bytes());
        bytes[header + 32..header + 40].copy_from_slice(&32_u64.to_le_bytes());
        bytes[header + 40..header + 48].copy_from_slice(&32_u64.to_le_bytes());
        bytes[0x200..0x208].copy_from_slice(&tag.to_le_bytes());
        bytes[0x208..0x210].copy_from_slice(&value.to_le_bytes());
        bytes
    }

    #[test]
    fn elf_bind_now_and_relro_now_follow_validated_dynamic_metadata() {
        for (tag, value, field_offset, field_value) in [
            (24, 0, 0x200, 24),
            (30, 8, 0x208, 8),
            (0x6fff_fffb, 1, 0x208, 1),
        ] {
            let report = probe(&elf64_with_bind_now(tag, value)).unwrap();
            assert_eq!(report.signal("elf.bind_now").unwrap(), "present");
            assert_eq!(report.signal("elf.relro_now").unwrap(), "present");
            let field = report.signal_field("elf.bind_now").unwrap();
            assert_eq!(
                (field.offset, field.width, field.value),
                (field_offset, 8, field_value)
            );
            assert_eq!(field.decoder, "u64le");
            assert!(report.signal_field("elf.relro_now").is_none());
        }
        let absent = probe(&elf64_with_bind_now(30, 0)).unwrap();
        assert_eq!(absent.signal("elf.bind_now").unwrap(), "absent");
        assert_eq!(absent.signal("elf.relro_now").unwrap(), "absent");
        assert_eq!(absent.signal_field("elf.bind_now").unwrap().value, 0);
        let no_marker = probe(&elf64_with_bind_now(1, 0)).unwrap();
        assert_eq!(no_marker.signal("elf.bind_now").unwrap(), "absent");
        assert!(no_marker.signal_field("elf.bind_now").is_none());

        let no_dynamic = probe(&elf_with_signals()).unwrap();
        assert_eq!(no_dynamic.signal("elf.bind_now").unwrap(), "unknown");
        assert_eq!(no_dynamic.signal("elf.relro_now").unwrap(), "unknown");
        let mut no_relro = elf64_with_bind_now(24, 0);
        no_relro[176..180].fill(0);
        assert_eq!(
            probe(&no_relro).unwrap().signal("elf.relro_now").unwrap(),
            "absent"
        );

        let mut unterminated = elf64_with_bind_now(24, 0);
        unterminated[0x210..0x218].copy_from_slice(&1_u64.to_le_bytes());
        assert_eq!(
            probe(&unterminated)
                .unwrap()
                .signal("elf.bind_now")
                .unwrap(),
            "unknown"
        );
        let mut duplicate = elf64_with_bind_now(24, 0);
        duplicate.resize(0x230, 0);
        duplicate[64 + 3 * 56 + 32..64 + 3 * 56 + 40].copy_from_slice(&48_u64.to_le_bytes());
        duplicate[0x210..0x218].copy_from_slice(&24_u64.to_le_bytes());
        assert_eq!(
            probe(&duplicate).unwrap().signal("elf.bind_now").unwrap(),
            "unknown"
        );
        let truncated = elf64_with_bind_now(24, 0);
        assert_eq!(
            probe(&truncated[..0x210])
                .unwrap()
                .signal("elf.bind_now")
                .unwrap(),
            "unknown"
        );
    }

    #[test]
    fn elf32_big_endian_bind_now_flag_has_field_provenance() {
        let mut bytes = vec![0_u8; 0x110];
        bytes[..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[1, 2, 1]);
        bytes[16..18].copy_from_slice(&3_u16.to_be_bytes());
        bytes[18..20].copy_from_slice(&3_u16.to_be_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[28..32].copy_from_slice(&52_u32.to_be_bytes());
        bytes[40..42].copy_from_slice(&52_u16.to_be_bytes());
        bytes[42..44].copy_from_slice(&32_u16.to_be_bytes());
        bytes[44..46].copy_from_slice(&2_u16.to_be_bytes());
        bytes[52..56].copy_from_slice(&0x6474_e552_u32.to_be_bytes());
        bytes[52 + 20..52 + 24].copy_from_slice(&16_u32.to_be_bytes());
        bytes[84..88].copy_from_slice(&2_u32.to_be_bytes());
        bytes[84 + 4..84 + 8].copy_from_slice(&0x100_u32.to_be_bytes());
        bytes[84 + 16..84 + 20].copy_from_slice(&16_u32.to_be_bytes());
        bytes[84 + 20..84 + 24].copy_from_slice(&16_u32.to_be_bytes());
        bytes[0x100..0x104].copy_from_slice(&0x6fff_fffb_u32.to_be_bytes());
        bytes[0x104..0x108].copy_from_slice(&1_u32.to_be_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(report.signal("elf.bind_now").unwrap(), "present");
        assert_eq!(report.signal("elf.relro_now").unwrap(), "present");
        let field = report.signal_field("elf.bind_now").unwrap();
        assert_eq!((field.offset, field.width, field.value), (0x104, 4, 1));
        assert_eq!(field.decoder, "u32be");
    }

    #[test]
    fn elf_signals_distinguish_metadata_absence_from_disabled_flags() {
        let mut bytes = elf_with_signals();
        let report = probe(&bytes).unwrap();
        assert_eq!(report.signal("elf.et_dyn").unwrap(), "present");
        assert_eq!(report.signal("elf.gnu_stack_nx").unwrap(), "present");
        assert_eq!(report.signal("elf.gnu_relro").unwrap(), "present");
        assert_eq!(report.signal("elf.load_rwx").unwrap(), "absent");
        assert_eq!(report.signal("pe.nx_compat").unwrap(), "not_applicable");
        assert_eq!(report.field("file_type").unwrap().value, 3);
        assert_eq!(report.field("gnu_stack_flags").unwrap().offset, 124);
        bytes[124..128].copy_from_slice(&7_u32.to_le_bytes());
        bytes[68..72].copy_from_slice(&7_u32.to_le_bytes());
        let changed = probe(&bytes).unwrap();
        assert_eq!(changed.signal("elf.gnu_stack_nx").unwrap(), "absent");
        assert_eq!(changed.signal("elf.load_rwx").unwrap(), "present");
        bytes[120..124].fill(0);
        bytes[176..180].fill(0);
        let missing = probe(&bytes).unwrap();
        assert_eq!(missing.signal("elf.gnu_stack_nx").unwrap(), "unknown");
        assert_eq!(missing.signal("elf.gnu_relro").unwrap(), "absent");
        bytes[56..58].fill(0);
        let no_program_headers = probe(&bytes).unwrap();
        assert_eq!(
            no_program_headers.signal("elf.gnu_relro").unwrap(),
            "unknown"
        );
        assert_eq!(
            no_program_headers.signal("elf.load_rwx").unwrap(),
            "unknown"
        );

        let mut duplicate = elf_with_signals();
        duplicate.resize(64 + 4 * 56, 0);
        duplicate[56..58].copy_from_slice(&4_u16.to_le_bytes());
        duplicate[232..236].copy_from_slice(&0x6474_e551_u32.to_le_bytes());
        duplicate[236..240].copy_from_slice(&7_u32.to_le_bytes());
        assert_eq!(
            probe(&duplicate)
                .unwrap()
                .signal("elf.gnu_stack_nx")
                .unwrap(),
            "absent"
        );
    }

    #[test]
    fn pe_exports_include_named_ordinal_and_forwarded_entries() {
        for plus in [false, true] {
            let bytes = pe_with_exports(plus);
            let report = probe(&bytes).unwrap();
            let exports = report.exports(&bytes).unwrap();
            assert_eq!(exports.len(), 3);
            assert_eq!((&exports[0].name, exports[0].ordinal), (&"Alpha".into(), 5));
            assert_eq!(
                (&exports[0].target, exports[0].kind),
                (&"0x2000".into(), "rva")
            );
            assert_eq!((&exports[1].name, exports[1].ordinal), (&"Beta".into(), 6));
            assert_eq!(
                (&exports[1].target, exports[1].kind),
                (&"OTHER.Target".into(), "forwarder")
            );
            assert_eq!((&exports[2].name, exports[2].ordinal), (&"#7".into(), 7));
            assert!(!exports[2].named);
        }
    }

    #[test]
    fn pe_export_view_maps_only_direct_file_backed_bytes() {
        let mut bytes = pe_with_exports(true);
        bytes.resize(0x600, 0);
        bytes[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        let text = 0x98 + 0xf0 + 40;
        bytes[text..text + 5].copy_from_slice(b".text");
        bytes[text + 8..text + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[text + 12..text + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[text + 16..text + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[text + 20..text + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        bytes[0x400..0x402].copy_from_slice(&[0x90, 0xc3]);
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.export_view_range(&bytes, 0, 2).unwrap(),
            (0x400, 0x402, 0x2000)
        );
        assert_eq!(
            report.export_view_range(&bytes, 1, 2).unwrap_err(),
            "forwarded export has no direct address"
        );
        assert_eq!(
            report.export_view_range(&bytes, 2, 2).unwrap_err(),
            "RVA is not mapped to PE file bytes"
        );
        assert_eq!(
            report.export_view_range(&bytes, 0, 0).unwrap_err(),
            "RVA view length must be positive"
        );
    }

    #[test]
    fn pe_exports_reject_invalid_ranges_and_ordinals() {
        let bytes = pe_with_exports(true);
        let short = &bytes[..0x240];
        assert!(probe(short)
            .unwrap()
            .exports(short)
            .unwrap_err()
            .contains("outside captured Source"));
        let mut invalid_index = bytes.clone();
        invalid_index[0x272..0x274].copy_from_slice(&9_u16.to_le_bytes());
        assert_eq!(
            probe(&invalid_index)
                .unwrap()
                .exports(&invalid_index)
                .unwrap_err(),
            "PE export name ordinal index out of range"
        );
        let mut short_directory = bytes.clone();
        short_directory[0x98 + 116..0x98 + 120].copy_from_slice(&20_u32.to_le_bytes());
        assert_eq!(
            probe(&short_directory)
                .unwrap()
                .exports(&short_directory)
                .unwrap_err(),
            "PE export directory is shorter than its header"
        );
        let mut unterminated = bytes.clone();
        unterminated[0x244..0x248].copy_from_slice(&0x10f8_u32.to_le_bytes());
        unterminated[0x2f8..0x300].fill(b'A');
        assert_eq!(
            probe(&unterminated)
                .unwrap()
                .exports(&unterminated)
                .unwrap_err(),
            "unterminated PE text"
        );
    }

    fn pe_with_imports(plus: bool) -> Vec<u8> {
        let optional_size = if plus { 0xf0 } else { 0xe0 };
        let optional = 0x98;
        let section_table = optional + optional_size;
        let mut bytes = vec![0_u8; 0x400];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&(optional_size as u16).to_le_bytes());
        bytes[optional..optional + 2]
            .copy_from_slice(&(if plus { 0x20b_u16 } else { 0x10b_u16 }).to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        let count_at = if plus { 108 } else { 92 };
        let import_at = if plus { 120 } else { 104 };
        bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&2_u32.to_le_bytes());
        bytes[optional + import_at..optional + import_at + 4]
            .copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[optional + import_at + 4..optional + import_at + 8]
            .copy_from_slice(&40_u32.to_le_bytes());
        bytes[section_table..section_table + 6].copy_from_slice(b".idata");
        bytes[section_table + 8..section_table + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(&0x1040_u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&0x1080_u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&0x1060_u32.to_le_bytes());
        if plus {
            bytes[0x240..0x248].copy_from_slice(&0x10a0_u64.to_le_bytes());
            bytes[0x248..0x250].copy_from_slice(&(1_u64 << 63 | 7).to_le_bytes());
        } else {
            bytes[0x240..0x244].copy_from_slice(&0x10a0_u32.to_le_bytes());
            bytes[0x244..0x248].copy_from_slice(&(1_u32 << 31 | 7).to_le_bytes());
        }
        bytes[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
        bytes[0x2a0..0x2a2].copy_from_slice(&3_u16.to_le_bytes());
        bytes[0x2a2..0x2ae].copy_from_slice(b"CreateFileW\0");
        bytes
    }

    fn pe_with_delay_imports(plus: bool) -> Vec<u8> {
        let mut bytes = pe_with_imports(plus);
        let optional = 0x98;
        let count_at = if plus { 108 } else { 92 };
        let directory_at = if plus { 112 + 13 * 8 } else { 96 + 13 * 8 };
        bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&14_u32.to_le_bytes());
        bytes[optional + directory_at..optional + directory_at + 4]
            .copy_from_slice(&0x1100_u32.to_le_bytes());
        bytes[optional + directory_at + 4..optional + directory_at + 8]
            .copy_from_slice(&64_u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&1_u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&0x1160_u32.to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&0x1150_u32.to_le_bytes());
        bytes[0x310..0x314].copy_from_slice(&0x1140_u32.to_le_bytes());
        if plus {
            bytes[0x340..0x348].copy_from_slice(&0x1180_u64.to_le_bytes());
            bytes[0x348..0x350].copy_from_slice(&(1_u64 << 63 | 9).to_le_bytes());
        } else {
            bytes[0x340..0x344].copy_from_slice(&0x1180_u32.to_le_bytes());
            bytes[0x344..0x348].copy_from_slice(&(1_u32 << 31 | 9).to_le_bytes());
        }
        bytes[0x360..0x36b].copy_from_slice(b"USER32.dll\0");
        bytes[0x382..0x38e].copy_from_slice(b"MessageBoxA\0");
        bytes
    }

    fn pe_with_legacy_delay_imports(plus: bool) -> Vec<u8> {
        let mut bytes = pe_with_delay_imports(plus);
        let base = if plus { 0x1000_0000_u64 } else { 0x400000 };
        let image_base_at = if plus { 0x98 + 24 } else { 0x98 + 28 };
        if plus {
            bytes[image_base_at..image_base_at + 8].copy_from_slice(&base.to_le_bytes());
        } else {
            bytes[image_base_at..image_base_at + 4].copy_from_slice(&(base as u32).to_le_bytes());
        }
        bytes[0x300..0x304].fill(0);
        bytes[0x304..0x308].copy_from_slice(&((base + 0x1160) as u32).to_le_bytes());
        bytes[0x30c..0x310].copy_from_slice(&((base + 0x1150) as u32).to_le_bytes());
        bytes[0x310..0x314].copy_from_slice(&((base + 0x1140) as u32).to_le_bytes());
        if plus {
            bytes[0x340..0x348].copy_from_slice(&(base + 0x1180).to_le_bytes());
        } else {
            bytes[0x340..0x344].copy_from_slice(&((base + 0x1180) as u32).to_le_bytes());
        }
        bytes
    }

    #[test]
    fn pe_delay_imports_decode_name_and_ordinal_in_both_widths() {
        for plus in [false, true] {
            for (legacy, bytes) in [
                (false, pe_with_delay_imports(plus)),
                (true, pe_with_legacy_delay_imports(plus)),
            ] {
                let report = probe(&bytes).unwrap();
                let image_base = report.field("image_base").unwrap();
                assert_eq!(image_base.width, if plus { 8 } else { 4 });
                assert_eq!(
                    image_base.value,
                    if legacy {
                        if plus {
                            0x1000_0000
                        } else {
                            0x400000
                        }
                    } else {
                        0
                    }
                );
                assert_eq!(report.dependencies(&bytes).unwrap(), ["KERNEL32.dll"]);
                assert_eq!(report.delay_dependencies(&bytes).unwrap(), ["USER32.dll"]);
                let imports = report.delay_imports(&bytes).unwrap();
                assert_eq!(imports.len(), 2);
                assert_eq!(imports[0].iat_rva, Some(0x1150));
                assert_eq!(imports[1].iat_rva, Some(0x1150 + if plus { 8 } else { 4 }));
                assert_eq!(
                    (&imports[0].library, &imports[0].symbol, imports[0].kind),
                    (&"USER32.dll".into(), &"MessageBoxA".into(), "name")
                );
                assert_eq!(
                    (&imports[1].symbol, imports[1].kind),
                    (&"#9".into(), "ordinal")
                );
                assert_eq!(report.imports(&bytes).unwrap().len(), 2);
                assert_eq!(report.imports(&bytes).unwrap()[0].iat_rva, Some(0x1060));
            }
        }
    }

    #[test]
    fn pe_import_fingerprint_is_case_and_width_independent_but_tracks_symbols() {
        let original = pe_with_delay_imports(false);
        let baseline = probe(&original).unwrap().import_fingerprint(&original).unwrap();
        assert_eq!(baseline.len(), 64);
        assert!(baseline.bytes().all(|byte| byte.is_ascii_hexdigit()));
        for bytes in [pe_with_delay_imports(true), pe_with_legacy_delay_imports(false)] {
            assert_eq!(probe(&bytes).unwrap().import_fingerprint(&bytes).unwrap(), baseline);
        }
        let mut lower = original.clone();
        lower[0x360..0x36a].copy_from_slice(b"user32.dll");
        lower[0x382..0x38d].copy_from_slice(b"messageboxa");
        assert_eq!(probe(&lower).unwrap().import_fingerprint(&lower).unwrap(), baseline);
        let mut reordered = original.clone();
        reordered[0x240..0x244].copy_from_slice(&original[0x244..0x248]);
        reordered[0x244..0x248].copy_from_slice(&original[0x240..0x244]);
        assert_eq!(probe(&reordered).unwrap().import_fingerprint(&reordered).unwrap(), baseline);
        let mut changed = original;
        changed[0x382] = b'N';
        assert_ne!(probe(&changed).unwrap().import_fingerprint(&changed).unwrap(), baseline);
    }

    #[test]
    fn pe_import_fingerprint_rejects_oversized_canonical_profile() {
        let import = ImportInfo {
            library: "kernel32.dll".into(),
            symbol: "A".repeat(4096),
            kind: "name",
            iat_rva: None,
        };
        let imports = vec![import; 4100];
        assert_eq!(
            import_fingerprint_records(&imports, &[]).unwrap_err(),
            "PE import fingerprint exceeds 16 MiB"
        );
    }

    #[test]
    fn dependency_fingerprint_tracks_libraries_and_format() {
        let pe = pe_with_delay_imports(false);
        let baseline = probe(&pe).unwrap().dependency_fingerprint(&pe).unwrap();
        assert_eq!(baseline.len(), 64);
        assert!(baseline.bytes().all(|byte| byte.is_ascii_hexdigit()));
        for variant in [pe_with_delay_imports(true), pe_with_legacy_delay_imports(false)] {
            assert_eq!(probe(&variant).unwrap().dependency_fingerprint(&variant).unwrap(), baseline);
        }
        let mut lower = pe.clone();
        lower[0x360..0x36a].copy_from_slice(b"user32.dll");
        assert_eq!(probe(&lower).unwrap().dependency_fingerprint(&lower).unwrap(), baseline);
        let mut changed = pe;
        changed[0x360] = b'X';
        assert_ne!(probe(&changed).unwrap().dependency_fingerprint(&changed).unwrap(), baseline);

        let elf = elf64_with_needed();
        let elf_baseline = probe(&elf).unwrap().dependency_fingerprint(&elf).unwrap();
        assert_ne!(elf_baseline, baseline);
        let mut lower_elf = elf.clone();
        lower_elf[0x181..0x185].copy_from_slice(b"LIBC");
        assert_ne!(probe(&lower_elf).unwrap().dependency_fingerprint(&lower_elf).unwrap(), elf_baseline);
        let mut changed_elf = elf;
        changed_elf[0x181] = b'x';
        assert_ne!(probe(&changed_elf).unwrap().dependency_fingerprint(&changed_elf).unwrap(), elf_baseline);
    }

    #[test]
    fn dependency_fingerprint_rejects_oversized_profile() {
        let names = vec!["A".repeat(4096); 4100];
        assert_eq!(dependency_fingerprint_records(false, &names, &[]).unwrap_err(),
                   "dependency fingerprint exceeds 16 MiB");
    }

    #[test]
    fn pe_delay_imports_reject_malformed_descriptors() {
        let bytes = pe_with_delay_imports(true);
        let mut reserved = bytes.clone();
        reserved[0x300..0x304].copy_from_slice(&2_u32.to_le_bytes());
        assert_eq!(
            probe(&reserved)
                .unwrap()
                .delay_imports(&reserved)
                .unwrap_err(),
            "PE delay import descriptor has reserved attribute bits"
        );
        let mut below_base = pe_with_legacy_delay_imports(false);
        below_base[0x304..0x308].copy_from_slice(&0x1160_u32.to_le_bytes());
        assert_eq!(
            probe(&below_base)
                .unwrap()
                .delay_imports(&below_base)
                .unwrap_err(),
            "PE delay import VA is below image base"
        );
        let mut missing_name = bytes.clone();
        missing_name[0x310..0x314].fill(0);
        assert_eq!(
            probe(&missing_name)
                .unwrap()
                .delay_imports(&missing_name)
                .unwrap_err(),
            "PE delay import descriptor lacks a library or name table"
        );
        let mut no_null = bytes.clone();
        no_null[0x98 + 112 + 13 * 8 + 4..0x98 + 112 + 13 * 8 + 8]
            .copy_from_slice(&32_u32.to_le_bytes());
        assert_eq!(
            probe(&no_null)
                .unwrap()
                .delay_imports(&no_null)
                .unwrap_err(),
            "PE delay import directory has no null descriptor"
        );
        let mut incomplete = bytes.clone();
        incomplete[0x98 + 112 + 13 * 8..0x98 + 112 + 13 * 8 + 4].fill(0);
        assert_eq!(
            probe(&incomplete)
                .unwrap()
                .delay_imports(&incomplete)
                .unwrap_err(),
            "incomplete PE delay import directory"
        );
        let short = &bytes[..0x340];
        assert!(probe(short).unwrap().delay_imports(short).is_err());
        let mut short_optional = bytes.clone();
        short_optional[0x94..0x96].copy_from_slice(&24_u16.to_le_bytes());
        assert!(probe(&short_optional)
            .unwrap()
            .field("image_base")
            .is_none());
    }

    fn pe_with_relocations(plus: bool) -> Vec<u8> {
        let mut bytes = pe_with_imports(plus);
        let optional = 0x98;
        let count_at = if plus { 108 } else { 92 };
        let relocation_at = if plus { 152 } else { 136 };
        bytes[optional + count_at..optional + count_at + 4].copy_from_slice(&6_u32.to_le_bytes());
        bytes[optional + relocation_at..optional + relocation_at + 4]
            .copy_from_slice(&0x1100_u32.to_le_bytes());
        bytes[optional + relocation_at + 4..optional + relocation_at + 8]
            .copy_from_slice(&16_u32.to_le_bytes());
        bytes[0x300..0x304].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[0x304..0x308].copy_from_slice(&16_u32.to_le_bytes());
        let first = if plus { 0xa020_u16 } else { 0x3020_u16 };
        bytes[0x308..0x30a].copy_from_slice(&first.to_le_bytes());
        bytes[0x30a..0x30c].copy_from_slice(&0_u16.to_le_bytes());
        bytes[0x30c..0x30e].copy_from_slice(&0x4030_u16.to_le_bytes());
        bytes[0x30e..0x310].copy_from_slice(&0x1234_u16.to_le_bytes());
        bytes
    }

    #[test]
    fn pe_base_relocations_decode_both_widths_and_skip_padding_and_pairs() {
        for plus in [false, true] {
            let bytes = pe_with_relocations(plus);
            let report = probe(&bytes).unwrap();
            let relocations = report.relocations(&bytes).unwrap();
            assert_eq!(relocations.len(), 2);
            assert_eq!(relocations[0].address, 0x1020);
            assert_eq!(relocations[0].kind, if plus { 10 } else { 3 });
            assert_eq!(relocations[1].address, 0x1030);
            assert_eq!(relocations[1].kind, 4);
            assert_eq!(report.relocations(&bytes).unwrap(), relocations);
        }
    }

    #[test]
    fn pe_base_relocations_reject_malformed_blocks() {
        let bytes = pe_with_relocations(true);
        let mut absent = bytes.clone();
        absent[0x98 + 108..0x98 + 112].copy_from_slice(&2_u32.to_le_bytes());
        assert!(probe(&absent)
            .unwrap()
            .relocations(&absent)
            .unwrap()
            .is_empty());
        let mut incomplete = bytes.clone();
        incomplete[0x98 + 152..0x98 + 156].fill(0);
        assert_eq!(
            probe(&incomplete)
                .unwrap()
                .relocations(&incomplete)
                .unwrap_err(),
            "incomplete PE base relocation directory"
        );
        let mut invalid = bytes.clone();
        invalid[0x304..0x308].copy_from_slice(&7_u32.to_le_bytes());
        assert_eq!(
            probe(&invalid).unwrap().relocations(&invalid).unwrap_err(),
            "invalid PE base relocation block size"
        );
        let mut no_pair = bytes.clone();
        no_pair[0x98 + 156..0x98 + 160].copy_from_slice(&14_u32.to_le_bytes());
        no_pair[0x304..0x308].copy_from_slice(&14_u32.to_le_bytes());
        assert_eq!(
            probe(&no_pair).unwrap().relocations(&no_pair).unwrap_err(),
            "PE HIGHADJ relocation lacks its pair"
        );
        let short = &bytes[..0x30e];
        assert!(probe(short).unwrap().relocations(short).is_err());
    }

    #[test]
    fn pe_imports_decode_name_and_ordinal_in_both_widths() {
        for plus in [false, true] {
            let bytes = pe_with_imports(plus);
            let report = probe(&bytes).unwrap();
            assert!(report.delay_imports(&bytes).unwrap().is_empty());
            assert!(report.delay_dependencies(&bytes).unwrap().is_empty());
            let imports = report.imports(&bytes).unwrap();
            assert_eq!(imports.len(), 2);
            assert_eq!(imports[0].library, "KERNEL32.dll");
            assert_eq!(imports[0].symbol, "CreateFileW");
            assert_eq!(imports[0].kind, "name");
            assert_eq!(imports[0].iat_rva, Some(0x1060));
            assert_eq!(imports[1].symbol, "#7");
            assert_eq!(imports[1].kind, "ordinal");
            assert_eq!(imports[1].iat_rva, Some(0x1060 + if plus { 8 } else { 4 }));
            assert_eq!(report.dependencies(&bytes).unwrap(), ["KERNEL32.dll"]);
            let mut no_iat = bytes.clone();
            no_iat[0x210..0x214].fill(0);
            assert_eq!(
                probe(&no_iat).unwrap().imports(&no_iat).unwrap()[0].iat_rva,
                None
            );
            let mut no_symbols = bytes.clone();
            no_symbols[0x240..0x250].fill(0);
            let no_symbols_report = probe(&no_symbols).unwrap();
            assert!(no_symbols_report.imports(&no_symbols).unwrap().is_empty());
            assert_eq!(
                no_symbols_report.dependencies(&no_symbols).unwrap(),
                ["KERNEL32.dll"]
            );
            let mut fallback = bytes.clone();
            fallback[0x200..0x204].fill(0);
            fallback[0x210..0x214].copy_from_slice(&0x1040_u32.to_le_bytes());
            assert_eq!(
                probe(&fallback).unwrap().imports(&fallback).unwrap().len(),
                2
            );
        }
    }

    #[test]
    fn pe_imports_reject_truncated_and_unterminated_tables() {
        let bytes = pe_with_imports(true);
        let mut no_directory = bytes.clone();
        no_directory[0x98 + 108..0x98 + 112].fill(0);
        assert!(probe(&no_directory)
            .unwrap()
            .imports(&no_directory)
            .unwrap()
            .is_empty());
        assert!(probe(&no_directory)
            .unwrap()
            .dependencies(&no_directory)
            .unwrap()
            .is_empty());
        let mut incomplete_directory = bytes.clone();
        incomplete_directory[0x98 + 120..0x98 + 124].fill(0);
        assert_eq!(
            probe(&incomplete_directory)
                .unwrap()
                .imports(&incomplete_directory)
                .unwrap_err(),
            "incomplete PE import directory"
        );
        assert_eq!(
            probe(&incomplete_directory)
                .unwrap()
                .dependencies(&incomplete_directory)
                .unwrap_err(),
            "incomplete PE import directory"
        );
        let short = &bytes[..0x240];
        let report = probe(short).unwrap();
        assert!(report
            .imports(short)
            .unwrap_err()
            .contains("outside captured Source"));
        let mut no_terminator = bytes.clone();
        no_terminator[0x98 + 124..0x98 + 128].copy_from_slice(&20_u32.to_le_bytes());
        let report = probe(&no_terminator).unwrap();
        assert_eq!(
            report.imports(&no_terminator).unwrap_err(),
            "PE import directory has no null descriptor"
        );
        let mut invalid_ordinal = bytes.clone();
        invalid_ordinal[0x248..0x250]
            .copy_from_slice(&(1_u64 << 63 | 1_u64 << 20 | 7).to_le_bytes());
        let report = probe(&invalid_ordinal).unwrap();
        assert_eq!(
            report.imports(&invalid_ordinal).unwrap_err(),
            "PE import ordinal has reserved bits set"
        );
        let mut unterminated = bytes.clone();
        unterminated[0x280..0x400].fill(b'A');
        assert_eq!(
            probe(&unterminated)
                .unwrap()
                .imports(&unterminated)
                .unwrap_err(),
            "unterminated PE text"
        );
    }

    #[test]
    fn section_names_escape_control_bytes() {
        assert_eq!(section_name(b".x\n\xff"), ".x\\x0a\\xff");
    }

    #[test]
    fn pe32_plus_reports_checked_header_span() {
        let mut bytes = vec![0_u8; 0x80 + 4 + 20 + 0xf0 + 40];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0xa8..0xac].copy_from_slice(&0x1234_u32.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(report.name, "PE32+");
        assert_eq!(report.machine, 0x8664);
        assert_eq!(report.entry, 0x1234);
        assert_eq!(report.sections, Some(1));
        assert_eq!(report.header_span, (0, bytes.len()));
        let entry = report.field("entry").unwrap();
        assert_eq!(
            (entry.offset, entry.width, entry.value, entry.decoder),
            (0xa8, 4, 0x1234, "u32le")
        );
        let sections = report.field("sections").unwrap();
        assert_eq!(
            (sections.offset, sections.width, sections.value),
            (0x86, 2, 1)
        );
        assert!(probe(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn pe_overlay_follows_headers_and_raw_sections() {
        let section_table = 0x80 + 4 + 20 + 0xf0;
        let mut bytes = vec![0_u8; 0x207];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&4_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(b"CODE");
        bytes[0x204..].copy_from_slice(b"GAK");
        let report = probe(&bytes).unwrap();
        assert_eq!(report.overlay_range(bytes.len()).unwrap(), (0x204, 0x207));
        assert_eq!(report.overlay_range(0x204).unwrap(), (0x204, 0x204));
        assert_eq!(
            report.overlay_range(0x203).unwrap_err(),
            "declared binary extent outside captured Source"
        );

        // Header padding is part of the declared header extent.
        bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x208_u32.to_le_bytes());
        assert_eq!(
            probe(&bytes)
                .unwrap()
                .overlay_range(bytes.len())
                .unwrap_err(),
            "declared binary extent outside captured Source"
        );
    }

    fn pe_with_certificates() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x22c];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x98 + 108..0x98 + 112].copy_from_slice(&5_u32.to_le_bytes());
        bytes[0x98 + 144..0x98 + 148].copy_from_slice(&0x208_u32.to_le_bytes());
        bytes[0x98 + 148..0x98 + 152].copy_from_slice(&32_u32.to_le_bytes());
        let section = 0x80 + 4 + 20 + 0xf0;
        bytes[section + 16..section + 20].copy_from_slice(&4_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(b"CODE");
        bytes[0x208..0x20c].copy_from_slice(&11_u32.to_le_bytes());
        bytes[0x20c..0x20e].copy_from_slice(&0x200_u16.to_le_bytes());
        bytes[0x20e..0x210].copy_from_slice(&2_u16.to_le_bytes());
        bytes[0x210..0x213].copy_from_slice(b"ABC");
        bytes[0x218..0x21c].copy_from_slice(&12_u32.to_le_bytes());
        bytes[0x21c..0x21e].copy_from_slice(&0x100_u16.to_le_bytes());
        bytes[0x21e..0x220].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x220..0x224].copy_from_slice(b"DATA");
        bytes[0x228..].copy_from_slice(b"TAIL");
        bytes
    }

    fn pe_with_debug_entries() -> Vec<u8> {
        let mut bytes = vec![0_u8; 0x500];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x98 + 108..0x98 + 112].copy_from_slice(&7_u32.to_le_bytes());
        bytes[0x98 + 160..0x98 + 164].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[0x98 + 164..0x98 + 168].copy_from_slice(&56_u32.to_le_bytes());
        let section = 0x98 + 0xf0;
        bytes[section..section + 6].copy_from_slice(b".rdata");
        bytes[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x204..0x208].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        bytes[0x20c..0x210].copy_from_slice(&2_u32.to_le_bytes());
        bytes[0x210..0x214].copy_from_slice(&39_u32.to_le_bytes());
        bytes[0x218..0x21c].copy_from_slice(&0x480_u32.to_le_bytes());
        bytes[0x228..0x22c].copy_from_slice(&16_u32.to_le_bytes());
        bytes[0x480..0x484].copy_from_slice(b"RSDS");
        bytes[0x484..0x494].copy_from_slice(&[
            0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        bytes[0x494..0x498].copy_from_slice(&2_u32.to_le_bytes());
        bytes[0x498..0x4a7].copy_from_slice(b"build\\demo.pdb\0");
        bytes
    }

    #[test]
    fn pe_debug_entries_include_overlay_codeview_identity_and_validate_all_entries() {
        let bytes = pe_with_debug_entries();
        let report = probe(&bytes).unwrap();
        let entries = report.debug_entries(&bytes).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].offset, entries[0].size), (0x480, 39));
        assert_eq!((entries[0].timestamp, entries[0].kind), (0x1234_5678, 2));
        assert_eq!(entries[0].type_name(), "codeview");
        assert_eq!(entries[0].pdb_path.as_deref(), Some("build\\demo.pdb"));
        assert_eq!(
            entries[0].pdb_guid.as_deref(),
            Some("00112233-4455-6677-8899-aabbccddeeff")
        );
        assert_eq!(entries[0].pdb_age, Some(2));
        assert_eq!(entries[1].type_name(), "repro");
        assert!(entries[1].pdb_path.is_none());

        let mut rva_data = bytes.clone();
        rva_data[0x214..0x218].copy_from_slice(&0x1080_u32.to_le_bytes());
        rva_data[0x218..0x21c].fill(0);
        rva_data.copy_within(0x480..0x4a7, 0x280);
        let entries = probe(&rva_data)
            .unwrap()
            .debug_entries(&rva_data)
            .unwrap()
            .to_vec();
        assert_eq!(entries[0].offset, 0x280);
        assert_eq!(entries[0].pdb_age, Some(2));

        let mut no_directory = bytes.clone();
        no_directory[0x98 + 108..0x98 + 112].copy_from_slice(&6_u32.to_le_bytes());
        assert!(probe(&no_directory)
            .unwrap()
            .debug_entries(&no_directory)
            .unwrap()
            .is_empty());
        let elf = elf64_with_load();
        assert_eq!(
            probe(&elf).unwrap().debug_entries(&elf).unwrap_err(),
            "PE debug entries require a PE image"
        );

        let mut malformed = bytes.clone();
        malformed[0x98 + 164..0x98 + 168].copy_from_slice(&55_u32.to_le_bytes());
        assert_eq!(
            probe(&malformed)
                .unwrap()
                .debug_entries(&malformed)
                .unwrap_err(),
            "PE debug directory has a partial entry"
        );
        let mut malformed = bytes.clone();
        malformed[0x218..0x21c].copy_from_slice(&0x4f0_u32.to_le_bytes());
        assert_eq!(
            probe(&malformed)
                .unwrap()
                .debug_entries(&malformed)
                .unwrap_err(),
            "PE debug data outside captured Source"
        );
        let mut malformed = bytes.clone();
        malformed[0x4a6] = b'X';
        assert_eq!(
            probe(&malformed)
                .unwrap()
                .debug_entries(&malformed)
                .unwrap_err(),
            "unterminated PE PDB path"
        );
        let mut malformed = bytes;
        malformed[0x210..0x214].copy_from_slice(&24_u32.to_le_bytes());
        assert_eq!(
            probe(&malformed)
                .unwrap()
                .debug_entries(&malformed)
                .unwrap_err(),
            "truncated PE CodeView RSDS data"
        );
    }

    #[test]
    fn pe_certificates_are_bounded_aligned_and_keep_payload_offsets() {
        let bytes = pe_with_certificates();
        let report = probe(&bytes).unwrap();
        let certificates = report.certificates(&bytes).unwrap();
        assert_eq!(certificates.len(), 2);
        assert_eq!((certificates[0].offset, certificates[0].size), (0x210, 3));
        assert_eq!((certificates[0].revision, certificates[0].kind), (0x200, 2));
        assert_eq!((certificates[1].offset, certificates[1].size), (0x220, 4));
        assert_eq!(
            &bytes[certificates[1].offset..certificates[1].offset + certificates[1].size],
            b"DATA"
        );
        assert_eq!(report.overlay_range(bytes.len()).unwrap(), (0x204, 0x22c));

        let mut unsigned = bytes.clone();
        unsigned[0x98 + 108..0x98 + 112].copy_from_slice(&0_u32.to_le_bytes());
        assert!(probe(&unsigned)
            .unwrap()
            .certificates(&unsigned)
            .unwrap()
            .is_empty());
        let elf = elf64_with_load();
        assert_eq!(
            probe(&elf).unwrap().certificates(&elf).unwrap_err(),
            "PE certificates require a PE image"
        );

        let mut malformed = bytes.clone();
        malformed[0x98 + 144..0x98 + 148].copy_from_slice(&0x209_u32.to_le_bytes());
        assert!(probe(&malformed)
            .unwrap()
            .certificates(&malformed)
            .unwrap_err()
            .contains("8-byte aligned"));
        let mut malformed = bytes.clone();
        malformed[0x208..0x20c].copy_from_slice(&7_u32.to_le_bytes());
        assert!(probe(&malformed)
            .unwrap()
            .certificates(&malformed)
            .unwrap_err()
            .contains("shorter than its header"));
        let mut malformed = bytes.clone();
        malformed[0x98 + 148..0x98 + 152].copy_from_slice(&31_u32.to_le_bytes());
        assert!(probe(&malformed)
            .unwrap()
            .certificates(&malformed)
            .unwrap_err()
            .contains("exceed directory size"));
        let short = &bytes[..0x21f];
        assert!(probe(short)
            .unwrap()
            .certificates(short)
            .unwrap_err()
            .contains("outside captured Source"));
        let mut malformed = bytes.clone();
        malformed[0x98 + 144..0x98 + 148].copy_from_slice(&0x200_u32.to_le_bytes());
        assert!(probe(&malformed)
            .unwrap()
            .certificates(&malformed)
            .unwrap_err()
            .contains("overlaps headers or sections"));
        let mut oversized = bytes;
        oversized[0x98 + 148..0x98 + 152]
            .copy_from_slice(&((16 * 1024 * 1024 + 1) as u32).to_le_bytes());
        assert!(probe(&oversized)
            .unwrap()
            .certificates(&oversized)
            .unwrap_err()
            .contains("exceeds"));
    }

    #[test]
    fn pe_section_metadata_is_distinct_from_captured_data() {
        let section_table = 0x80 + 4 + 20 + 0xf0;
        let payload = section_table + 40;
        let mut bytes = vec![0_u8; payload + 4];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[section_table..section_table + 5].copy_from_slice(b".text");
        bytes[section_table + 8..section_table + 12].copy_from_slice(&8_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&4_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24]
            .copy_from_slice(&(payload as u32).to_le_bytes());
        bytes[section_table + 36..section_table + 40]
            .copy_from_slice(&0x60000020_u32.to_le_bytes());
        bytes[payload..].copy_from_slice(b"GAK\0");
        let report = probe(&bytes).unwrap();
        let section = report.section(0).unwrap();
        assert_eq!(section.name.as_deref(), Some(".text"));
        assert_eq!((section.file_offset, section.file_size), (payload, 4));
        assert_eq!((section.virtual_address, section.virtual_size), (0x1000, 8));
        assert_eq!(section.flags, 0x60000020);
        assert!(section.file_backed);
        assert!(report.section(1).is_none());
        let short = probe(&bytes[..payload]).unwrap();
        assert_eq!(short.section(0).unwrap().file_size, 4);
    }

    #[test]
    fn pe_rva_views_only_captured_file_backed_bytes() {
        let section_table = 0x80 + 4 + 20 + 0xf0;
        let mut bytes = vec![0_u8; 0x204];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        bytes[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
        bytes[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        bytes[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[section_table + 8..section_table + 12].copy_from_slice(&8_u32.to_le_bytes());
        bytes[section_table + 12..section_table + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        bytes[section_table + 16..section_table + 20].copy_from_slice(&4_u32.to_le_bytes());
        bytes[section_table + 20..section_table + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        bytes[0x200..0x204].copy_from_slice(b"GAK!");
        let report = probe(&bytes).unwrap();
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1000, 0).unwrap_err(),
            "RVA view length must be positive"
        );
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1001, 2).unwrap(),
            (0x201, 0x203)
        );
        assert_eq!(report.pe_offset_rva(bytes.len(), 0x201).unwrap(), 0x1001);
        assert_eq!(report.pe_offset_rva(bytes.len(), 0x80).unwrap(), 0x80);
        assert!(report.pe_offset_rva(bytes.len(), 0x204).is_err());
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x80, 4).unwrap(),
            (0x80, 0x84)
        );
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1003, 2).unwrap_err(),
            "RVA range has no file-backed bytes"
        );
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1008, 1).unwrap_err(),
            "RVA is not mapped to PE file bytes"
        );
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1ff, 2).unwrap_err(),
            "RVA range crosses PE header boundary"
        );
        assert_eq!(
            report.pe_rva_range(0x200, 0x1000, 1).unwrap_err(),
            "RVA data outside captured Source"
        );
        let mut ambiguous = report.clone();
        ambiguous.section_info.push(report.section_info[0].clone());
        assert_eq!(
            ambiguous.pe_rva_range(bytes.len(), 0x1000, 1).unwrap_err(),
            "RVA maps to multiple PE regions"
        );
        assert_eq!(
            ambiguous.pe_offset_rva(bytes.len(), 0x200).unwrap_err(),
            "PE file offset maps to multiple regions"
        );
    }

    #[test]
    fn elf_section_names_and_offsets_use_checked_string_table() {
        let names = b"\0.shstrtab\0.text\0";
        let table_offset = 64 + 3 * 64;
        let data_offset = table_offset + names.len();
        let mut bytes = vec![0_u8; data_offset + 4];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&3_u16.to_le_bytes());
        bytes[62..64].copy_from_slice(&1_u16.to_le_bytes());
        let shstr = 64 + 64;
        bytes[shstr..shstr + 4].copy_from_slice(&1_u32.to_le_bytes());
        bytes[shstr + 4..shstr + 8].copy_from_slice(&3_u32.to_le_bytes());
        bytes[shstr + 24..shstr + 32].copy_from_slice(&(table_offset as u64).to_le_bytes());
        bytes[shstr + 32..shstr + 40].copy_from_slice(&(names.len() as u64).to_le_bytes());
        let text = shstr + 64;
        bytes[text..text + 4].copy_from_slice(&11_u32.to_le_bytes());
        bytes[text + 4..text + 8].copy_from_slice(&1_u32.to_le_bytes());
        bytes[text + 8..text + 16].copy_from_slice(&6_u64.to_le_bytes());
        bytes[text + 16..text + 24].copy_from_slice(&0x401000_u64.to_le_bytes());
        bytes[text + 24..text + 32].copy_from_slice(&(data_offset as u64).to_le_bytes());
        bytes[text + 32..text + 40].copy_from_slice(&4_u64.to_le_bytes());
        bytes[table_offset..data_offset].copy_from_slice(names);
        bytes[data_offset..].copy_from_slice(b"GAK\0");
        let report = probe(&bytes).unwrap();
        let section = report.section(2).unwrap();
        assert_eq!(section.name.as_deref(), Some(".text"));
        assert_eq!((section.file_offset, section.file_size), (data_offset, 4));
        assert_eq!(section.virtual_address, 0x401000);
        assert_eq!(section.flags, 6);
        assert!(!section.writable);
        assert!(section.executable);
        assert_eq!(
            (section.flags_field.offset, section.flags_field.width),
            (text + 8, 8)
        );
        let short = probe(&bytes[..table_offset]).unwrap();
        assert_eq!(short.section(2).unwrap().name, None);
    }

    #[test]
    fn elf_rejects_overflowing_section_data_range() {
        let mut bytes = vec![0_u8; 64 + 2 * 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&2_u16.to_le_bytes());
        let section = 64 + 64;
        bytes[section + 4..section + 8].copy_from_slice(&1_u32.to_le_bytes());
        bytes[section + 24..section + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        bytes[section + 32..section + 40].copy_from_slice(&2_u64.to_le_bytes());
        assert_eq!(
            probe(&bytes).err().as_deref(),
            Some("ELF section range overflow")
        );
    }

    #[test]
    fn elf64_big_endian_and_truncation() {
        let mut bytes = vec![0_u8; 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 2, 1]);
        bytes[18..20].copy_from_slice(&0x003e_u16.to_be_bytes());
        bytes[20..24].copy_from_slice(&1_u32.to_be_bytes());
        bytes[24..32].copy_from_slice(&0x1234_u64.to_be_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_be_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(report.name, "ELF64");
        assert_eq!(report.byte_order, "big-endian");
        assert_eq!(
            (report.kind(), report.bits(), report.endian(), report.arch()),
            ("elf", 64, "big", "x86_64")
        );
        assert_eq!(report.machine, 0x003e);
        assert_eq!(report.entry, 0x1234);
        assert_eq!(
            report.pe_rva_range(bytes.len(), 0x1234, 1).unwrap_err(),
            "formats.rva requires a PE image"
        );
        assert_eq!(report.header_span, (0, 64));
        let entry = report.field("entry").unwrap();
        assert_eq!(
            (entry.offset, entry.width, entry.value, entry.decoder),
            (24, 8, 0x1234, "u64be")
        );
        assert!(probe(&bytes[..63]).is_err());
        bytes[18..20].copy_from_slice(&0x1234_u16.to_be_bytes());
        assert_eq!(probe(&bytes).unwrap().arch(), "unknown");
    }

    #[test]
    fn architecture_names_cover_arm_and_riscv_machine_codes() {
        let mut pe = probe(&pe_with_exports(true)).unwrap();
        for (machine, expected) in [
            (0x01c0, "arm"),
            (0x01c2, "arm"),
            (0x01c4, "arm"),
            (0xaa64, "aarch64"),
            (0xa641, "aarch64"),
            (0xa64e, "aarch64"),
            (0x5032, "riscv"),
            (0x5064, "riscv"),
            (0x5128, "riscv"),
        ] {
            pe.machine = machine;
            assert_eq!(pe.arch(), expected, "PE machine {machine:#06x}");
        }
        pe.machine = 0xffff;
        assert_eq!(pe.arch(), "unknown");

        let mut elf = probe(&elf64_with_needed()).unwrap();
        for (machine, expected) in [(40, "arm"), (183, "aarch64"), (243, "riscv")] {
            elf.machine = machine;
            assert_eq!(elf.arch(), expected, "ELF machine {machine}");
        }
        elf.machine = 0xffff;
        assert_eq!(elf.arch(), "unknown");
    }

    #[test]
    fn elf_extended_section_count_points_to_section_zero() {
        let mut bytes = vec![0_u8; 64 + 2 * 64];
        bytes[0..4].copy_from_slice(b"\x7fELF");
        bytes[4..7].copy_from_slice(&[2, 1, 1]);
        bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
        bytes[40..48].copy_from_slice(&64_u64.to_le_bytes());
        bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
        bytes[58..60].copy_from_slice(&64_u16.to_le_bytes());
        bytes[96..104].copy_from_slice(&2_u64.to_le_bytes());
        let report = probe(&bytes).unwrap();
        assert_eq!(report.sections, Some(2));
        let sections = report.field("sections").unwrap();
        assert_eq!(
            (
                sections.offset,
                sections.width,
                sections.value,
                sections.decoder
            ),
            (96, 8, 2, "u64le")
        );
        assert!(probe(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn unknown_format_fails() {
        assert_eq!(
            probe(b"plain text").err().as_deref(),
            Some("unknown binary format")
        );
    }
}
