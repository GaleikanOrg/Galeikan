use crate::syntax::{
    self, BlockStmt, BlockStmtKind, Expr, ExprKind, FunctionBody, MatchPattern, Op, Param, Stmt,
    StmtKind,
};
use crate::{file_access, formats, project, runtime};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);

struct NativeScratch {
    root: PathBuf,
    path: PathBuf,
}

impl NativeScratch {
    fn new_in(directory: &Path) -> Result<Self, String> {
        let root = fs::canonicalize(directory)
            .map_err(|e| format!("cannot locate native build temporary directory: {e}"))?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for _ in 0..32 {
            let serial = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(
                "galeikan-native-{}-{timestamp}-{serial}",
                std::process::id()
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self { root, path }),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(format!("cannot create native build directory: {error}")),
            }
        }
        Err("cannot create a unique native build directory".into())
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> Result<PathBuf, String> {
        let path = self.path.join(name);
        fs::write(&path, contents).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        Ok(path)
    }
}

impl Drop for NativeScratch {
    fn drop(&mut self) {
        let Ok(path) = fs::canonicalize(&self.path) else {
            return;
        };
        if path.parent() == Some(self.root.as_path())
            && path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("galeikan-native-"))
        {
            let _ = fs::remove_dir_all(path);
        }
    }
}

const MAX_SOURCE: u64 = 8 * 1024 * 1024;
const MAX_SLOTS: usize = 4096;
const MAX_NATIVE_CODE: usize = 16 * 1024 * 1024;
const MAX_RANGE_ITEMS: i64 = 100_000;
const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];
const CRC32_RUNTIME: &str = r#"gak_crc32:
    mov r10, rax
    mov eax, r11d
    not eax
    xor r8d, r8d
gak_crc32_byte:
    cmp r8, rdx
    jae gak_crc32_done
    movzx r9d, BYTE PTR [r10+r8]
    xor eax, r9d
    mov ecx, 8
gak_crc32_bit:
    mov r9d, eax
    and r9d, 1
    neg r9d
    and r9d, 0xedb88320
    shr eax, 1
    xor eax, r9d
    dec ecx
    jnz gak_crc32_bit
    inc r8
    jmp gak_crc32_byte
gak_crc32_done:
    not eax
    ret
"#;
const SHA256_RUNTIME: &str = r#"gak_sha256:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rsi
    push rdi
    sub rsp, 424
    mov rbx, rax
    mov r12, rdx
    cmp r12, 536870912
    ja gak_source_backing_limit
    lea r14, [r12+72]
    shr r14, 6
    xor r13d, r13d
    mov rax, r12
    shl rax, 3
    bswap rax
    mov QWORD PTR [rsp+384], rax
    lea r10, [rip+gak_sha_iv]
    xor ecx, ecx
gak_sha_init:
    mov eax, DWORD PTR [r10+rcx*4]
    mov DWORD PTR [rsp+352+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb gak_sha_init
gak_sha_block:
    cmp r13, r14
    jae gak_sha_output
    xor ecx, ecx
gak_sha_block_byte:
    mov r8, r13
    shl r8, 6
    add r8, rcx
    xor eax, eax
    cmp r8, r12
    jb gak_sha_data_byte
    je gak_sha_pad_byte
    mov r9, r14
    shl r9, 6
    sub r9, 8
    cmp r8, r9
    jb gak_sha_store_byte
    sub r8, r9
    mov al, BYTE PTR [rsp+r8+384]
    jmp gak_sha_store_byte
gak_sha_data_byte:
    mov al, BYTE PTR [rbx+r8]
    jmp gak_sha_store_byte
gak_sha_pad_byte:
    mov al, 128
gak_sha_store_byte:
    mov BYTE PTR [rsp+rcx+32], al
    inc ecx
    cmp ecx, 64
    jb gak_sha_block_byte
    xor ecx, ecx
gak_sha_first_words:
    mov eax, DWORD PTR [rsp+rcx*4+32]
    bswap eax
    mov DWORD PTR [rsp+rcx*4+96], eax
    inc ecx
    cmp ecx, 16
    jb gak_sha_first_words
gak_sha_expand:
    mov eax, DWORD PTR [rsp+rcx*4+36]
    mov r8d, eax
    ror r8d, 7
    mov r9d, eax
    ror r9d, 18
    xor r8d, r9d
    shr eax, 3
    xor r8d, eax
    mov eax, DWORD PTR [rsp+rcx*4+88]
    mov r9d, eax
    ror r9d, 17
    mov r10d, eax
    ror r10d, 19
    xor r9d, r10d
    shr eax, 10
    xor r9d, eax
    mov eax, DWORD PTR [rsp+rcx*4+32]
    add eax, r8d
    add eax, DWORD PTR [rsp+rcx*4+68]
    add eax, r9d
    mov DWORD PTR [rsp+rcx*4+96], eax
    inc ecx
    cmp ecx, 64
    jb gak_sha_expand
    xor ecx, ecx
gak_sha_work_init:
    mov eax, DWORD PTR [rsp+352+rcx*4]
    mov DWORD PTR [rsp+392+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb gak_sha_work_init
    xor ecx, ecx
gak_sha_round:
    mov r8d, DWORD PTR [rsp+420]
    mov eax, DWORD PTR [rsp+408]
    mov r9d, eax
    ror r9d, 6
    mov r10d, eax
    ror r10d, 11
    xor r9d, r10d
    mov r10d, eax
    ror r10d, 25
    xor r9d, r10d
    add r8d, r9d
    mov r9d, eax
    and r9d, DWORD PTR [rsp+412]
    not eax
    and eax, DWORD PTR [rsp+416]
    xor r9d, eax
    add r8d, r9d
    lea r9, [rip+gak_sha_k]
    add r8d, DWORD PTR [r9+rcx*4]
    add r8d, DWORD PTR [rsp+96+rcx*4]
    mov eax, DWORD PTR [rsp+392]
    mov r9d, eax
    ror r9d, 2
    mov r10d, eax
    ror r10d, 13
    xor r9d, r10d
    mov r10d, eax
    ror r10d, 22
    xor r9d, r10d
    mov r10d, eax
    and r10d, DWORD PTR [rsp+396]
    mov r11d, eax
    and r11d, DWORD PTR [rsp+400]
    xor r10d, r11d
    mov edi, DWORD PTR [rsp+396]
    and edi, DWORD PTR [rsp+400]
    xor r10d, edi
    add r9d, r10d
    mov eax, DWORD PTR [rsp+416]
    mov DWORD PTR [rsp+420], eax
    mov eax, DWORD PTR [rsp+412]
    mov DWORD PTR [rsp+416], eax
    mov eax, DWORD PTR [rsp+408]
    mov DWORD PTR [rsp+412], eax
    mov eax, DWORD PTR [rsp+404]
    add eax, r8d
    mov DWORD PTR [rsp+408], eax
    mov eax, DWORD PTR [rsp+400]
    mov DWORD PTR [rsp+404], eax
    mov eax, DWORD PTR [rsp+396]
    mov DWORD PTR [rsp+400], eax
    mov eax, DWORD PTR [rsp+392]
    mov DWORD PTR [rsp+396], eax
    add r8d, r9d
    mov DWORD PTR [rsp+392], r8d
    inc ecx
    cmp ecx, 64
    jb gak_sha_round
    xor ecx, ecx
gak_sha_accumulate:
    mov eax, DWORD PTR [rsp+352+rcx*4]
    add eax, DWORD PTR [rsp+392+rcx*4]
    mov DWORD PTR [rsp+352+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb gak_sha_accumulate
    inc r13
    jmp gak_sha_block
gak_sha_output:
    mov QWORD PTR [rsp+32], 32
    xor ecx, ecx
gak_sha_output_word:
    mov eax, DWORD PTR [rsp+352+rcx*4]
    bswap eax
    mov DWORD PTR [rsp+40+rcx*4], eax
    inc ecx
    cmp ecx, 8
    jb gak_sha_output_word
    lea rax, [rsp+32]
    mov edx, 32
    call gak_to_hex
    add rsp, 424
    pop rdi
    pop rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret
"#;
const CATCHABLE_RESULT_ERRORS: &[(&str, &str)] = &[
    ("gak_call_depth_error", "call depth exceeded"),
    ("gak_call_stack_error", "native call stack exceeds 512 KiB"),
    ("gak_overflow", "integer overflow"),
    ("gak_divzero", "division by zero"),
    ("gak_assert_failed", "assertion failed"),
    ("gak_shift_range", "shift count must be in 0..63"),
    ("gak_range_start", "range start must not be negative"),
    ("gak_range_end", "range end must not be negative"),
    ("gak_range_step", "range step must not be zero"),
    ("gak_range_limit", "range exceeds 100000 items"),
    ("gak_loop_limit", "loop exceeds 100000 items"),
    ("gak_list_index", "list index out of range"),
    ("gak_offset_index", "offset index out of range"),
    ("gak_region_index", "region index out of range"),
    ("gak_text_index", "text index out of range"),
    ("gak_cli_index", "argument index out of range"),
    ("gak_process_address_range", "process address out of range"),
    ("gak_process_length_range", "process length out of range"),
    ("gak_hex_invalid", "invalid hex data"),
    ("gak_hex_odd", "hex data needs an even number of digits"),
    ("gak_hex_limit", "hex data exceeds 1048576 bytes"),
    ("gak_str_limit", "string memory exceeds 64 MiB"),
    ("gak_text_slice_range", "text slice out of range"),
    ("gak_text_search_alloc", "text search allocation failed"),
    ("gak_text_replace_pattern", "replacement pattern exceeds 1048576 bytes"),
    ("gak_text_split_empty", "text separator must not be empty"),
    ("gak_text_split_pattern", "text separator exceeds 1048576 bytes"),
    ("gak_text_split_limit", "text split exceeds 100000 items"),
    ("gak_text_join_limit", "text join exceeds 100000 items"),
    ("gak_bytes_index", "byte index out of range"),
    ("gak_slice_start", "slice start must not be negative"),
    ("gak_slice_end", "slice end must not be negative"),
    ("gak_slice_bounds", "slice out of range"),
    ("gak_binary_offset_negative", "offset must not be negative"),
    ("gak_binary_length_negative", "length must not be negative"),
    ("gak_binary_range_overflow", "range overflow"),
    ("gak_binary_out_of_bounds", "out of bounds"),
    ("gak_glibc_chunk_truncated", "glibc chunk is truncated"),
    ("gak_glibc_chunk_invalid_size", "invalid glibc chunk size"),
    ("gak_crc32_seed_range", "crc32 previous value exceeds u32"),
    ("gak_entropy_window_range", "entropy window must be between 1 and 4096"),
    ("gak_entropy_step_range", "entropy step must be between 1 and 4096"),
    ("gak_entropy_windows_limit", "too many entropy windows"),
    ("gak_bits_offset", "bit offset must not be negative"),
    ("gak_bits_count", "bit count must be between 1 and 64"),
    ("gak_bits_bounds", "bit range out of bounds"),
    ("gak_bits_order", "bit order must be lsb0 or msb0"),
    ("gak_bits_value", "bit value does not fit count"),
    ("gak_bits_signed_value", "signed bit value does not fit count"),
    (
        "gak_analyze_max",
        "max_bytes must be between 0 and 536870912",
    ),
    ("gak_binary_unknown_decoder", "unknown decoder"),
    ("gak_uleb_truncated", "truncated ULEB128"),
    ("gak_uleb_overflow", "ULEB128 overflow"),
    ("gak_uleb_noncanonical", "non-canonical ULEB128"),
    ("gak_sleb_truncated", "truncated SLEB128"),
    ("gak_sleb_overflow", "SLEB128 overflow"),
    ("gak_sleb_noncanonical", "non-canonical SLEB128"),
    ("gak_hexdump_limit", "hexdump length exceeds 4096 bytes"),
    (
        "gak_text_offset_negative",
        "text offset must not be negative",
    ),
    ("gak_max_chars_range", "max_chars out of range"),
    ("gak_max_chars_limit", "max_chars must be 1 to 4096"),
    (
        "gak_text_encoding",
        "text encoding must be ascii, utf8, utf16le, or utf16be",
    ),
    ("gak_text_offset_bounds", "text offset out of bounds"),
    ("gak_text_not_printable", "no printable text at offset"),
    ("gak_cstring_offset_negative", "string offset must not be negative"),
    ("gak_cstring_max_range", "max_bytes out of range"),
    ("gak_cstring_max_limit", "max_bytes must be 1 to 4096"),
    ("gak_cstring_offset_bounds", "string offset out of bounds"),
    ("gak_cstring_unterminated", "unterminated string within max_bytes"),
    ("gak_cstring_utf8", "invalid UTF-8 string"),
    ("gak_utf8_length_range", "string length out of range"),
    ("gak_utf8_length_limit", "string length must be at most 4096"),
    ("gak_utf8_bounds", "string range out of bounds"),
    ("gak_wstring_max_range", "max_units out of range"),
    ("gak_wstring_max_limit", "max_units must be 1 to 4096"),
    ("gak_wstring_encoding", "string encoding must be utf16le or utf16be"),
    ("gak_wstring_unterminated", "unterminated string within max_units"),
    ("gak_wstring_utf16", "invalid UTF-16 string"),
    (
        "gak_strings_minimum_range",
        "minimum string length out of range",
    ),
    (
        "gak_strings_minimum_limit",
        "minimum string length must be 1 to 4096",
    ),
    ("gak_strings_many", "too many strings"),
    ("gak_hunt_invalid_hex", "invalid hex pattern"),
    ("gak_hunt_hex_limit", "hex pattern exceeds 1048576 bytes"),
    (
        "gak_hunt_odd_hex",
        "hex pattern needs an even number of nibbles",
    ),
    ("gak_hunt_mask_limit", "masked hex pattern exceeds 64 bytes"),
    ("gak_hunt_empty", "empty search pattern"),
    ("gak_hunt_many", "too many matches"),
    ("gak_diff_limit_negative", "max_differences out of range"),
    ("gak_diff_limit", "max_differences must be at most 10000"),
    ("gak_diff_many", "LimitExceeded: too many differences"),
    ("gak_bit_distance_length", "bit_distance requires equal Source lengths"),
    ("gak_patch_empty", "patch data must not be empty"),
    (
        "gak_patch_limit",
        "LimitExceeded: patch exceeds 1048576 bytes",
    ),
    (
        "gak_splice_insert_limit",
        "LimitExceeded: splice insertion exceeds 1048576 bytes",
    ),
    (
        "gak_splice_empty",
        "splice must insert or remove at least one byte",
    ),
    ("gak_splice_size_overflow", "splice size overflow"),
    (
        "gak_splice_size_limit",
        "LimitExceeded: Source exceeds 536870912 bytes",
    ),
    (
        "gak_observation_value_range",
        "Observation value does not fit i64",
    ),
    ("gak_audit_min_negative", "minimum must not be negative"),
    ("gak_audit_max_negative", "maximum must not be negative"),
    ("gak_audit_expected_negative", "expected value must not be negative"),
    ("gak_audit_range", "maximum must be at least minimum"),
    ("gak_audit_rule", "rule id must be 1 to 128 ASCII letters, digits, '.', '_', ':', or '-'"),
    ("gak_audit_signal_expectation", "signal expectation must be present or absent"),
    ("gak_audit_pattern_limit", "search pattern exceeds 4096 bytes"),
    (
        "gak_source_depth",
        "LimitExceeded: Source derivation depth exceeds 64",
    ),
    (
        "gak_bytes_limit",
        "LimitExceeded: bytes result exceeds 1048576 bytes",
    ),
    ("gak_base64_invalid", "invalid base64 data"),
    ("gak_utf16_invalid", "invalid UTF-16 data"),
    ("gak_latin1_unrepresentable", "character not representable in Latin-1"),
    ("gak_repeat_negative", "repeat count must not be negative"),
    ("gak_repeat_count_limit", "repeat count exceeds 1048576"),
    ("gak_xor_empty_key", "xor key must not be empty"),
    ("gak_bitwise_empty_key", "bitwise key must not be empty"),
    ("gak_rotate_count", "rotate count must be in 0..7"),
    ("gak_pack_negative", "pack expects a nonnegative value"),
    (
        "gak_pack_encoding",
        "pack encoding must be u8, i8, u16le/be, i16le/be, u24le/be, i24le/be, u32le/be, i32le/be, u64le/be, i64le/be, uleb128, or sleb128",
    ),
    ("gak_pack_range_u8", "pack value out of range for u8"),
    ("gak_pack_range_u16le", "pack value out of range for u16le"),
    ("gak_pack_range_u16be", "pack value out of range for u16be"),
    ("gak_pack_range_u24le", "pack value out of range for u24le"),
    ("gak_pack_range_u24be", "pack value out of range for u24be"),
    ("gak_pack_range_u32le", "pack value out of range for u32le"),
    ("gak_pack_range_u32be", "pack value out of range for u32be"),
    ("gak_pack_range_i8", "pack value out of range for i8"),
    ("gak_pack_range_i16le", "pack value out of range for i16le"),
    ("gak_pack_range_i16be", "pack value out of range for i16be"),
    ("gak_pack_range_i24le", "pack value out of range for i24le"),
    ("gak_pack_range_i24be", "pack value out of range for i24be"),
    ("gak_pack_range_i32le", "pack value out of range for i32le"),
    ("gak_pack_range_i32be", "pack value out of range for i32be"),
    ("gak_pack_range_i64le", "pack value out of range for i64le"),
    ("gak_pack_range_i64be", "pack value out of range for i64be"),
    ("gak_pack_range_sleb128", "pack value out of range for sleb128"),
    (
        "gak_result_invalid",
        "result.fail needs a nonempty message of at most 4096 bytes",
    ),
    (
        "gak_result_message_success",
        "result.message requires a failed Result",
    ),
];
const DYNAMIC_RESULT_ERRORS: &[&str] = &[
    "gak_text_limit_dynamic",
    "gak_analyze_error_dynamic",
    "gak_python_error_dynamic",
];

fn rewrite_runtime_error_branches(
    segment: &str,
    mut next_label: impl FnMut() -> String,
) -> (String, Vec<(String, Option<&'static str>)>) {
    let mut rewritten = String::with_capacity(segment.len());
    let mut labels = HashMap::<&str, String>::new();
    let mut catches = Vec::new();
    for line in segment.split_inclusive('\n') {
        let mut words = line.split_whitespace();
        let (Some(instruction), Some(target), None) = (words.next(), words.next(), words.next())
        else {
            rewritten.push_str(line);
            continue;
        };
        if !instruction.starts_with('j') {
            rewritten.push_str(line);
            continue;
        }
        let message = CATCHABLE_RESULT_ERRORS
            .iter()
            .find(|(name, _)| *name == target)
            .map(|(_, message)| Some(*message))
            .or_else(|| DYNAMIC_RESULT_ERRORS.contains(&target).then_some(None));
        let Some(message) = message else {
            rewritten.push_str(line);
            continue;
        };
        let label = labels.entry(target).or_insert_with(|| {
            let label = next_label();
            catches.push((label.clone(), message));
            label
        });
        let at = line.rfind(target).expect("branch target occurs in its line");
        rewritten.push_str(&line[..at]);
        rewritten.push_str(label);
        rewritten.push_str(&line[at + target.len()..]);
    }
    (rewritten, catches)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scalar {
    Int,
    UInt,
    Bool,
    Str,
    Bytes,
    PythonDynamic,
    Source,
    HttpResponse,
    Instruction,
    Disassembly,
    Format,
    Section,
    Observation,
    Finding,
    Offsets,
    Diff,
    Regions,
    Region,
    Record(u32),
    Result(Option<ResultValue>),
    ListInt,
    ListUInt,
    ListBool,
    ListStr,
    ListBytes,
    ListSource,
    ListHttpResponse,
    ListInstruction,
    ListDisassembly,
    ListFormat,
    ListSection,
    ListObservation,
    ListFinding,
    ListOffsets,
    ListDiff,
    ListRegions,
    ListRegion,
    ListRecord(u32),
    ListEmpty,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ResultValue {
    Int,
    UInt,
    Bool,
    Str,
    Bytes,
    PythonDynamic,
    Source,
    HttpResponse,
    Format,
    Section,
    Observation,
    Finding,
    Offsets,
    Diff,
    Regions,
    Region,
    Record(u32),
    ListInt,
    ListUInt,
    ListBool,
    ListStr,
    ListBytes,
    ListSource,
    ListHttpResponse,
    ListInstruction,
    ListDisassembly,
    ListFormat,
    ListSection,
    ListObservation,
    ListFinding,
    ListOffsets,
    ListDiff,
    ListRegions,
    ListRegion,
    ListRecord(u32),
    ListEmpty,
}

impl ResultValue {
    fn from_scalar(kind: Scalar) -> Option<Self> {
        match kind {
            Scalar::Int => Some(Self::Int),
            Scalar::UInt => Some(Self::UInt),
            Scalar::Bool => Some(Self::Bool),
            Scalar::Str => Some(Self::Str),
            Scalar::Bytes => Some(Self::Bytes),
            Scalar::PythonDynamic => Some(Self::PythonDynamic),
            Scalar::Source => Some(Self::Source),
            Scalar::HttpResponse => Some(Self::HttpResponse),
            Scalar::Format => Some(Self::Format),
            Scalar::Section => Some(Self::Section),
            Scalar::Observation => Some(Self::Observation),
            Scalar::Finding => Some(Self::Finding),
            Scalar::Offsets => Some(Self::Offsets),
            Scalar::Diff => Some(Self::Diff),
            Scalar::Regions => Some(Self::Regions),
            Scalar::Region => Some(Self::Region),
            Scalar::Record(id) => Some(Self::Record(id)),
            Scalar::ListInt => Some(Self::ListInt),
            Scalar::ListUInt => Some(Self::ListUInt),
            Scalar::ListBool => Some(Self::ListBool),
            Scalar::ListStr => Some(Self::ListStr),
            Scalar::ListBytes => Some(Self::ListBytes),
            Scalar::ListSource => Some(Self::ListSource),
            Scalar::ListHttpResponse => Some(Self::ListHttpResponse),
            Scalar::ListInstruction => Some(Self::ListInstruction),
            Scalar::ListDisassembly => Some(Self::ListDisassembly),
            Scalar::ListFormat => Some(Self::ListFormat),
            Scalar::ListSection => Some(Self::ListSection),
            Scalar::ListObservation => Some(Self::ListObservation),
            Scalar::ListFinding => Some(Self::ListFinding),
            Scalar::ListOffsets => Some(Self::ListOffsets),
            Scalar::ListDiff => Some(Self::ListDiff),
            Scalar::ListRegions => Some(Self::ListRegions),
            Scalar::ListRegion => Some(Self::ListRegion),
            Scalar::ListRecord(id) => Some(Self::ListRecord(id)),
            Scalar::ListEmpty => Some(Self::ListEmpty),
            _ => None,
        }
    }

    fn scalar(self) -> Scalar {
        match self {
            Self::Int => Scalar::Int,
            Self::UInt => Scalar::UInt,
            Self::Bool => Scalar::Bool,
            Self::Str => Scalar::Str,
            Self::Bytes => Scalar::Bytes,
            Self::PythonDynamic => Scalar::PythonDynamic,
            Self::Source => Scalar::Source,
            Self::HttpResponse => Scalar::HttpResponse,
            Self::Format => Scalar::Format,
            Self::Section => Scalar::Section,
            Self::Observation => Scalar::Observation,
            Self::Finding => Scalar::Finding,
            Self::Offsets => Scalar::Offsets,
            Self::Diff => Scalar::Diff,
            Self::Regions => Scalar::Regions,
            Self::Region => Scalar::Region,
            Self::Record(id) => Scalar::Record(id),
            Self::ListInt => Scalar::ListInt,
            Self::ListUInt => Scalar::ListUInt,
            Self::ListBool => Scalar::ListBool,
            Self::ListStr => Scalar::ListStr,
            Self::ListBytes => Scalar::ListBytes,
            Self::ListSource => Scalar::ListSource,
            Self::ListHttpResponse => Scalar::ListHttpResponse,
            Self::ListInstruction => Scalar::ListInstruction,
            Self::ListDisassembly => Scalar::ListDisassembly,
            Self::ListFormat => Scalar::ListFormat,
            Self::ListSection => Scalar::ListSection,
            Self::ListObservation => Scalar::ListObservation,
            Self::ListFinding => Scalar::ListFinding,
            Self::ListOffsets => Scalar::ListOffsets,
            Self::ListDiff => Scalar::ListDiff,
            Self::ListRegions => Scalar::ListRegions,
            Self::ListRegion => Scalar::ListRegion,
            Self::ListRecord(id) => Scalar::ListRecord(id),
            Self::ListEmpty => Scalar::ListEmpty,
        }
    }
}

impl Scalar {
    fn list_of(element: Self) -> Result<Self, String> {
        match element {
            Self::Int => Ok(Self::ListInt),
            Self::UInt => Ok(Self::ListUInt),
            Self::Bool => Ok(Self::ListBool),
            Self::Str => Ok(Self::ListStr),
            Self::Bytes => Ok(Self::ListBytes),
            Self::Source => Ok(Self::ListSource),
            Self::HttpResponse => Ok(Self::ListHttpResponse),
            Self::Instruction => Ok(Self::ListInstruction),
            Self::Disassembly => Ok(Self::ListDisassembly),
            Self::Format => Ok(Self::ListFormat),
            Self::Section => Ok(Self::ListSection),
            Self::Observation => Ok(Self::ListObservation),
            Self::Finding => Ok(Self::ListFinding),
            Self::Offsets => Ok(Self::ListOffsets),
            Self::Diff => Ok(Self::ListDiff),
            Self::Regions => Ok(Self::ListRegions),
            Self::Region => Ok(Self::ListRegion),
            Self::Record(id) => Ok(Self::ListRecord(id)),
            _ => Err("native nested lists are not yet supported".into()),
        }
    }

    fn element(self) -> Option<Self> {
        match self {
            Self::ListInt => Some(Self::Int),
            Self::ListUInt => Some(Self::UInt),
            Self::ListBool => Some(Self::Bool),
            Self::ListStr => Some(Self::Str),
            Self::ListBytes => Some(Self::Bytes),
            Self::ListSource => Some(Self::Source),
            Self::ListHttpResponse => Some(Self::HttpResponse),
            Self::ListInstruction => Some(Self::Instruction),
            Self::ListDisassembly => Some(Self::Disassembly),
            Self::ListFormat => Some(Self::Format),
            Self::ListSection => Some(Self::Section),
            Self::ListObservation => Some(Self::Observation),
            Self::ListFinding => Some(Self::Finding),
            Self::ListOffsets => Some(Self::Offsets),
            Self::ListDiff => Some(Self::Diff),
            Self::ListRegions => Some(Self::Regions),
            Self::ListRegion => Some(Self::Region),
            Self::ListRecord(id) => Some(Self::Record(id)),
            _ => None,
        }
    }

    fn accepts(self, actual: Self) -> bool {
        self == actual
            || (actual == Self::ListEmpty && self.element().is_some())
            || matches!((self, actual), (Self::Result(Some(_)), Self::Result(None)))
            || matches!((self, actual), (Self::Result(Some(a)), Self::Result(Some(b))) if a.scalar().accepts(b.scalar()))
    }

    fn merge(self, other: Self) -> Option<Self> {
        if self.accepts(other) {
            Some(self)
        } else if other.accepts(self) {
            Some(other)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
struct Binding {
    slot: usize,
    kind: Scalar,
    mutable: bool,
}

#[derive(Clone)]
struct NativeFunction {
    module: PathBuf,
    params: Vec<Param>,
    result_type: Option<String>,
    body: FunctionBody,
}

#[derive(Clone)]
struct NativeRecord {
    name: String,
    module: PathBuf,
    fields: Vec<(String, Scalar)>,
}

struct NativeModule {
    path: PathBuf,
    imports: HashMap<String, NativeImport>,
    statements: Vec<Stmt>,
}

#[derive(Clone)]
enum NativeImport {
    Local(PathBuf),
    File,
    Python(PathBuf, String),
    Process,
    Syscall,
    Net,
    Iter,
    Cli,
    List,
    Result,
    Bytes,
    Text,
    Binary,
    Asm,
    Lab,
    Audit,
    Formats,
}

struct PythonImport {
    path: PathBuf,
    digest: String,
    function: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PythonRequestKind {
    Call,
    Get,
    Discard,
    CallDynamic,
    GetDynamic,
}

struct Codegen {
    code: String,
    data: String,
    labels: usize,
    slots: usize,
    windows: bool,
    functions: HashMap<(PathBuf, String), NativeFunction>,
    records: HashMap<u32, NativeRecord>,
    record_lookup: HashMap<(PathBuf, String), u32>,
    module_imports: HashMap<PathBuf, HashMap<String, NativeImport>>,
    module_scopes: HashMap<PathBuf, HashMap<String, Binding>>,
    root_module: PathBuf,
    active_module: PathBuf,
    root_scope: HashMap<String, Binding>,
    active_calls: Vec<(PathBuf, String)>,
    active_frames: Vec<ActiveFrame>,
    return_contexts: Vec<ReturnContext>,
    loop_targets: Vec<(String, String)>,
    error_prefixes: Vec<String>,
    uses_file_read: bool,
    uses_python: bool,
    uses_process: bool,
    uses_net: bool,
    uses_text: bool,
    uses_formats: bool,
    uses_import_fingerprint: bool,
    uses_bits: bool,
    uses_lab: bool,
}

struct NativeHunt {
    source: usize,
    needle: usize,
    mask: usize,
    kind: usize,
    offsets: usize,
    rule: Option<usize>,
}

#[derive(Clone)]
struct ReturnContext {
    label: String,
    types: Vec<Scalar>,
    result_type: Option<Scalar>,
    expected_scalar: Option<Scalar>,
    error_depth: usize,
    stack_slot: Option<usize>,
    depth_slot: Option<usize>,
    base_slot: Option<usize>,
}

#[derive(Clone)]
struct ActiveFrame {
    key: (PathBuf, String),
    body_label: String,
    params: Vec<(usize, Scalar)>,
    return_kind: Option<Scalar>,
}

fn module_target(
    importer: &Path,
    target: &str,
    project: &project::Project,
) -> Result<PathBuf, String> {
    if target.starts_with("std.") || target.starts_with("py.") || target.starts_with("py:") {
        return Err(format!(
            "native compiler does not yet support standard or Python module {target}"
        ));
    }
    let candidate = if let Some(package_target) = target.strip_prefix("pkg.") {
        let (package, module) = package_target
            .split_once('.')
            .unwrap_or((package_target, "main"));
        let base = project
            .packages
            .get(package)
            .ok_or_else(|| format!("unknown native package {package}"))?;
        project::source_module_path(base, module)?
    } else {
        project::source_module_path(importer.parent().ok_or("module has no parent")?, target)?
    };
    let path = candidate
        .canonicalize()
        .map_err(|e| format!("cannot read native module {}: {e}", candidate.display()))?;
    if !path.starts_with(&project.root) {
        return Err(format!("native module outside project: {}", path.display()));
    }
    Ok(path)
}

fn python_module_target(
    importer: &Path,
    target: &str,
    project: &project::Project,
) -> Result<(PathBuf, String), String> {
    let requested =
        project::python_module_path(importer.parent().ok_or("module has no parent")?, target)?;
    let path = requested
        .canonicalize()
        .map_err(|e| format!("cannot read Python module {}: {e}", requested.display()))?;
    if !path.starts_with(&project.root) {
        return Err(format!("Python import outside project: {}", path.display()));
    }
    let (file, _) = file_access::open_authorized(&path, std::slice::from_ref(&project.root))
        .map_err(|e| format!("cannot read Python module {}: {e}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("cannot inspect Python module {}: {e}", path.display()))?;
    if metadata.len() > MAX_SOURCE {
        return Err(format!("Python module exceeds 8 MiB: {}", path.display()));
    }
    let mut source = Vec::new();
    file.take(MAX_SOURCE + 1)
        .read_to_end(&mut source)
        .map_err(|e| format!("cannot read Python module {}: {e}", path.display()))?;
    if source.len() as u64 > MAX_SOURCE {
        return Err(format!("Python module exceeds 8 MiB: {}", path.display()));
    }
    let digest = Sha256::digest(source);
    Ok((
        path,
        digest.iter().map(|byte| format!("{byte:02x}")).collect(),
    ))
}

fn native_python_module_path(entry: &Path, module: &Path) -> Result<String, String> {
    let base = entry.parent().ok_or("native entry has no parent")?;
    let base_parts = base.components().collect::<Vec<_>>();
    let module_parts = module.components().collect::<Vec<_>>();
    let shared = base_parts
        .iter()
        .zip(&module_parts)
        .take_while(|(left, right)| left == right)
        .count();
    if shared == 0 {
        return Err("Python module and native executable must be on the same volume".into());
    }
    let mut relative = PathBuf::new();
    for _ in shared..base_parts.len() {
        relative.push("..");
    }
    for part in &module_parts[shared..] {
        relative.push(part.as_os_str());
    }
    let relative = relative
        .to_str()
        .ok_or("Python module path is not Unicode")?
        .replace('\\', "/");
    Ok(format!("galeikan-exe:{relative}"))
}

fn collect_module(
    path: PathBuf,
    project: &project::Project,
    checked_hashes: &HashMap<PathBuf, [u8; 32]>,
    loading: &mut HashSet<PathBuf>,
    modules: &mut HashMap<PathBuf, NativeModule>,
    order: &mut Vec<PathBuf>,
) -> Result<(), String> {
    if modules.contains_key(&path) {
        return Ok(());
    }
    if !loading.insert(path.clone()) {
        return Err(format!("native cyclic import: {}", path.display()));
    }
    if loading.len() > 64 {
        return Err("native import depth exceeds 64 modules".into());
    }
    let mut source_bytes = Vec::new();
    file_access::open_authorized(&path, std::slice::from_ref(&project.root))
        .map_err(|e| format!("{}: {e}", path.display()))?
        .0
        .take(MAX_SOURCE + 1)
        .read_to_end(&mut source_bytes)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if source_bytes.len() as u64 > MAX_SOURCE {
        return Err(format!("{}: source exceeds 8 MiB", path.display()));
    }
    let actual_hash: [u8; 32] = Sha256::digest(&source_bytes).into();
    if checked_hashes.get(&path) != Some(&actual_hash) {
        return Err(format!(
            "{}: source changed after validation; retry compilation",
            path.display()
        ));
    }
    let source = String::from_utf8(source_bytes)
        .map_err(|_| format!("{}: source is not UTF-8", path.display()))?;
    let statements =
        syntax::parse(syntax::lex(&source).map_err(|e| format!("{}:{e}", path.display()))?)
            .map_err(|e| format!("{}:{e}", path.display()))?;
    let mut imports = HashMap::new();
    for statement in &statements {
        if let StmtKind::Import(target, alias, _) = &statement.kind {
            if target == "std.iter" {
                imports.insert(alias.clone(), NativeImport::Iter);
                continue;
            }
            if target == "std.cli" {
                imports.insert(alias.clone(), NativeImport::Cli);
                continue;
            }
            if target == "std.list" {
                imports.insert(alias.clone(), NativeImport::List);
                continue;
            }
            if target == "std.result" {
                imports.insert(alias.clone(), NativeImport::Result);
                continue;
            }
            if target == "std.bytes" {
                imports.insert(alias.clone(), NativeImport::Bytes);
                continue;
            }
            if target == "std.text" {
                imports.insert(alias.clone(), NativeImport::Text);
                continue;
            }
            if target == "std.binary" {
                imports.insert(alias.clone(), NativeImport::Binary);
                continue;
            }
            if target == "std.file" {
                imports.insert(alias.clone(), NativeImport::File);
                continue;
            }
            if target == "std.asm" {
                imports.insert(alias.clone(), NativeImport::Asm);
                continue;
            }
            if target == "std.lab" {
                imports.insert(alias.clone(), NativeImport::Lab);
                continue;
            }
            if target == "std.audit" {
                imports.insert(alias.clone(), NativeImport::Audit);
                continue;
            }
            if target == "std.formats" {
                imports.insert(alias.clone(), NativeImport::Formats);
                continue;
            }
            if target == "std.process" {
                imports.insert(alias.clone(), NativeImport::Process);
                continue;
            }
            if target == "std.syscall" {
                imports.insert(alias.clone(), NativeImport::Syscall);
                continue;
            }
            if target == "std.net" {
                imports.insert(alias.clone(), NativeImport::Net);
                continue;
            }
            if target.starts_with("py.") || target.starts_with("py:") {
                if !statements.iter().any(|item| matches!(&item.kind,
                    StmtKind::Requires(effects) if effects.iter().any(|effect| effect == "python.exec")
                )) {
                    return Err(format!("{}:{}:{}: python.exec was not declared", path.display(), statement.line, statement.col));
                }
                let (python, hash) = python_module_target(&path, target, project).map_err(|e| {
                    format!(
                        "{}:{}:{}: {e}",
                        path.display(),
                        statement.line,
                        statement.col
                    )
                })?;
                imports.insert(alias.clone(), NativeImport::Python(python, hash));
                continue;
            }
            let child = module_target(&path, target, project).map_err(|e| {
                format!(
                    "{}:{}:{}: {e}",
                    path.display(),
                    statement.line,
                    statement.col
                )
            })?;
            collect_module(
                child.clone(),
                project,
                checked_hashes,
                loading,
                modules,
                order,
            )?;
            imports.insert(alias.clone(), NativeImport::Local(child));
        }
    }
    loading.remove(&path);
    order.push(path.clone());
    modules.insert(
        path.clone(),
        NativeModule {
            path,
            imports,
            statements,
        },
    );
    Ok(())
}

pub fn check(script: &Path) -> Result<(), String> {
    compile_inner(script, false, true).map(|_| ())
}

pub fn compile(script: &Path, emit_asm: bool) -> Result<PathBuf, String> {
    compile_inner(script, emit_asm, false)?.ok_or("native compiler produced no output".into())
}

fn compile_inner(script: &Path, emit_asm: bool, check_only: bool) -> Result<Option<PathBuf>, String> {
    if !cfg!(any(target_os = "windows", target_os = "linux")) || !cfg!(target_arch = "x86_64") {
        return Err("native compiler currently requires Windows or Linux x86-64".into());
    }
    let checked_hashes = runtime::checked_source_hashes(script)?;
    let path = script
        .canonicalize()
        .map_err(|e| format!("cannot read script {}: {e}", script.display()))?;
    let project = project::resolve(&path)?;
    let mut modules = HashMap::new();
    let mut order = Vec::new();
    collect_module(
        path.clone(),
        &project,
        &checked_hashes,
        &mut HashSet::new(),
        &mut modules,
        &mut order,
    )?;
    if order.len() > 4096 {
        return Err("native program exceeds 4096 modules".into());
    }
    let mut records = HashMap::new();
    let mut record_lookup = HashMap::new();
    for module_path in &order {
        let module = &modules[module_path];
        for statement in &module.statements {
            if let StmtKind::Struct(name, fields) = &statement.kind {
                let native_fields = fields
                    .iter()
                    .map(|field| {
                        Ok((
                            field.name.clone(),
                            native_type(
                                field
                                    .annotation
                                    .as_deref()
                                    .ok_or("struct field type missing")?,
                                module_path,
                                &module.imports,
                                &record_lookup,
                            )?,
                        ))
                    })
                    .collect::<Result<Vec<_>, String>>()
                    .map_err(|e| {
                        format!(
                            "{}:{}:{}: {e}",
                            module.path.display(),
                            statement.line,
                            statement.col
                        )
                    })?;
                let id = u32::try_from(records.len() + 1)
                    .map_err(|_| "native program has too many struct types")?;
                records.insert(
                    id,
                    NativeRecord {
                        name: name.clone(),
                        module: module_path.clone(),
                        fields: native_fields,
                    },
                );
                record_lookup.insert((module_path.clone(), name.clone()), id);
            }
        }
    }
    let mut functions = HashMap::new();
    for module_path in &order {
        let module = &modules[module_path];
        for statement in &module.statements {
            if let StmtKind::Function(name, params, result_type, body) = &statement.kind {
                for param in params {
                    if let Some(annotation) = &param.annotation {
                        native_type(annotation, module_path, &module.imports, &record_lookup)?;
                    }
                }
                if let Some(result_type) = result_type {
                    native_type(result_type, module_path, &module.imports, &record_lookup)?;
                }
                functions.insert(
                    (module_path.clone(), name.clone()),
                    NativeFunction {
                        module: module_path.clone(),
                        params: params.clone(),
                        result_type: result_type.clone(),
                        body: body.clone(),
                    },
                );
            }
        }
    }
    let module_imports = modules
        .iter()
        .map(|(key, module)| (key.clone(), module.imports.clone()))
        .collect();
    let mut generator = Codegen {
        code: String::new(),
        data: String::new(),
        labels: 0,
        // Slots 1 and 2 are reserved for the stack guard and function return value.
        slots: 2,
        windows: cfg!(target_os = "windows"),
        functions,
        records,
        record_lookup,
        module_imports,
        module_scopes: HashMap::new(),
        root_module: path.clone(),
        active_module: path.clone(),
        root_scope: HashMap::new(),
        active_calls: Vec::new(),
        active_frames: Vec::new(),
        return_contexts: Vec::new(),
        loop_targets: Vec::new(),
        error_prefixes: Vec::new(),
        uses_file_read: false,
        uses_python: false,
        uses_process: false,
        uses_net: false,
        uses_text: false,
        uses_formats: false,
        uses_import_fingerprint: false,
        uses_bits: false,
        uses_lab: false,
    };
    for module_path in &order {
        let module = &modules[module_path];
        let is_root = module_path == &path;
        generator.active_module = module_path.clone();
        let mut scope = HashMap::new();
        for statement in &module.statements {
            let root_action = is_root
                && matches!(
                    statement.kind,
                    StmtKind::Assign(_, _)
                        | StmtKind::Expr(_)
                        | StmtKind::Print(_)
                        | StmtKind::Impact(_)
                        | StmtKind::While(_, _)
                        | StmtKind::For(_, _, _)
                        | StmtKind::If(_, _, _)
                );
            let skip_action = root_action.then(|| generator.label());
            if let Some(label) = &skip_action {
                writeln!(
                    generator.code,
                    "    cmp BYTE PTR [rip+gak_native_call_mode], 0\n    jne {label}"
                )
                .unwrap();
            }
            let error_prefix = match &statement.kind {
                StmtKind::Let(_, _, _) | StmtKind::Var(_, _, _) => {
                    format!("{}:{}: ", module.path.display(), statement.line)
                }
                _ => format!(
                    "{}:{}:{}: ",
                    module.path.display(),
                    statement.line,
                    statement.col
                ),
            };
            generator.error_prefixes.push(error_prefix);
            let start = generator.code.len();
            let result = match &statement.kind {
                StmtKind::Requires(effects)
                    if effects.iter().all(|effect| {
                        effect == "file.read"
                            || effect == "file.write"
                            || effect == "python.exec"
                            || effect == "process.inspect"
                            || effect == "net.connect"
                            || effect == "syscall.raw"
                            || effect == "case.write"
                    }) =>
                {
                    if effects.iter().any(|effect| effect == "case.write") {
                        generator.uses_file_read = true;
                    }
                    Ok(())
                }
                StmtKind::Import(_, _, _)
                | StmtKind::Function(_, _, _, _)
                | StmtKind::Struct(_, _) => Ok(()),
                StmtKind::Let(name, annotation, expr) => {
                    generator.binding(name, annotation.as_deref(), expr, false, &mut scope)
                }
                StmtKind::Var(name, annotation, expr) => {
                    generator.binding(name, annotation.as_deref(), expr, true, &mut scope)
                }
                StmtKind::Assign(name, expr) if is_root => {
                    generator.tick();
                    generator.assign(name, expr, &scope)
                }
                StmtKind::Expr(expr) if is_root => {
                    generator.tick();
                    generator.discard_call(expr, &scope)
                }
                StmtKind::Print(expr) if is_root => {
                    generator.tick();
                    generator.print(expr, &scope)
                }
                StmtKind::Impact(expr) if is_root => {
                    generator.tick();
                    generator.impact(expr, &scope)
                }
                StmtKind::While(condition, body) if is_root => {
                    generator.tick();
                    generator.while_loop(condition, body, &scope)
                }
                StmtKind::For(name, iterable, body) if is_root => {
                    generator.tick();
                    generator.for_range(name, iterable, body, &scope)
                }
                StmtKind::If(condition, yes, no) if is_root => {
                    generator.tick();
                    generator.if_statement(condition, yes, no, &scope)
                }
                _ => Err("this statement or effect is not supported by the native compiler".into()),
            };
            if result.is_ok() {
                generator.capture_runtime_errors(start)?;
            }
            if let Some(label) = skip_action {
                writeln!(generator.code, "{label}:").unwrap();
            }
            generator.error_prefixes.pop();
            result.map_err(|e| {
                format!(
                    "{}:{}:{}: {e}",
                    module.path.display(),
                    statement.line,
                    statement.col
                )
            })?;
            generator
                .module_scopes
                .insert(module_path.clone(), scope.clone());
            if is_root {
                generator.root_scope = scope.clone();
            }
            generator.ensure_size()?;
        }
    }
    generator.emit_native_call_dispatch(&modules[&path])?;
    let uses_file_read = generator.uses_file_read;
    let uses_python = generator.uses_python;
    let uses_process = generator.uses_process;
    let uses_net = generator.uses_net;
    let uses_formats = generator.uses_formats;
    let uses_import_fingerprint = generator.uses_import_fingerprint;
    let uses_lab = generator.uses_lab;
    let uses_asm = modules.values().any(|module| {
        module
            .imports
            .values()
            .any(|import| matches!(import, NativeImport::Asm))
    });
    let assembly = generator.finish()?;
    if check_only {
        return Ok(None);
    }
    let runtime_library = if uses_asm || uses_net || uses_import_fingerprint {
        Some(find_native_runtime_library()?)
    } else {
        None
    };
    let source_extension = path
        .extension()
        .and_then(|part| part.to_str())
        .filter(|part| matches!(*part, "gak" | "gaks"))
        .unwrap_or("gak");
    let output = if cfg!(target_os = "windows") {
        path.with_extension(format!("{source_extension}.exe"))
    } else {
        path.with_extension(format!("{source_extension}.native"))
    };
    let scratch = NativeScratch::new_in(output.parent().ok_or("native output has no parent")?)?;
    let candidate = scratch.path.join(output.file_name().ok_or("native output has no name")?);
    let assembly_sidecar = if emit_asm {
        if cfg!(target_os = "windows") {
            Some(path.with_extension(format!("{source_extension}.win64.S")))
        } else {
            Some(path.with_extension(format!("{source_extension}.linux64.S")))
        }
    } else {
        None
    };
    let assembly_path = scratch.path.join("program.S");
    fs::write(&assembly_path, assembly)
        .map_err(|e| format!("cannot write {}: {e}", assembly_path.display()))?;
    let file_runtime_path = if uses_file_read || uses_python || uses_process || uses_net {
        Some(scratch.write("native_file.c", include_str!("native_file.c"))?)
    } else {
        None
    };
    let python_runtime_path = if uses_python {
        let mut runner = String::with_capacity(include_bytes!("native_python_runner.py").len() * 5);
        for (index, byte) in include_bytes!("native_python_runner.py").iter().enumerate() {
            if index != 0 {
                runner.push_str(", ");
            }
            write!(runner, "{byte}").unwrap();
        }
        let helper =
            include_str!("native_python.c").replace("__GAK_PYTHON_RUNNER_BYTES__", &runner);
        Some(scratch.write("native_python.c", helper)?)
    } else {
        None
    };
    let net_runtime_path = if uses_net {
        Some(scratch.write("native_net.c", include_str!("native_net.c"))?)
    } else {
        None
    };
    // The generated runtime contains UTF-8/UTF-16 helper calls even when the
    // source program itself never invokes text operations.
    let text_runtime_path = scratch.write("native_text.c", include_str!("native_text.c"))?;
    let formats_runtime_path = if uses_formats {
        Some(scratch.write("native_formats.c", include_str!("native_formats.c"))?)
    } else {
        None
    };
    let lab_runtime_path = if uses_lab {
        Some(scratch.write("native_lab.c", include_str!("native_lab.c"))?)
    } else {
        None
    };
    let asm_runtime_path = if uses_asm {
        Some(scratch.write("native_asm.c", include_str!("native_asm.c"))?)
    } else {
        None
    };
    let call_runtime_path = scratch.write("native_call.c", include_str!("native_call.c"))?;
    let mut compiler = Command::new("gcc");
    compiler.arg("-fstack-protector-strong");
    if cfg!(windows) {
        compiler.arg("-Wl,--dynamicbase,--nxcompat,--high-entropy-va");
    } else {
        compiler
            .arg("-O2")
            .arg("-D_FORTIFY_SOURCE=2")
            .arg("-fstack-clash-protection")
            .arg("-pie")
            .arg("-Wl,-z,relro,-z,now,-z,noexecstack");
        if uses_net {
            compiler.arg("-pthread");
        }
    }
    compiler
        .arg("-x")
        .arg("assembler")
        .arg("-o")
        .arg(gcc_path(&candidate))
        .arg(gcc_path(&assembly_path));
    if let Some(helper_path) = &file_runtime_path {
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(gcc_path(helper_path));
    }
    if let Some(helper_path) = &python_runtime_path {
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(gcc_path(helper_path));
    }
    if let Some(helper_path) = &net_runtime_path {
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(gcc_path(helper_path));
    }
    compiler
        .arg("-x")
        .arg("c")
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg(gcc_path(&text_runtime_path));
    if let Some(helper_path) = &formats_runtime_path {
        if uses_import_fingerprint {
            compiler.arg("-DGALEIKAN_FORMATS_IMPORT_FINGERPRINT");
        }
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-I")
            .arg(gcc_path(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path()))
            .arg(gcc_path(helper_path));
    }
    if let Some(helper_path) = &lab_runtime_path {
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(gcc_path(helper_path));
    }
    if let Some(helper_path) = &asm_runtime_path {
        if uses_formats {
            compiler.arg("-DGALEIKAN_ASM_FORMATS");
        }
        compiler
            .arg("-x")
            .arg("c")
            .arg("-std=c11")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-I")
            .arg(gcc_path(Path::new(env!("CARGO_MANIFEST_DIR")).join("src").as_path()))
            .arg(gcc_path(helper_path));
    }
    compiler
        .arg("-x")
        .arg("c")
        .arg("-std=c11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror")
        .arg(gcc_path(&call_runtime_path));
    if cfg!(windows) {
        compiler.arg("-lshell32");
        if uses_net {
            compiler.arg("-lws2_32");
        }
    }
    if let Some(library) = &runtime_library {
        compiler.arg("-x").arg("none").arg(gcc_path(library));
        if !cfg!(windows) {
            compiler.arg("-Wl,-rpath,$ORIGIN");
        }
    }
    run_gcc(&mut compiler)?;
    verify_native_hardening(&candidate)?;
    if let Some(library) = &runtime_library {
        let destination = output
            .parent()
            .ok_or("native output has no parent")?
            .join(library.file_name().ok_or("decoder library has no filename")?);
        let same_file = fs::canonicalize(&destination)
            .ok()
            .zip(fs::canonicalize(library).ok())
            .is_some_and(|(left, right)| left == right);
        if !same_file {
            fs::copy(library, &destination).map_err(|error| {
                format!("cannot install decoder sidecar {}: {error}", destination.display())
            })?;
        }
    }
    fs::rename(&candidate, &output)
        .map_err(|error| format!("cannot install native output {}: {error}", output.display()))?;
    if let Some(sidecar) = assembly_sidecar {
        fs::rename(&assembly_path, &sidecar).map_err(|error| {
            format!(
                "native output was installed, but cannot install assembly sidecar {}: {error}",
                sidecar.display()
            )
        })?;
    }
    if cfg!(target_os = "windows") {
        let rendered = output.to_string_lossy();
        Ok(Some(PathBuf::from(
            rendered.strip_prefix(r"\\?\").unwrap_or(&rendered),
        )))
    } else {
        Ok(Some(output))
    }
}

fn find_native_runtime_library() -> Result<PathBuf, String> {
    let filename = if cfg!(windows) {
        "galeikan_asm.dll"
    } else {
        "libgaleikan_asm.so"
    };
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot locate Galeikan executable: {error}"))?;
    let directory = executable
        .parent()
        .ok_or("Galeikan executable has no parent directory")?;
    let mut candidates = vec![directory.join(filename)];
    if directory.file_name().and_then(|name| name.to_str()) == Some("deps") {
        if let Some(parent) = directory.parent() {
            candidates.push(parent.join(filename));
        }
    }
    if !cfg!(windows) {
        candidates.push(directory.join("../lib/galeikan").join(filename));
        candidates.push(PathBuf::from("/usr/lib/galeikan").join(filename));
    }
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| format!("missing native runtime library {filename}; reinstall Galeikan or build the library with cargo build --release --lib"))
}

fn run_gcc(compiler: &mut Command) -> Result<(), String> {
    const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;
    let mut child = compiler
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot start gcc: {e}"))?;
    let mut stderr = child.stderr.take().expect("gcc stderr was piped");
    let diagnostics = std::thread::Builder::new().spawn(move || -> std::io::Result<Vec<u8>> {
        let mut captured = Vec::with_capacity(4096);
        let mut chunk = [0_u8; 8192];
        loop {
            let count = match stderr.read(&mut chunk) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            let room = MAX_DIAGNOSTIC_BYTES - captured.len();
            captured.extend_from_slice(&chunk[..count.min(room)]);
        }
        Ok(captured)
    });
    let diagnostics = match diagnostics {
        Ok(diagnostics) => diagnostics,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot collect gcc diagnostics: {error}"));
        }
    };
    let status = match child.wait() {
        Ok(status) => status,
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("cannot wait for gcc: {error}"));
        }
    };
    let captured = diagnostics
        .join()
        .map_err(|_| "cannot collect gcc diagnostics".to_owned())?
        .map_err(|error| format!("cannot read gcc diagnostics: {error}"))?;
    if !status.success() {
        let diagnostic = String::from_utf8_lossy(&captured);
        return Err(format!(
            "native link failed: {}",
            diagnostic.chars().take(4096).collect::<String>()
        ));
    }
    Ok(())
}

fn verify_native_hardening(path: &Path) -> Result<(), String> {
    const MAX_INSPECT_BYTES: u64 = 512 * 1024 * 1024;
    let parent = path.parent().ok_or("native output has no parent directory")?;
    let root = parent
        .canonicalize()
        .map_err(|error| format!("cannot inspect native output {}: {error}", path.display()))?;
    let (file, _) = file_access::open_authorized(path, std::slice::from_ref(&root))
        .map_err(|error| format!("cannot inspect native output {}: {error}", path.display()))?;
    let length = file
        .metadata()
        .map_err(|error| format!("cannot inspect native output {}: {error}", path.display()))?
        .len();
    if length > MAX_INSPECT_BYTES {
        return Err("native output exceeds 512 MiB inspection limit".into());
    }
    let mut bytes = Vec::new();
    file.take(MAX_INSPECT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("cannot inspect native output {}: {error}", path.display()))?;
    if bytes.len() as u64 > MAX_INSPECT_BYTES {
        return Err("native output exceeds 512 MiB inspection limit".into());
    }
    let report = formats::probe(&bytes)
        .map_err(|error| format!("native output format verification failed: {error}"))?;
    let (kind, required): (&str, &[(&str, &str)]) = if cfg!(windows) {
        (
            "pe",
            &[
                ("pe.dynamic_base", "present"),
                ("pe.high_entropy_va", "present"),
                ("pe.nx_compat", "present"),
                ("pe.section_wx", "absent"),
            ],
        )
    } else {
        (
            "elf",
            &[
                ("elf.et_dyn", "present"),
                ("elf.gnu_stack_nx", "present"),
                ("elf.relro_now", "present"),
                ("elf.load_rwx", "absent"),
            ],
        )
    };
    if report.kind() != kind || report.bits() != 64 {
        return Err(format!(
            "native output format verification failed: expected 64-bit {kind}"
        ));
    }
    for &(signal, expected) in required {
        let actual = report.signal(signal).map_err(|error| {
            format!("native output hardening verification failed: {error}")
        })?;
        if actual != expected {
            return Err(format!(
                "native output hardening verification failed: {signal} is {actual}, expected {expected}"
            ));
        }
    }
    Ok(())
}

fn gcc_path(path: &Path) -> String {
    let rendered = path.to_string_lossy();
    if cfg!(target_os = "windows") {
        if let Some(unc) = rendered.strip_prefix(r"\\?\UNC\") {
            return format!("//{}", unc.replace('\\', "/"));
        }
        rendered
            .strip_prefix(r"\\?\")
            .unwrap_or(&rendered)
            .replace('\\', "/")
    } else {
        rendered.into_owned()
    }
}

fn scalar_type(annotation: &str) -> Result<Scalar, String> {
    match annotation {
        "i64" => Ok(Scalar::Int),
        "u64" => Ok(Scalar::UInt),
        "bool" => Ok(Scalar::Bool),
        "str" => Ok(Scalar::Str),
        "bytes" => Ok(Scalar::Bytes),
        "Source" => Ok(Scalar::Source),
        "HttpResponse" => Ok(Scalar::HttpResponse),
        "Instruction" => Ok(Scalar::Instruction),
        "Disassembly" => Ok(Scalar::Disassembly),
        "Format" => Ok(Scalar::Format),
        "Section" => Ok(Scalar::Section),
        "Observation" => Ok(Scalar::Observation),
        "Finding" => Ok(Scalar::Finding),
        "Offsets" => Ok(Scalar::Offsets),
        "Diff" => Ok(Scalar::Diff),
        "Regions" => Ok(Scalar::Regions),
        "Region" => Ok(Scalar::Region),
        _ => Err(format!(
            "native compiler supports i64, u64, bool, str, bytes, Source, and declared struct types; got {annotation}"
        )),
    }
}

fn native_call_tag(kind: Scalar) -> Option<u64> {
    match kind {
        Scalar::Int => Some(1),
        Scalar::UInt => Some(2),
        Scalar::Bool => Some(3),
        Scalar::Str => Some(4),
        Scalar::Bytes => Some(5),
        Scalar::Source => Some(12),
        Scalar::Observation => Some(13),
        Scalar::ListInt => Some(6),
        Scalar::ListUInt => Some(7),
        Scalar::ListBool => Some(8),
        Scalar::ListStr => Some(9),
        Scalar::ListBytes => Some(10),
        _ => None,
    }
}

fn native_type(
    annotation: &str,
    module: &Path,
    imports: &HashMap<String, NativeImport>,
    records: &HashMap<(PathBuf, String), u32>,
) -> Result<Scalar, String> {
    if let Some(inner) = annotation
        .strip_prefix("Result<")
        .and_then(|s| s.strip_suffix('>'))
    {
        let kind = native_type(inner, module, imports, records)?;
        return ResultValue::from_scalar(kind)
            .map(|value| Scalar::Result(Some(value)))
            .ok_or_else(|| format!("native Result cannot wrap {inner}"));
    }
    if let Some(inner) = annotation
        .strip_prefix("List<")
        .and_then(|s| s.strip_suffix('>'))
    {
        return Scalar::list_of(native_type(inner, module, imports, records)?);
    }
    if let Some(id) = records.get(&(module.to_path_buf(), annotation.to_owned())) {
        return Ok(Scalar::Record(*id));
    }
    if let Some((alias, name)) = annotation.split_once('.') {
        if let Some(NativeImport::Local(child)) = imports.get(alias) {
            return records
                .get(&(child.clone(), name.to_owned()))
                .copied()
                .map(Scalar::Record)
                .ok_or_else(|| format!("unknown native struct type {annotation}"));
        }
    }
    scalar_type(annotation)
}

fn stack_reserve_code(amount: &str, loop_label: &str, tail_label: &str, done_label: &str) -> String {
    format!(
        "    mov r10, {amount}\n    test r10, r10\n    jz {done_label}\n{loop_label}:\n    cmp r10, 4096\n    jb {tail_label}\n    sub rsp, 4096\n    mov BYTE PTR [rsp], 0\n    sub r10, 4096\n    jmp {loop_label}\n{tail_label}:\n    test r10, r10\n    jz {done_label}\n    sub rsp, r10\n    mov BYTE PTR [rsp], 0\n{done_label}:\n"
    )
}

impl Codegen {
    fn emit_native_call_dispatch(&mut self, module: &NativeModule) -> Result<(), String> {
        let mut callable = Vec::new();
        for statement in &module.statements {
            let StmtKind::Function(name, params, Some(result), _) = &statement.kind else {
                continue;
            };
            if name.starts_with("__galeikan_method_") {
                continue;
            }
            let result_kind = self.type_name(&module.path, result)?;
            let Some(result_tag) = native_call_tag(result_kind) else {
                continue;
            };
            let mut parameter_kinds = Vec::with_capacity(params.len());
            for param in params {
                let Some(annotation) = &param.annotation else {
                    break;
                };
                let kind = self.type_name(&module.path, annotation)?;
                if matches!(kind, Scalar::Source | Scalar::Observation)
                    || native_call_tag(kind).is_none()
                {
                    break;
                }
                parameter_kinds.push(kind);
            }
            if parameter_kinds.len() == params.len() {
                callable.push((name.clone(), parameter_kinds, result_kind, result_tag));
            }
        }

        let done = self.label();
        let next_call = self.label();
        let retry = self.label();
        writeln!(
            self.code,
            "    cmp BYTE PTR [rip+gak_native_call_mode], 0\n    je {done}\n{next_call}:\ngak_native_call_dispatch:\n    mov BYTE PTR [rip+gak_native_call_dispatch_active], 1"
        )
        .unwrap();
        if !callable.is_empty() {
            self.code.push_str("    call gak_native_call_function\n");
            let name_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", name_slot * 8).unwrap();
            for (name, param_kinds, result_kind, result_tag) in callable {
                let checkpoint = (
                    self.code.len(),
                    self.data.len(),
                    self.labels,
                    self.slots,
                    self.active_module.clone(),
                    self.active_calls.clone(),
                    self.active_frames.clone(),
                    self.return_contexts.clone(),
                    self.loop_targets.clone(),
                    self.error_prefixes.clone(),
                    self.uses_file_read,
                    self.uses_python,
                    self.uses_process,
                    self.uses_net,
                    self.uses_text,
                    self.uses_formats,
                    self.uses_import_fingerprint,
                    self.uses_bits,
                    self.uses_lab,
                );
                let compiled = (|| -> Result<(), String> {
                    let next = self.label();
                    let boxed_name = self.literal(&name)?;
                    writeln!(
                    self.code,
                    "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{boxed_name}+8]\n    call strcmp\n    test eax, eax\n    jne {next}",
                    self.arg0(),
                    name_slot * 8,
                    self.arg1()
                )
                .unwrap();
                    writeln!(
                        self.code,
                        "    mov {}, {}\n    call gak_native_call_expect_arity\n    call gak_native_call_error_pending\n    test eax, eax\n    jnz {retry}",
                        self.arg0(),
                        param_kinds.len()
                    )
                    .unwrap();
                    let mut scope = self.root_scope.clone();
                    let mut arguments = Vec::with_capacity(param_kinds.len());
                    for (index, kind) in param_kinds.iter().copied().enumerate() {
                        writeln!(
                            self.code,
                            "    mov {}, {}\n    mov {}, {}\n    call gak_native_call_arg",
                            self.arg0(),
                            index,
                            self.arg1(),
                            native_call_tag(kind).unwrap()
                        )
                        .unwrap();
                        let slot = self.reserve_slot()?;
                        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    call gak_native_call_error_pending\n    test eax, eax\n    jnz {retry}", slot * 8).unwrap();
                        let temporary = format!("__galeikan_native_call_arg_{slot}");
                        scope.insert(
                            temporary.clone(),
                            Binding {
                                slot,
                                kind,
                                mutable: false,
                            },
                        );
                        arguments.push(Expr::variable(temporary, 0, 0));
                    }
                    let actual = self.function_call_resolved(
                        (module.path.clone(), name.clone()),
                        &name,
                        &arguments,
                        &scope,
                    )?;
                    if !result_kind.accepts(actual) {
                        return Err(format!(
                            "native callable {name} has an incompatible return type"
                        ));
                    }
                    writeln!(
                    self.code,
                    "    mov {}, rax\n    mov {}, {result_tag}\n    call gak_native_call_result\n    jmp {retry}\n{next}:",
                    self.arg1(),
                    self.arg0()
                )
                .unwrap();
                    Ok(())
                })();
                if compiled.is_err() {
                    self.code.truncate(checkpoint.0);
                    self.data.truncate(checkpoint.1);
                    self.labels = checkpoint.2;
                    self.slots = checkpoint.3;
                    self.active_module = checkpoint.4;
                    self.active_calls = checkpoint.5;
                    self.active_frames = checkpoint.6;
                    self.return_contexts = checkpoint.7;
                    self.loop_targets = checkpoint.8;
                    self.error_prefixes = checkpoint.9;
                    self.uses_file_read = checkpoint.10;
                    self.uses_python = checkpoint.11;
                    self.uses_process = checkpoint.12;
                    self.uses_net = checkpoint.13;
                    self.uses_text = checkpoint.14;
                    self.uses_formats = checkpoint.15;
                    self.uses_import_fingerprint = checkpoint.16;
                    self.uses_bits = checkpoint.17;
                    self.uses_lab = checkpoint.18;
                }
            }
        }
        writeln!(self.code, "    call gak_native_call_unknown\n{retry}:\n    call gak_native_call_next\n    test eax, eax\n    jnz {next_call}\n{done}:\n    mov BYTE PTR [rip+gak_native_call_dispatch_active], 0").unwrap();
        self.ensure_size()
    }

    fn type_name(&self, module: &Path, annotation: &str) -> Result<Scalar, String> {
        native_type(
            annotation,
            module,
            self.module_imports
                .get(module)
                .ok_or("native module imports unavailable")?,
            &self.record_lookup,
        )
    }

    fn field(&mut self, kind: Scalar, name: &str) -> Result<Scalar, String> {
        let Scalar::Record(id) = kind else {
            return Err(format!("field {name} needs a struct value"));
        };
        let record = self.records.get(&id).ok_or("unknown native struct type")?;
        let (index, (_, field_type)) = record
            .fields
            .iter()
            .enumerate()
            .find(|(_, (field, _))| field == name)
            .ok_or_else(|| format!("unknown field {name} on struct {}", record.name))?;
        writeln!(self.code, "    mov rax, QWORD PTR [rax+{}]", index * 8).unwrap();
        Ok(*field_type)
    }

    fn imported_module(&self, alias: &str) -> Result<PathBuf, String> {
        match self
            .module_imports
            .get(&self.active_module)
            .and_then(|imports| imports.get(alias))
        {
            Some(NativeImport::Local(path)) => Ok(path.clone()),
            Some(NativeImport::Python(_, _)) => {
                Err("Python functions need a declared scalar result type in native code".into())
            }
            Some(NativeImport::Process) => {
                Err("std.process functions must be called directly".into())
            }
            Some(NativeImport::Syscall) => {
                Err("std.syscall functions must be called directly".into())
            }
            Some(NativeImport::Net) => Err("std.net functions must be called directly".into()),
            Some(NativeImport::Iter) => Err("std.iter functions must be called directly".into()),
            Some(NativeImport::Cli) => Err("std.cli functions must be called directly".into()),
            Some(NativeImport::List) => Err("std.list functions must be called directly".into()),
            Some(NativeImport::Result) => {
                Err("std.result functions must be called directly".into())
            }
            Some(NativeImport::Bytes) => Err("std.bytes functions must be called directly".into()),
            Some(NativeImport::Text) => Err("std.text functions must be called directly".into()),
            Some(NativeImport::Binary) => {
                Err("std.binary functions must be called directly".into())
            }
            Some(NativeImport::File) => Err("std.file functions must be called directly".into()),
            Some(NativeImport::Asm) => Err("std.asm functions must be called directly".into()),
            Some(NativeImport::Lab) => Err("std.lab functions must be called directly".into()),
            Some(NativeImport::Audit) => Err("std.audit functions must be called directly".into()),
            Some(NativeImport::Formats) => {
                Err("std.formats functions must be called directly".into())
            }
            None => Err(format!("unknown native module {alias}")),
        }
    }

    fn ensure_size(&self) -> Result<(), String> {
        if self.code.len() + self.data.len() > MAX_NATIVE_CODE {
            Err("native generated code exceeds 16 MiB".into())
        } else {
            Ok(())
        }
    }

    fn reserve_slot(&mut self) -> Result<usize, String> {
        if self.slots >= MAX_SLOTS {
            return Err(format!("native program exceeds {MAX_SLOTS} stack slots"));
        }
        self.slots += 1;
        Ok(self.slots)
    }

    fn reserve_stack(&mut self, amount: &str) {
        let loop_label = self.label();
        let tail_label = self.label();
        let done_label = self.label();
        self.code.push_str(&stack_reserve_code(
            amount,
            &loop_label,
            &tail_label,
            &done_label,
        ));
    }

    fn tick(&mut self) {
        self.code.push_str("    mov r11, QWORD PTR [rip+gak_steps]\n    inc r11\n    cmp r11, 1000000\n    ja gak_limit\n    mov QWORD PTR [rip+gak_steps], r11\n");
    }

    fn label(&mut self) -> String {
        self.labels += 1;
        format!("gak_label_{}", self.labels)
    }

    fn literal(&mut self, value: &str) -> Result<String, String> {
        self.literal_bytes(value.as_bytes())
    }

    fn literal_bytes(&mut self, value: &[u8]) -> Result<String, String> {
        let label = self.label();
        writeln!(self.data, ".align 8\n{label}: .quad {}", value.len()).unwrap();
        write!(self.data, "    .byte ").unwrap();
        for byte in value {
            write!(self.data, "{byte},").unwrap();
        }
        writeln!(self.data, "0").unwrap();
        Ok(label)
    }

    fn arg0(&self) -> &'static str {
        if self.windows {
            "rcx"
        } else {
            "rdi"
        }
    }

    fn arg1(&self) -> &'static str {
        if self.windows {
            "rdx"
        } else {
            "rsi"
        }
    }

    fn arg2(&self) -> &'static str {
        if self.windows {
            "r8"
        } else {
            "rdx"
        }
    }

    fn arg3(&self) -> &'static str {
        if self.windows {
            "r9"
        } else {
            "rcx"
        }
    }

    fn python_import(&self, name: &str) -> Option<PythonImport> {
        let (alias, function) = name.split_once('.')?;
        let NativeImport::Python(path, digest) =
            self.module_imports.get(&self.active_module)?.get(alias)?
        else {
            return None;
        };
        Some(PythonImport {
            path: path.clone(),
            digest: digest.clone(),
            function: function.to_owned(),
        })
    }

    fn python_kind(kind: Scalar) -> Result<u64, String> {
        match kind {
            Scalar::Int => Ok(1),
            Scalar::UInt => Ok(2),
            Scalar::Bool => Ok(3),
            Scalar::Str => Ok(4),
            Scalar::Bytes => Ok(5),
            Scalar::ListInt => Ok(6),
            Scalar::ListUInt => Ok(7),
            Scalar::ListBool => Ok(8),
            Scalar::ListStr => Ok(9),
            Scalar::ListBytes => Ok(10),
            // An empty list carries no element type; any list wire tag encodes [] identically.
            Scalar::ListEmpty => Ok(6),
            _ => Err("native Python calls support scalar values and homogeneous lists of i64, u64, bool, str, or bytes".into()),
        }
    }

    fn dynamic_kind(kind: Scalar) -> Result<u64, String> {
        // Tag 13 exists only inside native dynamic values. The Python worker
        // protocol remains limited to the types accepted by python_kind.
        if kind == Scalar::Source { Ok(13) } else { Self::python_kind(kind) }
    }

    fn python_binary_op(op: Op) -> Result<u64, String> {
        match op {
            Op::Add => Ok(1), Op::Sub => Ok(2), Op::Mul => Ok(3),
            Op::Div => Ok(4), Op::Rem => Ok(5),
            Op::BitAnd => Ok(6), Op::BitOr => Ok(7), Op::BitXor => Ok(8),
            Op::Shl => Ok(9), Op::Shr => Ok(10), Op::Ushr => Ok(11),
            Op::Eq => Ok(12), Op::Ne => Ok(13),
            Op::Lt => Ok(14), Op::Le => Ok(15), Op::Gt => Ok(16), Op::Ge => Ok(17),
            Op::And | Op::Or => Err("logical operators require short-circuit evaluation".into()),
        }
    }

    fn python_check(&mut self) {
        let ready = self.label();
        writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_python_error]\n    jmp gak_python_error_dynamic\n{ready}:").unwrap();
    }

    fn python_unary(&mut self, operation: u8) {
        writeln!(self.code, "    mov {}, rax\n    mov {}, {operation}\n    call gak_python_dynamic_unary", self.arg0(), self.arg1()).unwrap();
        self.python_check();
    }

    fn python_box(&mut self, kind: Scalar) -> Result<(), String> {
        let tag = Self::dynamic_kind(kind)?;
        writeln!(self.code, "    mov {}, rax\n    mov {}, {tag}\n    call gak_python_box_value", self.arg1(), self.arg0()).unwrap();
        self.python_check();
        Ok(())
    }

    fn bool_expr(&mut self, expr: &Expr, scope: &HashMap<String, Binding>) -> Result<Scalar, String> {
        let kind = self.expr(expr, scope)?;
        if kind == Scalar::PythonDynamic {
            self.python_unary(4);
            self.python_unbox(Scalar::Bool)?;
            Ok(Scalar::Bool)
        } else {
            Ok(kind)
        }
    }

    fn python_unbox(&mut self, expected: Scalar) -> Result<(), String> {
        self.python_unbox_to(expected, "gak_python_error_dynamic")
    }

    fn python_return_unbox(&mut self, expected: Scalar) -> Result<(), String> {
        self.python_unbox_to(expected, "gak_python_return_type_uncaught")
    }

    fn python_unbox_to(&mut self, expected: Scalar, error_target: &str) -> Result<(), String> {
        let tag = Self::dynamic_kind(expected)?;
        let ready = self.label();
        writeln!(self.code, "    cmp QWORD PTR [rax], {tag}\n    je {ready}").unwrap();
        // Python infers an empty list as List<i64>; an empty list is valid for
        // every homogeneous Galeikan list type because it contains no elements.
        if (7..=10).contains(&tag) {
            let mismatch = self.label();
            writeln!(self.code, "    cmp QWORD PTR [rax], 6\n    jne {mismatch}\n    mov r10, QWORD PTR [rax+8]\n    cmp QWORD PTR [r10], 0\n    je {ready}\n{mismatch}:").unwrap();
        }
        let message = self.literal("Python result does not match the declared Galeikan type")?;
        writeln!(self.code, "    lea rax, [rip+{message}]\n    jmp {error_target}\n{ready}:\n    mov rax, QWORD PTR [rax+8]").unwrap();
        Ok(())
    }

    fn python_result_unbox(&mut self, expected: ResultValue, return_type: bool) -> Result<(), String> {
        let slot = self.reserve_slot()?;
        let done = self.label();
        let end = self.label();
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    cmp QWORD PTR [rax], 0\n    jne {done}\n    mov rax, QWORD PTR [rax+8]", slot * 8).unwrap();
        if Self::dynamic_kind(expected.scalar()).is_err() {
            let message = self.literal("Python result does not match the declared Galeikan type")?;
            let target = if return_type { "gak_python_return_type_uncaught" } else { "gak_python_error_dynamic" };
            writeln!(self.code, "    lea rax, [rip+{message}]\n    jmp {target}").unwrap();
        } else if return_type {
            self.python_return_unbox(expected.scalar())?;
        } else {
            self.python_unbox(expected.scalar())?;
        }
        self.code.push_str("    xor edx, edx\n    call gak_alloc_result\n");
        writeln!(self.code, "    jmp {end}\n{done}:\n    mov rax, QWORD PTR [rbp-{}]\n{end}:", slot * 8).unwrap();
        Ok(())
    }

    fn python_result_box(&mut self, value: ResultValue) -> Result<(), String> {
        // A failed Result already carries only its error string. Convert the
        // success payload in a fresh Result so the original remains reusable.
        let slot = self.reserve_slot()?;
        let failed = self.label();
        let end = self.label();
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    cmp QWORD PTR [rax], 0\n    jne {failed}\n    mov rax, QWORD PTR [rax+8]", slot * 8).unwrap();
        if Self::dynamic_kind(value.scalar()).is_err() {
            let message = self.literal("Result success payload cannot be represented in the native bridge")?;
            writeln!(self.code, "    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic").unwrap();
        } else {
            self.python_box(value.scalar())?;
            self.code.push_str("    xor edx, edx\n    call gak_alloc_result\n");
        }
        writeln!(self.code, "    jmp {end}\n{failed}:\n    mov rax, QWORD PTR [rbp-{}]\n{end}:", slot * 8).unwrap();
        Ok(())
    }

    fn python_call(
        &mut self,
        import: &PythonImport,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
        expected: Scalar,
        request: PythonRequestKind,
    ) -> Result<Scalar, String> {
        let tag = match request {
            PythonRequestKind::Discard => 11,
            PythonRequestKind::CallDynamic | PythonRequestKind::GetDynamic => 12,
            _ => Self::python_kind(expected)?,
        };
        if args.len() > 64 {
            return Err("native Python call exceeds 64 arguments".into());
        }
        self.uses_python = true;
        let module_path = native_python_module_path(&self.root_module, &import.path)?;
        let module_label = self.literal(&module_path)?;
        let digest_label = self.literal(&import.digest)?;
        let function_label = self.literal(&import.function)?;
        let request_slot = self.reserve_slot()?;
        writeln!(self.code, "    lea {}, [rip+{module_label}]", self.arg0()).unwrap();
        writeln!(self.code, "    lea {}, [rip+{digest_label}]", self.arg1()).unwrap();
        writeln!(self.code, "    lea {}, [rip+{function_label}]", self.arg2()).unwrap();
        writeln!(self.code, "    mov {}, {tag}", self.arg3()).unwrap();
        self.code.push_str(if matches!(request, PythonRequestKind::Get | PythonRequestKind::GetDynamic) {
            "    call gak_python_request_get\n"
        } else {
            "    call gak_python_request_new\n"
        });
        self.python_check();
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            request_slot * 8
        )
        .unwrap();
        for arg in args {
            let kind = self.expr(arg, scope)?;
            if kind == Scalar::PythonDynamic {
                self.code.push_str("    mov r10, rax\n");
                writeln!(self.code, "    mov {}, QWORD PTR [r10+8]", self.arg2()).unwrap();
                writeln!(self.code, "    mov {}, QWORD PTR [r10]", self.arg1()).unwrap();
            } else {
                let arg_tag = Self::python_kind(kind)?;
                writeln!(self.code, "    mov {}, rax", self.arg2()).unwrap();
                writeln!(self.code, "    mov {}, {arg_tag}", self.arg1()).unwrap();
            }
            writeln!(
                self.code,
                "    mov {}, QWORD PTR [rbp-{}]",
                self.arg0(),
                request_slot * 8
            )
            .unwrap();
            self.code.push_str("    call gak_python_request_arg\n");
            self.python_check();
        }
        writeln!(
            self.code,
            "    mov {}, QWORD PTR [rbp-{}]",
            self.arg0(),
            request_slot * 8
        )
        .unwrap();
        self.code.push_str("    call gak_native_python_call\n");
        self.python_check();
        if !matches!(request, PythonRequestKind::Discard | PythonRequestKind::CallDynamic | PythonRequestKind::GetDynamic) {
            self.code.push_str("    mov rax, QWORD PTR [rax+8]\n");
        }
        Ok(expected)
    }

    fn expr_expected(
        &mut self,
        expr: &Expr,
        scope: &HashMap<String, Binding>,
        expected: Option<Scalar>,
    ) -> Result<Scalar, String> {
        if let Some(expected) = expected {
            match &expr.kind {
                ExprKind::Call(name, args) => {
                    if let Some(import) = self.python_import(name) {
                        let request = if expected == Scalar::PythonDynamic {
                            PythonRequestKind::CallDynamic
                        } else {
                            PythonRequestKind::Call
                        };
                        return self.python_call(
                            &import,
                            args,
                            scope,
                            expected,
                            request,
                        );
                    }
                }
                ExprKind::Var(name) => {
                    if let Some(import) = self.python_import(name) {
                        let request = if expected == Scalar::PythonDynamic {
                            PythonRequestKind::GetDynamic
                        } else {
                            PythonRequestKind::Get
                        };
                        return self.python_call(
                            &import,
                            &[],
                            scope,
                            expected,
                            request,
                        );
                    }
                }
                ExprKind::Binary(left, op, right)
                    if matches!(op, Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem
                        | Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr) =>
                {
                    return self.binary(left, *op, right, scope, Some(expected));
                }
                _ => {}
            }
        }
        let actual = self.expr(expr, scope)?;
        if let (Some(Scalar::Result(Some(expected_value))), Scalar::Result(Some(ResultValue::PythonDynamic))) = (expected, actual) {
            if expected_value != ResultValue::PythonDynamic {
                self.python_result_unbox(expected_value, false)?;
                return Ok(Scalar::Result(Some(expected_value)));
            }
        }
        if actual == Scalar::PythonDynamic {
            if let Some(expected) = expected {
                if expected != Scalar::PythonDynamic {
                    self.python_unbox(expected)?;
                    return Ok(expected);
                }
            }
        }
        Ok(actual)
    }

    fn binding(
        &mut self,
        name: &str,
        annotation: Option<&str>,
        expr: &Expr,
        mutable: bool,
        scope: &mut HashMap<String, Binding>,
    ) -> Result<(), String> {
        let expected = annotation
            .map(|annotation| self.type_name(&self.active_module, annotation))
            .transpose()?;
        let mut kind = self.expr_expected(expr, scope, expected)?;
        if let Some(annotation) = annotation {
            let expected = expected.unwrap();
            if !expected.accepts(kind) {
                return Err(format!("binding {name} expects {annotation}"));
            }
            kind = expected;
        }
        if mutable && expected.is_none() && kind == Scalar::Result(None) {
            // A failed Result has no success type yet. Keep an untyped mutable
            // binding open to later bridge-compatible success payloads.
            kind = Scalar::Result(Some(ResultValue::PythonDynamic));
            self.uses_python = true;
        }
        let slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
        scope.insert(
            name.into(),
            Binding {
                slot,
                kind,
                mutable,
            },
        );
        Ok(())
    }

    fn assign(
        &mut self,
        name: &str,
        expr: &Expr,
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        let binding = scope
            .get(name)
            .ok_or_else(|| format!("unknown native binding {name}"))?;
        if !binding.mutable {
            return Err(format!("cannot assign to immutable binding {name}"));
        }
        let mut kind = self.expr_expected(expr, scope, Some(binding.kind))?;
        if let (Scalar::Result(Some(ResultValue::PythonDynamic)), Scalar::Result(Some(value))) = (binding.kind, kind) {
            if value != ResultValue::PythonDynamic {
                self.python_result_box(value)?;
                kind = Scalar::Result(Some(ResultValue::PythonDynamic));
            }
        }
        if binding.kind == Scalar::PythonDynamic && kind != Scalar::PythonDynamic {
            self.python_box(kind)?;
            kind = Scalar::PythonDynamic;
        }
        if !binding.kind.accepts(kind) {
            return Err(format!("assignment to {name} changes type"));
        }
        if binding.kind == Scalar::PythonDynamic {
            let matched = self.label();
            let mismatch = self.label();
            let check_new_empty = self.label();
            let message = self.literal(&format!("assignment to {name} changes runtime type"))?;
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10]\n    mov r11, QWORD PTR [rax]\n    cmp r10, r11\n    je {matched}\n    cmp r10, 6\n    jb {mismatch}\n    cmp r10, 10\n    ja {mismatch}\n    cmp r11, 6\n    jb {mismatch}\n    cmp r11, 10\n    ja {mismatch}\n    cmp r10, 6\n    jne {check_new_empty}\n    mov rdx, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rdx+8]\n    cmp QWORD PTR [rdx], 0\n    je {matched}\n{check_new_empty}:\n    cmp r11, 6\n    jne {mismatch}\n    mov rdx, QWORD PTR [rax+8]\n    cmp QWORD PTR [rdx], 0\n    je {matched}\n{mismatch}:\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{matched}:", binding.slot * 8, binding.slot * 8).unwrap();
        }
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            binding.slot * 8
        )
        .unwrap();
        Ok(())
    }

    fn print(&mut self, expr: &Expr, scope: &HashMap<String, Binding>) -> Result<(), String> {
        match &expr.kind {
            ExprKind::Call(name, args) => {
                if let Some(import) = self.python_import(name) {
                    self.python_call(&import, args, scope, Scalar::Bool, PythonRequestKind::CallDynamic)?;
                    self.print_python_dynamic()?;
                    return self.write_const("\n");
                }
            }
            ExprKind::Var(name) => {
                if let Some(import) = self.python_import(name) {
                    self.python_call(&import, &[], scope, Scalar::Bool, PythonRequestKind::GetDynamic)?;
                    self.print_python_dynamic()?;
                    return self.write_const("\n");
                }
            }
            _ => {}
        }
        let kind = self.expr(expr, scope)?;
        self.print_value(kind, 0)?;
        self.write_const("\n")
    }

    fn print_python_dynamic(&mut self) -> Result<(), String> {
        let result_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", result_slot * 8).unwrap();
        let done = self.label();
        for (tag, kind) in [
            (1, Scalar::Int), (2, Scalar::UInt), (3, Scalar::Bool),
            (4, Scalar::Str), (5, Scalar::Bytes), (6, Scalar::ListInt),
            (7, Scalar::ListUInt), (8, Scalar::ListBool),
            (9, Scalar::ListStr), (10, Scalar::ListBytes),
            (13, Scalar::Source),
        ] {
            let next = self.label();
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], {tag}\n    jne {next}\n    mov rax, QWORD PTR [r10+8]", result_slot * 8).unwrap();
            self.print_value(kind, 0)?;
            writeln!(self.code, "    jmp {done}\n{next}:").unwrap();
        }
        let unsupported = self.literal("unsupported dynamic Python result type")?;
        writeln!(self.code, "    lea rax, [rip+{unsupported}]\n    jmp gak_python_error_dynamic").unwrap();
        writeln!(self.code, "{done}:").unwrap();
        Ok(())
    }

    fn discard_call(
        &mut self,
        expr: &Expr,
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        if let ExprKind::Call(name, args) = &expr.kind {
            if let Some(import) = self.python_import(name) {
                self.python_call(
                    &import,
                    args,
                    scope,
                    Scalar::Bool,
                    PythonRequestKind::Discard,
                )?;
                return Ok(());
            }
        }
        let kind = self.expr(expr, scope)?;
        if matches!(kind, Scalar::Result(_)) {
            return Err("standalone call returns Result; handle the result explicitly".into());
        }
        Ok(())
    }

    fn impact(&mut self, expr: &Expr, scope: &HashMap<String, Binding>) -> Result<(), String> {
        let kind = self.expr(expr, scope)?;
        match kind {
            Scalar::Observation => self.print_impact_observation()?,
            Scalar::Format => self.print_impact_format()?,
            Scalar::Section => self.print_impact_section()?,
            Scalar::Diff => self.print_impact_diff()?,
            Scalar::Finding => self.print_finding(true)?,
            Scalar::Instruction => self.print_impact_instruction()?,
            Scalar::Disassembly => self.print_impact_disassembly()?,
            Scalar::HttpResponse => self.print_impact_http_response()?,
            _ => {
                return Err(
                    "impact expects Observation, Format, Section, Diff, Finding, Instruction, Disassembly, or HttpResponse in native programs".into(),
                )
            }
        }
        self.write_const("\n")
    }

    fn print_asm_disassembly_number(
        &mut self,
        disassembly_slot: usize,
        kind: u32,
        depth: usize,
    ) -> Result<(), String> {
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    xor {}, {}\n    mov {}, {kind}\n    call gak_native_asm_disassembly_number\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), disassembly_slot * 8, self.arg1(), self.arg1(), self.arg2()).unwrap();
        self.print_value(Scalar::UInt, depth)
    }

    fn print_disassembly(&mut self, depth: usize) -> Result<(), String> {
        let disassembly_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", disassembly_slot * 8).unwrap();
        self.write_const("disassembly(count: ")?;
        self.print_asm_disassembly_number(disassembly_slot, 1, depth)?;
        self.write_const(", blocks: ")?;
        self.print_asm_disassembly_number(disassembly_slot, 2, depth)?;
        self.write_const(", source: \"")?;
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_asm_disassembly_source\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax", self.arg0(), disassembly_slot * 8, source_slot * 8).unwrap();
        self.print_source_label(source_slot, depth)?;
        self.write_const("\", sha256: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]", source_slot * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(")")
    }

    fn print_impact_disassembly(&mut self) -> Result<(), String> {
        let disassembly_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        let ready = self.label();
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    call gak_native_asm_disassembly_source\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax", disassembly_slot * 8, self.arg0(), source_slot * 8).unwrap();
        self.write_const("impact { ")?;
        self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        self.write_const(", range: [")?;
        self.print_asm_disassembly_number(disassembly_slot, 9, 0)?;
        self.write_const("..")?;
        self.print_asm_disassembly_number(disassembly_slot, 10, 0)?;
        self.write_const("), instructions: ")?;
        self.print_asm_disassembly_number(disassembly_slot, 1, 0)?;
        self.write_const(", blocks: ")?;
        self.print_asm_disassembly_number(disassembly_slot, 2, 0)?;
        self.write_const(" }")
    }

    fn print_impact_http_response(&mut self) -> Result<(), String> {
        let response = self.reserve_slot()?;
        let source = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax+8]\n    mov QWORD PTR [rbp-{}], r10", response * 8, source * 8).unwrap();
        self.write_const("impact { http_status: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]", response * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(", request_sha256: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]", response * 8).unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(", ")?;
        self.print_impact_source_fields(source, 0, "source", "origin", "sha256", Some("body_size"))?;
        self.write_const(", headers: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]", response * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(" }")
    }

    fn print_impact_format(&mut self) -> Result<(), String> {
        let format_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", format_slot * 8, source_slot * 8).unwrap();
        self.write_const("impact { ")?;
        self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        self.write_const(", ")?;
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_summary\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), format_slot * 8).unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(" }")
    }

    fn print_impact_section(&mut self) -> Result<(), String> {
        let section_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", section_slot * 8, source_slot * 8).unwrap();
        self.write_const("impact { section: \"")?;
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_section_display_name\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), section_slot * 8).unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", ")?;
        self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        self.write_const(", file: [")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]", section_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("..")?;
        let no_overflow = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]\n    add rax, QWORD PTR [r10+24]\n    jnc {no_overflow}\n    mov rax, -1\n{no_overflow}:", section_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("), address: 0x")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]", section_slot * 8).unwrap();
        self.print_hex_u64()?;
        self.write_const(", virtual_size: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]", section_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(", flags: 0x")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+48]", section_slot * 8).unwrap();
        self.print_hex_u64()?;
        for (offset, prefix) in [(56, ", writable: "), (64, ", executable: ")] {
            self.write_const(prefix)?;
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{offset}]", section_slot * 8).unwrap();
            self.print_value(Scalar::Bool, 0)?;
        }
        self.write_const(" }")
    }

    fn print_impact_instruction(&mut self) -> Result<(), String> {
        let instruction_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        let size_slot = self.reserve_slot()?;
        let ready = self.label();
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    call gak_native_asm_instruction_source\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax", instruction_slot * 8, self.arg0(), source_slot * 8).unwrap();
        let size_ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, 1\n    call gak_native_asm_number\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {size_ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{size_ready}:\n    mov QWORD PTR [rbp-{}], rax", self.arg0(), instruction_slot * 8, self.arg1(), size_slot * 8).unwrap();
        self.build_instruction_source_view(instruction_slot, source_slot, size_slot)?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
        self.write_const("impact { ")?;
        self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        self.write_const(", range: [")?;
        self.print_asm_instruction_number(instruction_slot, 2, false)?;
        self.write_const("..")?;
        self.print_asm_instruction_number(instruction_slot, 3, false)?;
        self.write_const("), address: 0x")?;
        self.print_asm_instruction_number(instruction_slot, 4, true)?;
        self.write_const(", instruction: \"")?;
        self.print_asm_instruction_text(instruction_slot, 1)?;
        self.write_const("\", flow: ")?;
        self.print_asm_instruction_text(instruction_slot, 3)?;
        self.write_const(" }")
    }

    fn print_asm_instruction_number(&mut self, instruction_slot: usize, kind: u32, hex: bool) -> Result<(), String> {
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {kind}\n    call gak_native_asm_number\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), instruction_slot * 8, self.arg1()).unwrap();
        if hex { self.print_hex_u64() } else { self.print_value(Scalar::UInt, 0) }
    }

    fn print_asm_instruction_text(&mut self, instruction_slot: usize, kind: u32) -> Result<(), String> {
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {kind}\n    call gak_native_asm_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), instruction_slot * 8, self.arg1()).unwrap();
        self.print_value(Scalar::Str, 0)
    }

    fn build_instruction_source_view(&mut self, instruction_slot: usize, source_slot: usize, size_slot: usize) -> Result<(), String> {
        writeln!(self.code, "    mov rdx, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+16]\n    add r10, QWORD PTR [rdx+16]\n    mov r11, r10\n    add r11, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source\n    mov r11, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r11+88]\n    mov QWORD PTR [rax+88], r11\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+32]\n    mov QWORD PTR [rax+96], r10\n    mov r10, QWORD PTR [r11+40]\n    mov QWORD PTR [rax+104], r10", source_slot * 8, instruction_slot * 8, size_slot * 8, source_slot * 8, instruction_slot * 8).unwrap();
        Ok(())
    }

    fn print_finding(&mut self, impact: bool) -> Result<(), String> {
        let other = self.label();
        let numeric = self.label();
        let done = self.label();
        writeln!(self.code, "    test QWORD PTR [rax+32], 16\n    jz {other}").unwrap();
        self.print_signal_finding(impact)?;
        writeln!(self.code, "    jmp {done}\n{other}:").unwrap();
        writeln!(
            self.code,
            "    test QWORD PTR [rax+32], 8\n    jz {numeric}"
        )
        .unwrap();
        self.print_pattern_finding(impact)?;
        writeln!(self.code, "    jmp {done}\n{numeric}:").unwrap();
        self.print_numeric_finding(impact)?;
        writeln!(self.code, "{done}:").unwrap();
        Ok(())
    }

    fn print_signal_finding(&mut self, impact: bool) -> Result<(), String> {
        let finding = self.reserve_slot()?;
        let source = self.reserve_slot()?;
        let field = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10\n    mov r10, QWORD PTR [rax+48]\n    mov QWORD PTR [rbp-{}], r10", finding * 8, source * 8, field * 8).unwrap();
        self.write_const(if impact {
            "impact { rule: \""
        } else {
            "finding(rule: \""
        })?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            finding * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", status: ")?;
        let failed = self.label();
        let status_done = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    test QWORD PTR [r10+32], 4\n    jz {failed}",
            finding * 8
        )
        .unwrap();
        self.write_const("pass")?;
        writeln!(self.code, "    jmp {status_done}\n{failed}:").unwrap();
        self.write_const("fail")?;
        writeln!(self.code, "{status_done}:").unwrap();
        self.write_const(", signal: \"")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]",
            finding * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", expected: \"")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            finding * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", actual: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            finding * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(", ")?;
        if impact {
            self.print_impact_source_fields(source, 0, "source", "origin", "sha256", None)?;
        } else {
            self.write_const("source: \"")?;
            self.print_source_label(source, 0)?;
            self.write_const("\", sha256: ")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                source * 8
            )
            .unwrap();
            self.print_value(Scalar::Str, 0)?;
        }
        self.write_const(", field: ")?;
        let unavailable = self.label();
        let complete = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    jz {unavailable}",
            field * 8
        )
        .unwrap();
        self.write_const("[")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            field * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("..")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]\n    add rax, QWORD PTR [r10+16]", field * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(") ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]",
            field * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(" = ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            field * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        writeln!(self.code, "    jmp {complete}\n{unavailable}:").unwrap();
        self.write_const("unavailable")?;
        writeln!(self.code, "{complete}:").unwrap();
        self.write_const(if impact { " }" } else { ")" })
    }

    fn print_numeric_finding(&mut self, impact: bool) -> Result<(), String> {
        let finding_slot = self.reserve_slot()?;
        let observation_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10\n    mov r11, QWORD PTR [r10]\n    mov QWORD PTR [rbp-{}], r11", finding_slot * 8, observation_slot * 8, source_slot * 8).unwrap();
        self.write_const(if impact {
            "impact { rule: \""
        } else {
            "finding(rule: \""
        })?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            finding_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", status: ")?;
        let failed = self.label();
        let status_done = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    test QWORD PTR [r10+32], 4\n    jz {failed}",
            finding_slot * 8
        )
        .unwrap();
        self.write_const("pass")?;
        writeln!(self.code, "    jmp {status_done}\n{failed}:").unwrap();
        self.write_const("fail")?;
        writeln!(self.code, "{status_done}:").unwrap();
        self.write_const(if impact {
            ", expected: \""
        } else {
            ", expected: "
        })?;
        let equal = self.label();
        let constraint_done = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    test QWORD PTR [r10+32], 2\n    jz {equal}",
            finding_slot * 8
        )
        .unwrap();
        self.write_const("between ")?;
        self.print_finding_number(finding_slot, 16)?;
        self.write_const(" and ")?;
        self.print_finding_number(finding_slot, 24)?;
        writeln!(self.code, "    jmp {constraint_done}\n{equal}:").unwrap();
        self.write_const("equal ")?;
        self.print_finding_number(finding_slot, 16)?;
        writeln!(self.code, "{constraint_done}:").unwrap();
        self.write_const(if impact { "\", actual: " } else { ", actual: " })?;
        self.print_finding_number(finding_slot, 40)?;
        self.write_const(", ")?;
        if impact {
            self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        } else {
            self.write_const("source: \"")?;
            self.print_source_label(source_slot, 0)?;
            self.write_const("\", sha256: ")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                source_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Str, 0)?;
        }
        self.write_const(", range: [")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("..")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]\n    add rax, QWORD PTR [r10+16]", observation_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        if !impact {
            return self.write_const("))");
        }
        self.write_const("), decoder: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(" }")
    }

    fn print_pattern_finding(&mut self, impact: bool) -> Result<(), String> {
        let finding_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", finding_slot * 8, source_slot * 8).unwrap();
        self.write_const(if impact {
            "impact { rule: \""
        } else {
            "finding(rule: \""
        })?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            finding_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const("\", status: ")?;
        let failed = self.label();
        let status_done = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    test QWORD PTR [r10+32], 4\n    jz {failed}",
            finding_slot * 8
        )
        .unwrap();
        self.write_const("pass")?;
        writeln!(self.code, "    jmp {status_done}\n{failed}:").unwrap();
        self.write_const("fail")?;
        writeln!(self.code, "{status_done}:").unwrap();
        self.write_const(", pattern: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+48]",
            finding_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(" ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]",
            finding_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(if impact {
            " bytes, pattern_sha256: "
        } else {
            " bytes ["
        })?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            finding_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        if impact {
            self.write_const(", matches: ")?;
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+40]\n    mov rax, QWORD PTR [r10]", finding_slot * 8).unwrap();
            self.print_value(Scalar::UInt, 0)?;
            self.write_const(", offsets: ")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                finding_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Offsets, 0)?;
            self.write_const(", ")?;
            self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
            self.write_const(" }")
        } else {
            self.write_const("], source: \"")?;
            self.print_source_label(source_slot, 0)?;
            self.write_const("\", sha256: ")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                source_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Str, 0)?;
            self.write_const(", offsets: ")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                finding_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Offsets, 0)?;
            self.write_const(")")
        }
    }

    fn print_finding_number(&mut self, finding_slot: usize, offset: usize) -> Result<(), String> {
        let unsigned = self.label();
        let done = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{offset}]\n    test QWORD PTR [r10+32], 1\n    jz {unsigned}", finding_slot * 8).unwrap();
        self.print_value(Scalar::Int, 0)?;
        writeln!(self.code, "    jmp {done}\n{unsigned}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{offset}]", finding_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        writeln!(self.code, "{done}:").unwrap();
        Ok(())
    }

    fn print_impact_source_fields(
        &mut self,
        source_slot: usize,
        depth: usize,
        label_name: &str,
        origin_name: &str,
        sha_name: &str,
        size_name: Option<&str>,
    ) -> Result<(), String> {
        self.write_const(&format!("{label_name}: \""))?;
        self.print_source_label(source_slot, depth)?;
        self.write_const(&format!("\", {origin_name}: \""))?;
        self.print_source_origin(source_slot, depth)?;
        self.write_const(&format!("\", {sha_name}: "))?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        if let Some(size_name) = size_name {
            self.write_const(&format!(", {size_name}: "))?;
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]", source_slot * 8).unwrap();
            self.print_value(Scalar::UInt, depth)?;
        }
        Ok(())
    }

    fn print_impact_observation(&mut self) -> Result<(), String> {
        let observation_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", observation_slot * 8, source_slot * 8).unwrap();
        self.write_const("impact { ")?;
        self.print_impact_source_fields(source_slot, 0, "source", "origin", "sha256", None)?;
        self.write_const(", range: [")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("..")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]\n    add rax, QWORD PTR [r10+16]", observation_slot * 8).unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const("), decoder: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, 0)?;
        self.write_const(", value: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, 0)?;
        self.write_const(" }")
    }

    fn print_impact_diff(&mut self) -> Result<(), String> {
        let diff_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", diff_slot * 8, source_slot * 8).unwrap();
        self.write_const("impact { ")?;
        self.print_impact_source_fields(
            source_slot,
            0,
            "left",
            "left_origin",
            "left_sha256",
            Some("left_size"),
        )?;
        self.write_const(", ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+8]\n    mov QWORD PTR [rbp-{}], r10", diff_slot * 8, source_slot * 8).unwrap();
        self.print_impact_source_fields(
            source_slot,
            0,
            "right",
            "right_origin",
            "right_sha256",
            Some("right_size"),
        )?;
        self.write_const(", offsets: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]",
            diff_slot * 8
        )
        .unwrap();
        self.print_offsets(0)?;
        self.write_const(" }")
    }

    fn write_const(&mut self, value: &str) -> Result<(), String> {
        let label = self.literal(value)?;
        writeln!(
            self.code,
            "    lea rax, [rip+{label}+8]\n    mov edx, {}\n    call gak_write_span",
            value.len()
        )
        .unwrap();
        Ok(())
    }

    fn print_value(&mut self, kind: Scalar, depth: usize) -> Result<(), String> {
        if depth > 32 {
            return Err("native printable type nesting exceeds 32 levels".into());
        }
        match kind {
            Scalar::Int | Scalar::UInt => {
                let format = if kind == Scalar::Int {
                    "gak_int_inner_fmt"
                } else {
                    "gak_uint_inner_fmt"
                };
                writeln!(self.code, "    mov {}, rax", self.arg1()).unwrap();
                writeln!(self.code, "    lea {}, [rip+{format}]", self.arg0()).unwrap();
                if !self.windows {
                    self.code.push_str("    xor eax, eax\n");
                }
                self.code.push_str("    call printf\n");
            }
            Scalar::Bool => {
                let is_false = self.label();
                let done = self.label();
                writeln!(self.code, "    test rax, rax\n    jz {is_false}").unwrap();
                self.write_const("true")?;
                writeln!(self.code, "    jmp {done}\n{is_false}:").unwrap();
                self.write_const("false")?;
                writeln!(self.code, "{done}:").unwrap();
            }
            Scalar::Str => {
                self.code.push_str(
                    "    mov rdx, QWORD PTR [rax]\n    lea rax, [rax+8]\n    call gak_write_span\n",
                );
            }
            Scalar::Bytes => self.print_bytes(depth + 1)?,
            Scalar::PythonDynamic => self.print_python_dynamic()?,
            Scalar::Source => self.print_source(depth + 1)?,
            Scalar::HttpResponse => self.print_http_response(depth + 1)?,
            Scalar::Instruction => {
                writeln!(self.code, "    mov {}, rax\n    call gak_native_asm_display", self.arg0()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                self.print_value(Scalar::Str, depth + 1)?;
            }
            Scalar::Disassembly => self.print_disassembly(depth + 1)?,
            Scalar::Format => self.print_format(depth + 1)?,
            Scalar::Section => self.print_section(depth + 1)?,
            Scalar::Observation => self.print_observation(depth + 1)?,
            Scalar::Finding => self.print_finding(false)?,
            Scalar::Offsets => self.print_offsets(depth + 1)?,
            Scalar::Regions => {
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                self.write_const("regions(count: ")?;
                writeln!(
                    self.code,
                    "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]",
                    slot * 8
                )
                .unwrap();
                self.print_value(Scalar::Int, depth + 1)?;
                self.write_const(")")?;
            }
            Scalar::Region => self.print_region(depth + 1)?,
            Scalar::Diff => self.print_diff(depth + 1)?,
            Scalar::Record(id) => {
                let record = self
                    .records
                    .get(&id)
                    .cloned()
                    .ok_or("unknown native struct type")?;
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                self.write_const(&format!("{}(", record.name))?;
                for (index, (name, field)) in record.fields.iter().enumerate() {
                    if index != 0 {
                        self.write_const(", ")?;
                    }
                    self.write_const(&format!("{name}: "))?;
                    writeln!(
                        self.code,
                        "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{}]",
                        slot * 8,
                        index * 8
                    )
                    .unwrap();
                    self.print_value(*field, depth + 1)?;
                }
                self.write_const(")")?;
            }
            Scalar::ListEmpty => self.write_const("[]")?,
            Scalar::Result(value) => self.print_result(value, depth + 1)?,
            list => {
                let element = list.element().ok_or("native value has no printable type")?;
                self.print_list(element, depth + 1)?;
            }
        }
        Ok(())
    }

    fn print_region(&mut self, depth: usize) -> Result<(), String> {
        let slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
        self.write_const("region(pid: ")?;
        for (offset, prefix, kind) in [
            (0, "", Scalar::Int),
            (8, ", start: 0x", Scalar::UInt),
            (16, ", size: ", Scalar::Int),
            (24, ", access: ", Scalar::Str),
            (32, ", label: \"", Scalar::Str),
            (40, "\", image_backed: ", Scalar::Bool),
        ] {
            self.write_const(prefix)?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{offset}]",
                slot * 8
            )
            .unwrap();
            if offset == 8 {
                let format = self.literal("%llx")?;
                writeln!(
                    self.code,
                    "    mov {}, rax\n    lea {}, [rip+{format}+8]",
                    self.arg1(),
                    self.arg0()
                )
                .unwrap();
                if !self.windows {
                    self.code.push_str("    xor eax, eax\n");
                }
                self.code.push_str("    call printf\n");
            } else {
                if offset == 32 {
                    writeln!(
                        self.code,
                        "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_region_escaped_label",
                        self.arg0(),
                        slot * 8
                    )
                    .unwrap();
                    self.process_checked_result();
                    self.uses_process = true;
                }
                self.print_value(kind, depth + 1)?;
            }
        }
        self.write_const(")")
    }

    fn print_list(&mut self, element: Scalar, depth: usize) -> Result<(), String> {
        let list_slot = self.reserve_slot()?;
        let index_slot = self.reserve_slot()?;
        let start = self.label();
        let no_separator = self.label();
        let truncated = self.label();
        let end = self.label();
        let done = self.label();
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0",
            list_slot * 8,
            index_slot * 8
        )
        .unwrap();
        self.write_const("[")?;
        writeln!(self.code, "{start}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10]\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, r11\n    jae {end}\n    cmp rax, 16\n    jae {truncated}\n    test rax, rax\n    jz {no_separator}", list_slot * 8, index_slot * 8).unwrap();
        self.write_const(", ")?;
        writeln!(self.code, "{no_separator}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+r11*8+8]", list_slot * 8, index_slot * 8).unwrap();
        self.print_value(element, depth)?;
        writeln!(
            self.code,
            "    add QWORD PTR [rbp-{}], 1\n    jmp {start}\n{truncated}:",
            index_slot * 8
        )
        .unwrap();
        self.write_const(", ...")?;
        writeln!(self.code, "{end}:").unwrap();
        self.write_const("]")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], 16\n    jbe {done}",
            list_slot * 8
        )
        .unwrap();
        self.write_const(" (")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]\n    mov {}, rax\n    lea {}, [rip+gak_uint_inner_fmt]", list_slot * 8, self.arg1(), self.arg0()).unwrap();
        if !self.windows {
            self.code.push_str("    xor eax, eax\n");
        }
        self.code.push_str("    call printf\n");
        self.write_const(" items)")?;
        writeln!(self.code, "{done}:").unwrap();
        Ok(())
    }

    fn print_offsets(&mut self, depth: usize) -> Result<(), String> {
        let offsets_slot = self.reserve_slot()?;
        let index_slot = self.reserve_slot()?;
        let start = self.label();
        let no_separator = self.label();
        let end = self.label();
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0",
            offsets_slot * 8,
            index_slot * 8
        )
        .unwrap();
        self.write_const("[")?;
        writeln!(self.code, "{start}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    cmp r11, QWORD PTR [r10]\n    jae {end}\n    test r11, r11\n    jz {no_separator}", offsets_slot * 8, index_slot * 8).unwrap();
        self.write_const(", ")?;
        writeln!(self.code, "{no_separator}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+r11*8+8]", offsets_slot * 8, index_slot * 8).unwrap();
        self.print_value(Scalar::Int, depth)?;
        writeln!(
            self.code,
            "    add QWORD PTR [rbp-{}], 1\n    jmp {start}\n{end}:",
            index_slot * 8
        )
        .unwrap();
        self.write_const("]")
    }

    fn print_diff(&mut self, depth: usize) -> Result<(), String> {
        let diff_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", diff_slot * 8).unwrap();
        self.write_const("diff(")?;
        for (index, offset) in [0, 8].into_iter().enumerate() {
            if index != 0 {
                self.write_const(", ")?;
            }
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+{offset}]\n    mov QWORD PTR [rbp-{}], r10", diff_slot * 8, source_slot * 8).unwrap();
            self.write_const("\"")?;
            self.print_source_label(source_slot, depth)?;
            self.write_const("\" [sha256:")?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
                source_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Str, depth)?;
            self.write_const("; ")?;
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]", source_slot * 8).unwrap();
            self.print_value(Scalar::UInt, depth)?;
            self.write_const(" bytes]")?;
        }
        self.write_const(", offsets: ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]",
            diff_slot * 8
        )
        .unwrap();
        self.print_offsets(depth)?;
        self.write_const(")")
    }

    fn source_sha256(&mut self) {
        self.code.push_str("    mov rax, QWORD PTR [rax+40]\n");
    }

    fn print_source_address(&mut self, source_slot: usize, origin: bool) -> Result<(), String> {
        let absent = self.label();
        let elf = self.label();
        let pe_va = self.label();
        let printed_prefix = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+96]\n    test r11, r11\n    jz {absent}\n    cmp r11, 2\n    je {elf}\n    cmp r11, 3\n    je {pe_va}", source_slot * 8).unwrap();
        self.write_const(if origin { "PE RVA 0x" } else { " @ PE RVA 0x" })?;
        writeln!(self.code, "    jmp {printed_prefix}\n{pe_va}:").unwrap();
        self.write_const(if origin { "PE VA 0x" } else { " @ PE VA 0x" })?;
        writeln!(self.code, "    jmp {printed_prefix}\n{elf}:").unwrap();
        self.write_const(if origin { "ELF VA 0x" } else { " @ ELF VA 0x" })?;
        writeln!(
            self.code,
            "{printed_prefix}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+104]",
            source_slot * 8
        )
        .unwrap();
        let format = self.literal("%llx")?;
        writeln!(
            self.code,
            "    mov {}, rax\n    lea {}, [rip+{format}+8]",
            self.arg1(),
            self.arg0()
        )
        .unwrap();
        if !self.windows {
            self.code.push_str("    xor eax, eax\n");
        }
        self.code.push_str("    call printf\n");
        if origin {
            self.write_const("; ")?;
        }
        writeln!(self.code, "{absent}:").unwrap();
        Ok(())
    }

    fn print_source_label(&mut self, source_slot: usize, depth: usize) -> Result<(), String> {
        let child_slot = self.reserve_slot()?;
        let index_slot = self.reserve_slot()?;
        let mut chain_base = 0;
        for _ in 0..65 {
            chain_base = self.reserve_slot()?;
        }
        let walk = self.label();
        let suffix = self.label();
        let label_done = self.label();
        let range = self.label();
        let patch = self.label();
        let splice = self.label();
        let suffix_done = self.label();
        let default_suffix = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    xor ecx, ecx\n    lea r11, [rbp-{}]\n{walk}:\n    cmp ecx, 65\n    jae gak_source_depth\n    mov QWORD PTR [r11+rcx*8], r10\n    inc ecx\n    mov r10, QWORD PTR [r10+8]\n    test r10, r10\n    jnz {walk}\n    sub ecx, 2\n    movsxd rcx, ecx\n    mov QWORD PTR [rbp-{}], rcx\n    mov rax, QWORD PTR [r11+rcx*8+8]\n    mov rax, QWORD PTR [rax+80]", source_slot * 8, chain_base * 8, index_slot * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        writeln!(self.code, "{suffix}:\n    mov rcx, QWORD PTR [rbp-{}]\n    test rcx, rcx\n    js {label_done}\n    lea r11, [rbp-{}]\n    mov r10, QWORD PTR [r11+rcx*8]\n    mov QWORD PTR [rbp-{}], r10\n    cmp QWORD PTR [r10+96], 0\n    jne {default_suffix}\n    mov rax, QWORD PTR [r10+104]\n    test rax, rax\n    jz {default_suffix}", index_slot * 8, chain_base * 8, child_slot * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        writeln!(self.code, "    jmp {suffix_done}\n{default_suffix}:\n    cmp QWORD PTR [r10+48], 2\n    je {patch}\n    cmp QWORD PTR [r10+48], 3\n    je {splice}\n    jmp {range}\n{patch}:").unwrap();
        self.write_const(" patched")?;
        writeln!(self.code, "    jmp {range}\n{splice}:").unwrap();
        self.write_const(" spliced")?;
        writeln!(self.code, "{range}:").unwrap();
        self.write_const("[")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+56]",
            child_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const("..")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+64]",
            child_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(")")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10+48], 3\n    jne {suffix_done}",
            child_slot * 8
        )
        .unwrap();
        self.write_const("->")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+72]",
            child_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        writeln!(self.code, "{suffix_done}:").unwrap();
        self.print_source_address(child_slot, false)?;
        writeln!(
            self.code,
            "    sub QWORD PTR [rbp-{}], 1\n    jmp {suffix}\n{label_done}:",
            index_slot * 8
        )
        .unwrap();
        Ok(())
    }

    fn print_source(&mut self, depth: usize) -> Result<(), String> {
        let source_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            source_slot * 8
        )
        .unwrap();
        self.write_const("source(\"")?;
        self.print_source_label(source_slot, depth)?;
        self.write_const("\", origin: \"")?;
        self.print_source_origin(source_slot, depth)?;
        self.write_const("\", sha256: ")?;
        writeln!(
            self.code,
            "    mov rax, QWORD PTR [rbp-{}]",
            source_slot * 8
        )
        .unwrap();
        self.source_sha256();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(", ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]", source_slot * 8).unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" bytes)")
    }

    fn print_http_response(&mut self, depth: usize) -> Result<(), String> {
        let response = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", response * 8).unwrap();
        self.write_const("http_response(status: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]", response * 8).unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(", request_sha256: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]", response * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(", body_sha256: ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+8]\n    mov rax, QWORD PTR [r10+40]", response * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(", ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+8]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]", response * 8).unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" bytes, ")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]", response * 8).unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" headers)")
    }

    fn print_format(&mut self, depth: usize) -> Result<(), String> {
        let format_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10",
            format_slot * 8,
            source_slot * 8
        )
        .unwrap();
        self.print_source_label(source_slot, depth)?;
        self.write_const(" [sha256:")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const("] ")?;
        let ready = self.label();
        writeln!(
            self.code,
            "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_summary\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:",
            self.arg0(),
            format_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)
    }

    fn print_hex_u64(&mut self) -> Result<(), String> {
        let format = self.literal("%llx")?;
        writeln!(
            self.code,
            "    mov {}, rax\n    lea {}, [rip+{format}+8]",
            self.arg1(),
            self.arg0()
        )
        .unwrap();
        if !self.windows {
            self.code.push_str("    xor eax, eax\n");
        }
        self.code.push_str("    call printf\n");
        Ok(())
    }

    fn print_section(&mut self, depth: usize) -> Result<(), String> {
        let section_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10",
            section_slot * 8,
            source_slot * 8
        )
        .unwrap();
        self.write_const("section(\"")?;
        let ready = self.label();
        writeln!(
            self.code,
            "    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_section_display_name\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:",
            self.arg0(),
            section_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const("\", file=[")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]",
            section_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const("..")?;
        let no_overflow = self.label();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+16]\n    add rax, QWORD PTR [r10+24]\n    jnc {no_overflow}\n    mov rax, -1\n{no_overflow}:",
            section_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const("), va=0x")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]",
            section_slot * 8
        )
        .unwrap();
        self.print_hex_u64()?;
        self.write_const(", virtual_size=")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            section_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(", flags=0x")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+48]",
            section_slot * 8
        )
        .unwrap();
        self.print_hex_u64()?;
        for (offset, prefix) in [(56, ", writable="), (64, ", executable=")] {
            self.write_const(prefix)?;
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+{offset}]",
                section_slot * 8
            )
            .unwrap();
            self.print_value(Scalar::Bool, depth)?;
        }
        self.write_const(", source_sha256:")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(")")
    }

    fn print_source_origin(&mut self, source_slot: usize, depth: usize) -> Result<(), String> {
        self.print_source_address(source_slot, true)?;
        let view_origin = self.label();
        let patch_origin = self.label();
        let splice_origin = self.label();
        let print_parent_sha = self.label();
        let origin_suffix = self.label();
        let origin_done = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10+8], 0\n    je {origin_done}_root\n    cmp QWORD PTR [r10+48], 2\n    je {patch_origin}\n    cmp QWORD PTR [r10+48], 3\n    je {splice_origin}\n    jmp {view_origin}", source_slot * 8)
        .unwrap();
        writeln!(self.code, "{origin_done}_root:").unwrap();
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+88]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        writeln!(self.code, "    jmp {origin_done}\n{patch_origin}:").unwrap();
        self.write_const("patch of sha256:")?;
        writeln!(self.code, "    jmp {print_parent_sha}\n{view_origin}:").unwrap();
        self.write_const("view of sha256:")?;
        writeln!(self.code, "    jmp {print_parent_sha}\n{splice_origin}:").unwrap();
        self.write_const("splice of sha256:")?;
        writeln!(self.code, "{print_parent_sha}:").unwrap();
        writeln!(
            self.code,
            "    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+8]",
            source_slot * 8
        )
        .unwrap();
        self.source_sha256();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(" [")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+56]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const("..")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+64]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(")")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10+48], 3\n    jne {origin_suffix}", source_slot * 8).unwrap();
        self.write_const(" -> ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+72]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" bytes")?;
        writeln!(self.code, "{origin_suffix}:").unwrap();
        writeln!(self.code, "{origin_done}:").unwrap();
        Ok(())
    }

    fn print_observation(&mut self, depth: usize) -> Result<(), String> {
        let observation_slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov QWORD PTR [rbp-{}], r10", observation_slot * 8, source_slot * 8).unwrap();
        self.print_source_label(source_slot, depth)?;
        self.write_const(" @ [")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const("..")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+8]\n    add rax, QWORD PTR [r10+16]", observation_slot * 8).unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(") ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const(" = ")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]",
            observation_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" [sha256:")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]",
            source_slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        self.write_const("]")
    }

    fn print_bytes(&mut self, depth: usize) -> Result<(), String> {
        let slot = self.reserve_slot()?;
        let ready = self.label();
        let done = self.label();
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
        self.write_const("bytes(")?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]",
            slot * 8
        )
        .unwrap();
        self.print_value(Scalar::UInt, depth)?;
        self.write_const(" bytes, hex:")?;
        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rax]\n    cmp rdx, 64\n    jbe {ready}\n    mov edx, 64\n{ready}:\n    call gak_to_hex", slot * 8).unwrap();
        self.print_value(Scalar::Str, depth)?;
        writeln!(
            self.code,
            "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], 64\n    jbe {done}",
            slot * 8
        )
        .unwrap();
        self.write_const("...")?;
        writeln!(self.code, "{done}:").unwrap();
        self.write_const(")")
    }

    fn print_result(&mut self, value: Option<ResultValue>, depth: usize) -> Result<(), String> {
        let slot = self.reserve_slot()?;
        let error = self.label();
        let suffix = self.label();
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    cmp QWORD PTR [rax], 0\n    jne {error}",
            slot * 8
        )
        .unwrap();
        if let Some(value) = value {
            self.write_const("ok(")?;
            writeln!(
                self.code,
                "    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+8]",
                slot * 8
            )
            .unwrap();
            self.print_value(value.scalar(), depth)?;
        } else {
            self.code.push_str("    jmp gak_result_untyped_success\n");
        }
        writeln!(self.code, "    jmp {suffix}\n{error}:").unwrap();
        self.write_const("error(")?;
        writeln!(
            self.code,
            "    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+8]",
            slot * 8
        )
        .unwrap();
        self.print_value(Scalar::Str, depth)?;
        writeln!(self.code, "{suffix}:").unwrap();
        self.write_const(")")?;
        Ok(())
    }

    fn nested_block_steps(
        &mut self,
        body: &[BlockStmt],
        scope: &mut HashMap<String, Binding>,
    ) -> Result<(), String> {
        let parent_prefix = self
            .error_prefixes
            .pop()
            .ok_or("missing native action location")?;
        let result = body.iter().try_for_each(|step| {
            self.tick();
            self.block_step(step, scope)
        });
        self.error_prefixes.push(parent_prefix);
        result
    }

    fn while_loop(
        &mut self,
        condition: &Expr,
        body: &[BlockStmt],
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        let start = self.label();
        let end = self.label();
        writeln!(self.code, "{start}:").unwrap();
        self.tick();
        if self.bool_expr(condition, scope)? != Scalar::Bool {
            return Err("while condition must be bool".into());
        }
        self.code.push_str("    test rax, rax\n");
        writeln!(self.code, "    jz {end}").unwrap();
        self.loop_targets.push((end.clone(), start.clone()));
        let mut inner = scope.clone();
        let body_result = self.nested_block_steps(body, &mut inner);
        self.loop_targets.pop();
        body_result?;
        writeln!(self.code, "    jmp {start}\n{end}:").unwrap();
        Ok(())
    }

    fn if_statement(
        &mut self,
        condition: &Expr,
        yes: &[BlockStmt],
        no: &[BlockStmt],
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        if self.bool_expr(condition, scope)? != Scalar::Bool {
            return Err("if condition must be bool".into());
        }
        let otherwise = self.label();
        let end = self.label();
        self.code.push_str("    test rax, rax\n");
        writeln!(self.code, "    jz {otherwise}").unwrap();
        let mut yes_scope = scope.clone();
        self.nested_block_steps(yes, &mut yes_scope)?;
        writeln!(self.code, "    jmp {end}\n{otherwise}:").unwrap();
        let mut no_scope = scope.clone();
        self.nested_block_steps(no, &mut no_scope)?;
        writeln!(self.code, "{end}:").unwrap();
        Ok(())
    }

    fn for_range(
        &mut self,
        name: &str,
        iterable: &Expr,
        body: &[BlockStmt],
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        let ExprKind::Call(call, args) = &iterable.kind else {
            return self.for_list(name, iterable, body, scope);
        };
        let Some((alias, function)) = call.split_once('.') else {
            return self.for_list(name, iterable, body, scope);
        };
        if function != "range"
            || !matches!(
                self.module_imports
                    .get(&self.active_module)
                    .and_then(|imports| imports.get(alias)),
                Some(NativeImport::Iter)
            )
            || !(1..=2).contains(&args.len())
        {
            return self.for_list(name, iterable, body, scope);
        }
        let index_slot = self.reserve_slot()?;
        let end_slot = self.reserve_slot()?;
        let item_slot = self.reserve_slot()?;
        if args.len() == 2 {
            if self.expr_expected(&args[0], scope, Some(Scalar::Int))? != Scalar::Int {
                return Err("range start must be i64".into());
            }
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", index_slot * 8).unwrap();
        } else {
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], 0", index_slot * 8).unwrap();
        }
        if self.expr_expected(args.last().unwrap(), scope, Some(Scalar::Int))? != Scalar::Int {
            return Err("range end must be i64".into());
        }
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", end_slot * 8).unwrap();
        let checked = self.label();
        writeln!(
            self.code,
            "    mov rax, QWORD PTR [rbp-{}]\n    test rax, rax\n    js gak_range_start\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_range_end\n    cmp r10, rax\n    jle {checked}\n    sub r10, rax\n    cmp r10, {MAX_RANGE_ITEMS}\n    jg gak_range_limit\n{checked}:",
            index_slot * 8,
            end_slot * 8
        )
        .unwrap();
        let start = self.label();
        let end = self.label();
        let next = self.label();
        writeln!(
            self.code,
            "{start}:\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [rbp-{}]\n    jge {end}",
            index_slot * 8,
            end_slot * 8
        )
        .unwrap();
        self.tick();
        writeln!(
            self.code,
            "    mov rax, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rbp-{}], rax",
            index_slot * 8,
            item_slot * 8
        )
        .unwrap();
        let mut inner = scope.clone();
        inner.insert(
            name.into(),
            Binding {
                slot: item_slot,
                kind: Scalar::Int,
                mutable: false,
            },
        );
        self.loop_targets.push((end.clone(), next.clone()));
        let body_result = self.nested_block_steps(body, &mut inner);
        self.loop_targets.pop();
        body_result?;
        writeln!(
            self.code,
            "{next}:\n    mov rax, QWORD PTR [rbp-{}]\n    add rax, 1\n    jo gak_overflow\n    mov QWORD PTR [rbp-{}], rax\n    jmp {start}\n{end}:",
            index_slot * 8,
            index_slot * 8
        )
        .unwrap();
        Ok(())
    }

    fn for_list(
        &mut self,
        name: &str,
        iterable: &Expr,
        body: &[BlockStmt],
        scope: &HashMap<String, Binding>,
    ) -> Result<(), String> {
        let kind = self.expr(iterable, scope)?;
        let element = if kind == Scalar::PythonDynamic {
            Scalar::PythonDynamic
        } else if matches!(kind, Scalar::Offsets | Scalar::Bytes | Scalar::Source) {
            Scalar::Int
        } else if kind == Scalar::Str {
            Scalar::Str
        } else if kind == Scalar::Regions {
            Scalar::Region
        } else if kind == Scalar::Disassembly {
            Scalar::Instruction
        } else {
            kind.element()
                .ok_or("native for needs a typed List, Offsets, bytes, Source, str, Disassembly, Regions, or std.iter.range(...) iterable")?
        };
        let list_slot = self.reserve_slot()?;
        let index_slot = self.reserve_slot()?;
        let item_slot = self.reserve_slot()?;
        let text_slots = if kind == Scalar::Str {
            Some((
                self.reserve_slot()?,
                self.reserve_slot()?,
                self.reserve_slot()?,
            ))
        } else {
            None
        };
        let disassembly_count_slot = if kind == Scalar::Disassembly {
            Some(self.reserve_slot()?)
        } else {
            None
        };
        let dynamic_count_slot = if kind == Scalar::PythonDynamic {
            Some(self.reserve_slot()?)
        } else {
            None
        };
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0",
            list_slot * 8,
            index_slot * 8
        )
        .unwrap();
        if let Some(count_slot) = dynamic_count_slot {
            writeln!(self.code, "    mov {}, rax\n    call gak_python_dynamic_iter_length", self.arg0()).unwrap();
            self.python_check();
            writeln!(self.code, "    mov rax, QWORD PTR [rax+8]\n    cmp rax, 100000\n    ja gak_loop_limit\n    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
        } else if kind == Scalar::Bytes {
            writeln!(
                self.code,
                "    cmp QWORD PTR [rax], 100000\n    ja gak_loop_limit"
            )
            .unwrap();
        } else if kind == Scalar::Source {
            self.code.push_str("    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    cmp r10, 100000\n    ja gak_loop_limit\n");
        } else if let Some((length_slot, byte_slot, _)) = text_slots {
            self.uses_text = true;
            writeln!(self.code, "    mov {}, rax\n    call gak_native_text_length\n    cmp rax, 100000\n    ja gak_loop_limit\n    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0", self.arg0(), length_slot * 8, byte_slot * 8).unwrap();
        } else if let Some(count_slot) = disassembly_count_slot {
            writeln!(self.code, "    mov {}, rax\n    call gak_native_asm_disassembly_count\n    cmp rax, 100000\n    ja gak_loop_limit\n    mov QWORD PTR [rbp-{}], rax", self.arg0(), count_slot * 8).unwrap();
        }
        let start = self.label();
        let end = self.label();
        let next = self.label();
        writeln!(
            self.code,
            "{start}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rbp-{}]",
            list_slot * 8,
            index_slot * 8
        )
        .unwrap();
        if kind == Scalar::Source {
            self.code.push_str("    mov r11, QWORD PTR [r10+24]\n    sub r11, QWORD PTR [r10+16]\n    cmp rax, r11\n");
        } else if let Some(count_slot) = dynamic_count_slot {
            writeln!(self.code, "    cmp rax, QWORD PTR [rbp-{}]", count_slot * 8).unwrap();
        } else if let Some((length_slot, _, _)) = text_slots {
            writeln!(
                self.code,
                "    cmp rax, QWORD PTR [rbp-{}]",
                length_slot * 8
            )
            .unwrap();
        } else if let Some(count_slot) = disassembly_count_slot {
            writeln!(self.code, "    cmp rax, QWORD PTR [rbp-{}]", count_slot * 8).unwrap();
        } else {
            self.code.push_str("    cmp rax, QWORD PTR [r10]\n");
        }
        writeln!(self.code, "    jae {end}").unwrap();
        self.tick();
        if kind == Scalar::PythonDynamic {
            writeln!(self.code, "    mov {}, r10\n    mov {}, rax\n    call gak_python_dynamic_index", self.arg0(), self.arg1()).unwrap();
            self.python_check();
        } else if kind == Scalar::Bytes {
            self.code.push_str("    movzx eax, BYTE PTR [r10+rax+8]\n");
        } else if kind == Scalar::Source {
            self.code.push_str("    add rax, QWORD PTR [r10+16]\n    mov r10, QWORD PTR [r10]\n    movzx eax, BYTE PTR [r10+rax+8]\n");
        } else if let Some((_, byte_slot, width_slot)) = text_slots {
            let width_ready = self.label();
            writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    cmp r11, QWORD PTR [r10]\n    jae gak_text_index\n    movzx eax, BYTE PTR [r10+r11+8]\n    mov r9d, 1\n    cmp al, 128\n    jb {width_ready}\n    mov r9d, 2\n    cmp al, 224\n    jb {width_ready}\n    mov r9d, 3\n    cmp al, 240\n    jb {width_ready}\n    mov r9d, 4\n{width_ready}:\n    mov rax, r11\n    add rax, r9\n    jc gak_text_index\n    cmp rax, QWORD PTR [r10]\n    ja gak_text_index\n    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], r9\n    mov rax, r9\n    call gak_alloc_str\n    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    sub r11, QWORD PTR [rbp-{}]\n    lea {}, [r10+r11+8]\n    mov {}, QWORD PTR [rbp-{}]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]", byte_slot * 8, byte_slot * 8, width_slot * 8, item_slot * 8, self.arg0(), list_slot * 8, byte_slot * 8, width_slot * 8, self.arg1(), self.arg2(), width_slot * 8, item_slot * 8).unwrap();
        } else if kind == Scalar::Disassembly {
            let ready = self.label();
            writeln!(self.code, "    mov {}, r10\n    mov {}, rax\n    call gak_native_asm_at\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
        } else {
            self.code.push_str("    mov rax, QWORD PTR [r10+rax*8+8]\n");
        }
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", item_slot * 8).unwrap();
        let mut inner = scope.clone();
        inner.insert(
            name.into(),
            Binding {
                slot: item_slot,
                kind: element,
                mutable: false,
            },
        );
        self.loop_targets.push((end.clone(), next.clone()));
        let body_result = self.nested_block_steps(body, &mut inner);
        self.loop_targets.pop();
        body_result?;
        writeln!(
            self.code,
            "{next}:\n    add QWORD PTR [rbp-{}], 1\n    jmp {start}\n{end}:",
            index_slot * 8
        )
        .unwrap();
        Ok(())
    }

    fn block_step(
        &mut self,
        step: &BlockStmt,
        scope: &mut HashMap<String, Binding>,
    ) -> Result<(), String> {
        self.error_prefixes.push(format!(
            "{}:{}:{}: ",
            self.active_module.display(),
            step.line,
            step.col
        ));
        let start = self.code.len();
        let result = match &step.kind {
            BlockStmtKind::Let(name, annotation, expr) => {
                self.binding(name, annotation.as_deref(), expr, false, scope)
            }
            BlockStmtKind::Var(name, annotation, expr) => {
                self.binding(name, annotation.as_deref(), expr, true, scope)
            }
            BlockStmtKind::Assign(name, expr) => self.assign(name, expr, scope),
            BlockStmtKind::Expr(expr) => self.discard_call(expr, scope),
            BlockStmtKind::Print(expr) => self.print(expr, scope),
            BlockStmtKind::Impact(expr) => self.impact(expr, scope),
            BlockStmtKind::Return(expr) => {
                if self.return_contexts.is_empty() {
                    return Err(format!(
                        "{}:{}: return outside function",
                        step.line, step.col
                    ));
                }
                let expected_scalar = self.return_contexts.last().unwrap().expected_scalar;
                let kind = self.result_return_expr(expr, scope, expected_scalar)?;
                let expected = self.return_contexts.last().unwrap().result_type;
                let kind = self.normalize_result_return(kind, expected)?;
                let context = self.return_contexts.last_mut().unwrap();
                context.types.push(kind);
                writeln!(self.code, "    jmp {}", context.label).unwrap();
                Ok(())
            }
            BlockStmtKind::Break | BlockStmtKind::Continue => {
                let (end, next) = self
                    .loop_targets
                    .last()
                    .ok_or("loop control outside loop")?;
                let target = if matches!(step.kind, BlockStmtKind::Break) {
                    end
                } else {
                    next
                };
                writeln!(self.code, "    jmp {target}").unwrap();
                Ok(())
            }
            BlockStmtKind::For(name, iterable, body) => self.for_range(name, iterable, body, scope),
            BlockStmtKind::While(condition, body) => self.while_loop(condition, body, scope),
            BlockStmtKind::If(condition, yes, no) => self.if_statement(condition, yes, no, scope),
        };
        if result.is_ok() {
            self.capture_runtime_errors(start)?;
        }
        self.error_prefixes.pop();
        result.map_err(|e| format!("{}:{}: {e}", step.line, step.col))?;
        self.ensure_size()
    }

    fn capture_runtime_errors(&mut self, start: usize) -> Result<(), String> {
        let handler = self
            .return_contexts
            .iter()
            .rev()
            .find(|context| context.result_type.is_some())
            .cloned();
        let source = self.code[start..].to_owned();
        let (segment, catches) = rewrite_runtime_error_branches(&source, || self.label());
        if catches.is_empty() {
            return Ok(());
        }
        self.code.truncate(start);
        self.code.push_str(&segment);
        let done = self.label();
        writeln!(self.code, "    jmp {done}").unwrap();
        let depth = handler.as_ref().map_or(0, |context| context.error_depth);
        let prefixes = self.error_prefixes[depth..]
            .iter()
            .rev()
            .cloned()
            .collect::<Vec<_>>();
        for (label, message) in catches {
            if message.is_none() {
                writeln!(
                    self.code,
                    "{label}:\n    mov edx, 1\n    call gak_alloc_result"
                )
                .unwrap();
                for prefix in &prefixes {
                    let prefix_label = self.literal(prefix)?;
                    writeln!(
                        self.code,
                        "    lea r10, [rip+{prefix_label}]\n    call gak_prefix_result"
                    )
                    .unwrap();
                }
                if let Some(context) = &handler {
                    self.restore_return_context(context);
                    writeln!(self.code, "    jmp {}", context.label).unwrap();
                } else {
                    self.code.push_str("    jmp gak_uncaught_result\n");
                }
                continue;
            }
            let message = message.expect("static runtime error has a message");
            if let Some(context) = &handler {
                let message_label = self.literal(message)?;
                writeln!(self.code, "{label}:\n    lea rax, [rip+{message_label}]\n    mov edx, 1\n    call gak_alloc_result").unwrap();
                for prefix in &prefixes {
                    let prefix_label = self.literal(prefix)?;
                    writeln!(
                        self.code,
                        "    lea r10, [rip+{prefix_label}]\n    call gak_prefix_result"
                    )
                    .unwrap();
                }
                self.restore_return_context(context);
                writeln!(self.code, "    jmp {}", context.label).unwrap();
            } else {
                let mut full = message.to_string();
                for prefix in &prefixes {
                    full.insert_str(0, prefix);
                }
                full.push('\n');
                let message_label = self.literal(&full)?;
                writeln!(self.code, "{label}:\n    lea rax, [rip+{message_label}+8]\n    mov r11, {}\n    jmp gak_error", full.len()).unwrap();
            }
        }
        writeln!(self.code, "{done}:").unwrap();
        Ok(())
    }

    fn restore_return_context(&mut self, context: &ReturnContext) {
        if let (Some(stack), Some(depth), Some(base)) =
            (context.stack_slot, context.depth_slot, context.base_slot)
        {
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov rsp, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rip+gak_call_depth], r11\n    mov rbp, r10", base * 8, depth * 8, stack * 8).unwrap();
        }
    }

    fn record_constructor(
        &mut self,
        id: u32,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        let record = self
            .records
            .get(&id)
            .cloned()
            .ok_or("unknown native struct type")?;
        if args.len() != record.fields.len() {
            return Err(format!("{name} expects {} arguments", record.fields.len()));
        }
        let mut slots = Vec::with_capacity(args.len());
        for (arg, (field, expected)) in args.iter().zip(&record.fields) {
            let actual = self.expr_expected(arg, scope, Some(*expected))?;
            if !expected.accepts(actual) {
                return Err(format!("{name} field {field} has the wrong type"));
            }
            let slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
            slots.push(slot);
        }
        let bytes = (record.fields.len() * 8).max(1);
        writeln!(
            self.code,
            "    mov r11, QWORD PTR [rip+gak_record_bytes]\n    add r11, {bytes}\n    cmp r11, 67108864\n    ja gak_record_limit\n    mov QWORD PTR [rip+gak_record_bytes], r11\n    mov {}, {bytes}\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure",
            self.arg0()
        )
        .unwrap();
        for (index, slot) in slots.iter().enumerate() {
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+{}], r10",
                slot * 8,
                index * 8
            )
            .unwrap();
        }
        Ok(Scalar::Record(id))
    }

    fn function_call(
        &mut self,
        name: &str,
        args: &[Expr],
        caller_scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if name == "assert" {
            let (condition, message) = match args {
                [condition] => (condition, None),
                [condition, message] => (condition, Some(message)),
                _ => return Err("assert expects 1 or 2 arguments".into()),
            };
            if self.expr_expected(condition, caller_scope, Some(Scalar::Bool))? != Scalar::Bool {
                return Err("assert expects bool".into());
            }
            let passed = self.label();
            if let Some(message) = message {
                let condition_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    condition_slot * 8
                )
                .unwrap();
                if self.expr_expected(message, caller_scope, Some(Scalar::Str))? != Scalar::Str {
                    return Err("assert message must be str".into());
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    jnz {passed}\n    jmp gak_analyze_error_dynamic\n{passed}:\n    mov eax, 1", condition_slot * 8).unwrap();
            } else {
                writeln!(self.code, "    test rax, rax\n    jnz {passed}\n    jmp gak_assert_failed\n{passed}:\n    mov eax, 1").unwrap();
            }
            return Ok(Scalar::Bool);
        }
        if name == "len" {
            let [value] = args else {
                return Err("len expects 1 argument".into());
            };
            match self.expr(value, caller_scope)? {
                Scalar::PythonDynamic => {
                    writeln!(self.code, "    mov {}, rax\n    call gak_python_dynamic_length", self.arg0()).unwrap();
                    self.python_check();
                    self.code.push_str("    mov rax, QWORD PTR [rax+8]\n");
                }
                Scalar::Bytes => self.code.push_str("    mov rax, QWORD PTR [rax]\n"),
                Scalar::Source => self.code.push_str(
                    "    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    mov rax, r10\n",
                ),
                Scalar::Str => {
                    self.uses_text = true;
                    writeln!(self.code, "    mov {}, rax\n    call gak_native_text_length", self.arg0())
                        .unwrap();
                }
                kind if kind.element().is_some()
                    || matches!(kind, Scalar::ListEmpty | Scalar::Offsets | Scalar::Regions) =>
                {
                    self.code.push_str("    mov rax, QWORD PTR [rax]\n");
                }
                _ => {
                    return Err("len expects List, Offsets, Regions, bytes, Source, or str".into())
                }
            }
            return Ok(Scalar::Int);
        }
        if matches!(name, "i64" | "u64") {
            let [value] = args else {
                return Err(format!("{name} expects 1 argument"));
            };
            let source = self.expr(value, caller_scope)?;
            if source == Scalar::PythonDynamic {
                let target_kind = if name == "i64" { 1 } else { 2 };
                writeln!(self.code, "    mov {}, rax\n    mov {}, {target_kind}\n    call gak_python_dynamic_integer_convert", self.arg0(), self.arg1()).unwrap();
                self.python_check();
                self.code.push_str("    mov rax, QWORD PTR [rax+8]\n");
                return Ok(if name == "i64" {
                    Scalar::Int
                } else {
                    Scalar::UInt
                });
            }
            if !matches!(source, Scalar::Int | Scalar::UInt) {
                return Err(format!("{name} expects i64 or u64"));
            }
            if (name == "i64" && source == Scalar::UInt) || (name == "u64" && source == Scalar::Int)
            {
                let ready = self.label();
                let message = self.literal(&format!("{name} conversion out of range"))?;
                writeln!(self.code, "    test rax, rax\n    jns {ready}\n    lea rax, [rip+{message}]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
            }
            return Ok(if name == "i64" {
                Scalar::Int
            } else {
                Scalar::UInt
            });
        }
        if let Some((alias, function)) = name.split_once('.') {
            match self
                .module_imports
                .get(&self.active_module)
                .and_then(|imports| imports.get(alias))
            {
                Some(NativeImport::Python(_, _)) => {
                    return Err("native Python calls need a declared scalar result type".into())
                }
                Some(NativeImport::Process) => {
                    return self.process_call(function, args, caller_scope)
                }
                Some(NativeImport::Syscall) => {
                    return self.syscall_call(function, args, caller_scope)
                }
                Some(NativeImport::Net) => return self.net_call(function, args, caller_scope),
                Some(NativeImport::Iter) => return self.iter_call(function, args, caller_scope),
                Some(NativeImport::Cli) => return self.cli_call(function, args, caller_scope),
                Some(NativeImport::List) => return self.list_call(function, args, caller_scope),
                Some(NativeImport::Result) => {
                    return self.result_call(function, args, caller_scope)
                }
                Some(NativeImport::Bytes) => return self.bytes_call(function, args, caller_scope),
                Some(NativeImport::Text) => return self.text_call(function, args, caller_scope),
                Some(NativeImport::Binary) => {
                    return self.binary_call(function, args, caller_scope)
                }
                Some(NativeImport::File) => return self.file_call(function, args, caller_scope),
                Some(NativeImport::Asm) => return self.asm_call(function, args, caller_scope),
                Some(NativeImport::Lab) => return self.lab_call(function, args, caller_scope),
                Some(NativeImport::Audit) => return self.audit_call(function, args, caller_scope),
                Some(NativeImport::Formats) => {
                    return self.formats_call(function, args, caller_scope)
                }
                _ => {}
            }
        }
        if let Some((receiver_path, method)) = name.rsplit_once('.') {
            let first = receiver_path.split('.').next().unwrap_or(receiver_path);
            let imported_value = receiver_path
                .split_once('.')
                .and_then(|(alias, path)| {
                    let NativeImport::Local(child) =
                        self.module_imports.get(&self.active_module)?.get(alias)?
                    else {
                        return None;
                    };
                    self.module_scopes
                        .get(child)?
                        .get(path.split('.').next().unwrap_or(path))
                })
                .is_some();
            if caller_scope.contains_key(first) || imported_value {
                let receiver = Expr::variable(receiver_path.to_owned(), 0, 0);
                return self.method_call(&receiver, method, args, caller_scope);
            }
        }
        let (target_module, function_name) = if let Some((alias, function)) = name.split_once('.') {
            (self.imported_module(alias)?, function.to_string())
        } else {
            (self.active_module.clone(), name.to_string())
        };
        self.function_call_resolved((target_module, function_name), name, args, caller_scope)
    }

    fn cli_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("count", []) => {
                self.code
                    .push_str("    mov rax, QWORD PTR [rip+gak_argc]\n    sub rax, 1\n");
                Ok(Scalar::Int)
            }
            ("int" | "arg", [index]) => {
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("cli.{name} index must be i64"));
                }
                self.code.push_str("    test rax, rax\n    js gak_cli_index\n    mov r10, QWORD PTR [rip+gak_argc]\n    sub r10, 1\n    cmp rax, r10\n    jae gak_cli_index\n    add rax, 1\n");
                if self.windows {
                    self.code.push_str("    call gak_cli_utf8_arg\n");
                } else {
                    self.code.push_str("    mov r10, QWORD PTR [rip+gak_argv]\n    mov rax, QWORD PTR [r10+rax*8]\n");
                }
                if name == "int" {
                    self.code.push_str("    call gak_parse_i64\n");
                    Ok(Scalar::Int)
                } else {
                    self.code.push_str("    call gak_box_c_string\n");
                    Ok(Scalar::Str)
                }
            }
            _ => Err(format!("unknown native CLI function {name}")),
        }
    }

    fn result_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("ok", [value]) => {
                let kind = self.expr(value, scope)?;
                let value = ResultValue::from_scalar(kind)
                    .ok_or("result.ok supports values and flat lists")?;
                self.code
                    .push_str("    xor edx, edx\n    call gak_alloc_result\n");
                Ok(Scalar::Result(Some(value)))
            }
            ("fail", [message]) => {
                if self.expr_expected(message, scope, Some(Scalar::Str))? != Scalar::Str {
                    return Err("result.fail message must be str".into());
                }
                self.code
                    .push_str("    call gak_check_result_message\n    test rax, rax\n    jz gak_result_invalid\n    mov edx, 1\n    call gak_alloc_result\n");
                Ok(Scalar::Result(None))
            }
            ("is_ok" | "is_error" | "message", [result]) => {
                if !matches!(self.expr(result, scope)?, Scalar::Result(_)) {
                    return Err(format!("result.{name} expects Result<T>"));
                }
                match name {
                    "is_ok" => self.code.push_str(
                        "    cmp QWORD PTR [rax], 0\n    sete al\n    movzx eax, al\n",
                    ),
                    "is_error" => self.code.push_str(
                        "    cmp QWORD PTR [rax], 0\n    setne al\n    movzx eax, al\n",
                    ),
                    _ => self.code.push_str("    cmp QWORD PTR [rax], 1\n    jne gak_result_message_success\n    mov rax, QWORD PTR [rax+8]\n"),
                }
                Ok(if name == "message" {
                    Scalar::Str
                } else {
                    Scalar::Bool
                })
            }
            ("recover", [result, fallback]) => {
                let kind = self.expr(result, scope)?;
                let Scalar::Result(inner) = kind else {
                    return Err("result.recover expects Result<T>".into());
                };
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                let output = if let Some(inner) = inner {
                    let output = inner.scalar();
                    if output == Scalar::PythonDynamic {
                        let fallback_kind = self.expr(fallback, scope)?;
                        if fallback_kind != Scalar::PythonDynamic {
                            self.python_box(fallback_kind)?;
                        }
                    } else {
                        let fallback_kind = self.expr_expected(fallback, scope, Some(output))?;
                        if !output.accepts(fallback_kind) {
                            return Err("result.recover fallback has the wrong type".into());
                        }
                    }
                    output
                } else {
                    self.expr(fallback, scope)?
                };
                let done = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], 0\n    jne {done}\n    mov rax, QWORD PTR [r10+8]\n{done}:", slot * 8).unwrap();
                Ok(output)
            }
            _ => Err(format!(
                "unknown native result function or wrong arguments: {name}"
            )),
        }
    }

    fn syscall_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if self.windows {
            return Err("syscall.call requires Linux x86-64".into());
        }
        let ("call", [number, arguments]) = (name, args) else {
            return Err(format!("unknown native syscall function {name}"));
        };
        if self.expr_expected(number, scope, Some(Scalar::Int))? != Scalar::Int {
            return Err("syscall.call number must be i64".into());
        }
        let number_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            number_slot * 8
        )
        .unwrap();
        let kind = self.expr(arguments, scope)?;
        if kind == Scalar::PythonDynamic {
            let ready = self.label();
            let message = self.literal("syscall.call arguments must be List<i64> or List<u64>")?;
            writeln!(self.code, "    cmp QWORD PTR [rax], 6\n    je {ready}\n    cmp QWORD PTR [rax], 7\n    je {ready}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{ready}:\n    mov rax, QWORD PTR [rax+8]").unwrap();
        } else if !matches!(kind, Scalar::ListInt | Scalar::ListUInt | Scalar::ListEmpty) {
            return Err("syscall.call arguments must be List<i64> or List<u64>".into());
        }
        self.uses_process = true;
        let ready = self.label();
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_syscall\n    mov r10, QWORD PTR [rip+gak_file_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), number_slot * 8, self.arg1()).unwrap();
        Ok(Scalar::Int)
    }

    fn process_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("self_pid", []) => {
                self.uses_process = true;
                self.code.push_str("    call gak_native_process_self_pid\n");
                Ok(Scalar::Int)
            }
            (
                "regions" | "images" | "readable_regions" | "writable_regions" | "executable_regions" | "non_image_executable_regions" | "wx_regions" | "heap_candidates" | "modules" | "thread_ids" | "children"
                | "executable" | "parent_pid",
                [pid],
            ) => {
                if self.expr_expected(pid, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err(format!("process.{name} pid must be i64"));
                }
                if matches!(
                    name,
                    "modules" | "thread_ids" | "children" | "executable" | "parent_pid"
                ) {
                    writeln!(
                        self.code,
                        "    mov {}, rax\n    call {}",
                        self.arg0(),
                        match name {
                            "modules" => "gak_native_process_modules",
                            "thread_ids" => "gak_native_process_thread_ids",
                            "children" => "gak_native_process_children",
                            "executable" => "gak_native_process_executable",
                            _ => "gak_native_process_parent_pid",
                        }
                    )
                    .unwrap();
                } else {
                    writeln!(
                        self.code,
                        "    mov {}, rax\n    mov {}, {}\n    call gak_native_process_regions",
                        self.arg0(),
                        self.arg1(),
                        match name {
                            "images" => 1,
                            "writable_regions" => 2,
                            "executable_regions" => 3,
                            "wx_regions" => 4,
                            "readable_regions" => 5,
                            "heap_candidates" => 6,
                            "non_image_executable_regions" => 7,
                            _ => 0,
                        }
                    )
                    .unwrap();
                }
                self.process_checked_result();
                if name == "parent_pid" {
                    self.code.push_str("    dec rax\n");
                }
                self.uses_process = true;
                Ok(match name {
                    "modules" => Scalar::ListStr,
                    "thread_ids" | "children" => Scalar::ListInt,
                    "executable" => Scalar::Str,
                    "parent_pid" => Scalar::Int,
                    _ => Scalar::Regions,
                })
            }
            ("count", [regions]) => {
                if self.expr(regions, scope)? != Scalar::Regions {
                    return Err("process.count expects Regions".into());
                }
                self.code.push_str("    mov rax, QWORD PTR [rax]\n");
                Ok(Scalar::Int)
            }
            ("added_regions" | "removed_regions" | "changed_regions", [before, after]) => {
                if self.expr(before, scope)? != Scalar::Regions {
                    return Err(format!("process.{name} expects two Regions values"));
                }
                let before_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", before_slot * 8).unwrap();
                if self.expr(after, scope)? != Scalar::Regions {
                    return Err(format!("process.{name} expects two Regions values"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {}\n    call gak_native_process_region_delta",
                    self.arg0(), before_slot * 8, self.arg1(), self.arg2(),
                    match name { "added_regions" => 0, "removed_regions" => 1, _ => 2 }).unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::Regions)
            }
            ("mapped_bytes", [regions]) => {
                if self.expr(regions, scope)? != Scalar::Regions {
                    return Err("process.mapped_bytes expects Regions".into());
                }
                self.uses_process = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_process_mapped_bytes\n    mov r10, QWORD PTR [rip+gak_file_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                Ok(Scalar::UInt)
            }
            ("at" | "locate" | "locate_u64", [regions, index]) => {
                if self.expr(regions, scope)? != Scalar::Regions {
                    return Err(format!("process.{name} expects Regions"));
                }
                let regions_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    regions_slot * 8
                )
                .unwrap();
                let expected = if name == "locate_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                };
                if self.expr_expected(index, scope, Some(expected))? != expected {
                    return Err(format!("process.{name} index/address has the wrong type"));
                }
                writeln!(
                    self.code,
                    "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {}",
                    self.arg0(),
                    regions_slot * 8,
                    self.arg1(),
                    if name == "at" {
                        "gak_native_process_at"
                    } else {
                        "gak_native_process_locate"
                    }
                )
                .unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::Region)
            }
            ("kind", [region]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err("process.kind expects Region".into());
                }
                writeln!(
                    self.code,
                    "    mov {}, rax\n    call gak_native_process_kind",
                    self.arg0()
                )
                .unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::Str)
            }
            (
                "pid" | "start" | "start_u64" | "size" | "size_u64" | "end" | "end_u64" | "access" | "label"
                | "image_backed" | "sharing",
                [region],
            ) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err(format!("process.{name} expects Region"));
                }
                let (offset, kind) = match name {
                    "pid" => (0, Scalar::Int),
                    "start" => (8, Scalar::Int),
                    "start_u64" => (8, Scalar::UInt),
                    "size" => (16, Scalar::Int),
                    "size_u64" => (16, Scalar::UInt),
                    "end" => (8, Scalar::Int),
                    "end_u64" => (8, Scalar::UInt),
                    "access" => (24, Scalar::Str),
                    "label" => (32, Scalar::Str),
                    "sharing" => (48, Scalar::Str),
                    _ => (40, Scalar::Bool),
                };
                if name == "end" || name == "end_u64" {
                    self.code.push_str("    mov r10, QWORD PTR [rax+8]\n    add r10, QWORD PTR [rax+16]\n    jc gak_overflow\n    mov rax, r10\n");
                } else {
                    writeln!(self.code, "    mov rax, QWORD PTR [rax+{offset}]").unwrap();
                }
                if name == "start" || name == "end" || name == "size" {
                    let ready = self.label();
                    let message = self.literal(&format!("region {name} outside i64 range"))?;
                    writeln!(self.code, "    test rax, rax\n    jns {ready}\n    lea rax, [rip+{message}]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                }
                Ok(kind)
            }
            ("offset" | "offset_u64" | "address" | "address_u64", [region, value]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err(format!("process.{name} expects Region"));
                }
                let region_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    region_slot * 8
                )
                .unwrap();
                let expected = if name == "offset_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                };
                if self.expr_expected(value, scope, Some(expected))? != expected {
                    return Err(format!("process.{name} value has the wrong type"));
                }
                writeln!(
                    self.code,
                    "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {}",
                    self.arg0(),
                    region_slot * 8,
                    self.arg1(),
                    if name.starts_with("offset") {
                        "gak_native_region_offset"
                    } else {
                        "gak_native_region_address"
                    }
                )
                .unwrap();
                let ready = self.label();
                writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                if name == "address" || name.starts_with("offset") {
                    let in_range = self.label();
                    let message = self.literal(if name == "address" {
                        "region address outside i64 range"
                    } else {
                        "region offset outside i64 range"
                    })?;
                    writeln!(self.code, "    test rax, rax\n    jns {in_range}\n    lea rax, [rip+{message}]\n    jmp gak_analyze_error_dynamic\n{in_range}:").unwrap();
                }
                self.uses_process = true;
                Ok(if name == "address_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                })
            }
            ("reference" | "resolve", [region, value]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err(format!("process.{name} expects Region"));
                }
                let region_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    region_slot * 8
                )
                .unwrap();
                let expected = if name == "reference" {
                    Scalar::UInt
                } else {
                    Scalar::Str
                };
                if self.expr_expected(value, scope, Some(expected))? != expected {
                    return Err(format!("process.{name} value has the wrong type"));
                }
                writeln!(
                    self.code,
                    "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {}",
                    self.arg0(),
                    region_slot * 8,
                    self.arg1(),
                    if name == "reference" {
                        "gak_native_region_reference"
                    } else {
                        "gak_native_region_resolve"
                    }
                )
                .unwrap();
                if name == "reference" {
                    self.process_checked_result();
                } else {
                    let ready = self.label();
                    writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                }
                self.uses_process = true;
                Ok(if name == "reference" {
                    Scalar::Str
                } else {
                    Scalar::UInt
                })
            }
            ("named_ref" | "resolve_named_ref", [region, alias, value]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err(format!("process.{name} expects Region"));
                }
                let region_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", region_slot * 8).unwrap();
                if self.expr_expected(alias, scope, Some(Scalar::Str))? != Scalar::Str {
                    return Err(format!("process.{name} name must be str"));
                }
                let alias_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", alias_slot * 8).unwrap();
                let expected = if name == "named_ref" { Scalar::UInt } else { Scalar::Str };
                if self.expr_expected(value, scope, Some(expected))? != expected {
                    return Err(format!("process.{name} value has the wrong type"));
                }
                let target = if name == "named_ref" {
                    "gak_native_region_named_ref"
                } else {
                    "gak_native_region_resolve_named_ref"
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {target}", self.arg0(), region_slot * 8, self.arg1(), alias_slot * 8, self.arg2()).unwrap();
                if name == "named_ref" {
                    self.process_checked_result();
                } else {
                    let ready = self.label();
                    writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                }
                self.uses_process = true;
                Ok(if name == "named_ref" { Scalar::Str } else { Scalar::UInt })
            }
            ("advance_ref", [region, reference, delta]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err("process.advance_ref expects Region, str, i64".into());
                }
                let region_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    region_slot * 8
                )
                .unwrap();
                if self.expr_expected(reference, scope, Some(Scalar::Str))? != Scalar::Str {
                    return Err("process.advance_ref expects Region, str, i64".into());
                }
                let reference_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    reference_slot * 8
                )
                .unwrap();
                if self.expr_expected(delta, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err("process.advance_ref expects Region, str, i64".into());
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_region_advance_ref", self.arg0(), region_slot * 8, self.arg1(), reference_slot * 8, self.arg2()).unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::Str)
            }
            ("advance_named_ref", [region, alias, reference, delta]) => {
                let mut slots = Vec::with_capacity(3);
                for (expression, expected) in [
                    (region, Scalar::Region),
                    (alias, Scalar::Str),
                    (reference, Scalar::Str),
                ] {
                    if self.expr_expected(expression, scope, Some(expected))? != expected {
                        return Err("process.advance_named_ref expects Region, str, str, i64".into());
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                if self.expr_expected(delta, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err("process.advance_named_ref expects Region, str, str, i64".into());
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_region_advance_named_ref", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8, self.arg3()).unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::Str)
            }
            ("read_pointer_u32" | "read_pointer_u64", [region, offset]) => {
                if self.expr(region, scope)? != Scalar::Region {
                    return Err(format!("process.{name} expects Region, i64"));
                }
                let region_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", region_slot * 8).unwrap();
                if self.expr_expected(offset, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err(format!("process.{name} expects Region, i64"));
                }
                let ready = self.label();
                let target = if name == "read_pointer_u32" {
                    "gak_native_process_read_pointer_u32"
                } else {
                    "gak_native_process_read_pointer_u64"
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {target}\n    mov r10, QWORD PTR [rip+gak_file_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), region_slot * 8, self.arg1()).unwrap();
                self.uses_process = true;
                Ok(Scalar::UInt)
            }
            ("pointer_chain_u32" | "pointer_chain_u64" | "pointer_path_u32" | "pointer_path_u64", [regions, address, steps]) => {
                let path = matches!(name, "pointer_path_u32" | "pointer_path_u64");
                let arguments = [regions, address, steps];
                let expected = [Scalar::Regions, Scalar::UInt, if path { Scalar::ListInt } else { Scalar::Int }];
                let mut slots = Vec::with_capacity(3);
                for (index, (argument, kind)) in arguments.into_iter().zip(expected).enumerate() {
                    let actual = if index == 0 {
                        self.expr(argument, scope)?
                    } else {
                        self.expr_expected(argument, scope, Some(kind))?
                    };
                    if actual != kind && !(path && index == 2 && actual == Scalar::ListEmpty) {
                        return Err(if path {
                            format!("process.{name} expects Regions, u64, List<i64>")
                        } else {
                            format!("process.{name} expects Regions, u64, i64")
                        });
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                let target = match name {
                    "pointer_path_u32" => "gak_native_process_pointer_path_u32",
                    "pointer_path_u64" => "gak_native_process_pointer_path_u64",
                    "pointer_chain_u32" => "gak_native_process_pointer_chain_u32",
                    _ => "gak_native_process_pointer_chain_u64",
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call {target}", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8).unwrap();
                self.process_checked_result();
                self.uses_process = true;
                Ok(Scalar::ListUInt)
            }
            (
                "hunt_region" | "hunt_regions" | "pointer_refs_u32" | "pointer_refs_u64" | "pointer_refs_regions_u32" | "pointer_refs_regions_u64",
                [_, _, _, _],
            ) => {
                let regions_refs = matches!(name, "hunt_regions" | "pointer_refs_regions_u32" | "pointer_refs_regions_u64");
                let pointer_refs = matches!(name, "pointer_refs_u32" | "pointer_refs_u64" | "pointer_refs_regions_u32" | "pointer_refs_regions_u64");
                let expected = [
                    if regions_refs { Scalar::Regions } else { Scalar::Region },
                    if pointer_refs { Scalar::UInt } else { Scalar::Bytes },
                    Scalar::Int,
                    Scalar::Int,
                ];
                let mut slots = Vec::with_capacity(4);
                let mut text_pattern = false;
                let mut dynamic_text_slot = None;
                for (index, (argument, kind)) in args.iter().zip(expected).enumerate() {
                    let actual = if index == 1 && !pointer_refs {
                        self.expr(argument, scope)?
                    } else {
                        self.expr_expected(argument, scope, Some(kind))?
                    };
                    if index == 1 && !pointer_refs {
                        if !matches!(actual, Scalar::Bytes | Scalar::Str | Scalar::PythonDynamic) {
                            return Err(format!("process.{name} pattern must be bytes or str"));
                        }
                        text_pattern = actual == Scalar::Str;
                        if actual == Scalar::PythonDynamic {
                            let slot = self.reserve_slot()?;
                            let bytes = self.label();
                            let text = self.label();
                            let ready = self.label();
                            let message = self.literal(&format!("process.{name} pattern must be bytes or str"))?;
                            writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    mov rax, QWORD PTR [rax+8]\n    cmp r10, 5\n    je {bytes}\n    cmp r10, 4\n    je {text}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{bytes}:\n    mov QWORD PTR [rbp-{}], 0\n    jmp {ready}\n{text}:\n    mov QWORD PTR [rbp-{}], 1\n{ready}:", slot * 8, slot * 8).unwrap();
                            dynamic_text_slot = Some(slot);
                        }
                    } else if actual != kind {
                        return Err(if matches!(name, "pointer_refs_regions_u32" | "pointer_refs_regions_u64") {
                            format!("process.{name} expects Regions, u64, i64, i64")
                        } else if name == "hunt_regions" {
                            "process.hunt_regions expects Regions, bytes or str, i64, i64".into()
                        } else if pointer_refs {
                            format!("process.{name} expects Region, u64, i64, i64")
                        } else {
                            "process.hunt_region expects Region, bytes or str, i64, i64".into()
                        });
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                let target = if name == "pointer_refs_regions_u32" {
                    "gak_native_process_pointer_refs_regions_u32"
                } else if name == "pointer_refs_regions_u64" {
                    "gak_native_process_pointer_refs_regions_u64"
                } else if name == "hunt_regions" && text_pattern {
                    "gak_native_process_hunt_regions_text"
                } else if name == "hunt_regions" {
                    "gak_native_process_hunt_regions"
                } else if name == "pointer_refs_u32" {
                    "gak_native_process_pointer_refs_u32"
                } else if pointer_refs {
                    "gak_native_process_pointer_refs_u64"
                } else if text_pattern {
                    "gak_native_process_hunt_region_text"
                } else {
                    "gak_native_process_hunt_region"
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8, self.arg3(), slots[3] * 8).unwrap();
                if let Some(slot) = dynamic_text_slot {
                    let bytes = self.label();
                    let ready = self.label();
                    let text_target = if name == "hunt_regions" {
                        "gak_native_process_hunt_regions_text"
                    } else {
                        "gak_native_process_hunt_region_text"
                    };
                    writeln!(self.code, "    cmp QWORD PTR [rbp-{}], 0\n    je {bytes}\n    call {text_target}\n    jmp {ready}\n{bytes}:\n    call {target}\n{ready}:", slot * 8).unwrap();
                } else {
                    writeln!(self.code, "    call {target}").unwrap();
                }
                self.process_checked_result();
                self.uses_process = true;
                Ok(if regions_refs { Scalar::ListUInt } else { Scalar::Offsets })
            }
            ("compare_region", [region, baseline, offset, limit]) => {
                let mut slots = Vec::with_capacity(4);
                for (argument, expected) in [
                    (region, Scalar::Region),
                    (baseline, Scalar::Source),
                    (offset, Scalar::Int),
                    (limit, Scalar::Int),
                ] {
                    if self.expr_expected(argument, scope, Some(expected))? != expected {
                        return Err("process.compare_region expects Region, Source, i64, i64".into());
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_diff_limit_negative\n    cmp r10, 10000\n    ja gak_diff_limit\n    mov r11, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r11+24]\n    mov rax, QWORD PTR [rbp-{}]\n    sub r11, QWORD PTR [rax+16]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, r11\n    call gak_native_process_snapshot_region",
                    slots[3] * 8, slots[1] * 8, slots[1] * 8,
                    self.arg0(), slots[0] * 8, self.arg1(), slots[2] * 8, self.arg2()).unwrap();
                self.process_source_result()?;
                let current = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    call gak_diff_source\n    cmp rax, -1\n    je gak_diff_many",
                    current * 8, slots[3] * 8, slots[1] * 8, current * 8).unwrap();
                self.uses_process = true;
                Ok(Scalar::Diff)
            }
            (
                "snapshot_region" | "snapshot_ref" | "snapshot_at" | "snapshot_at_u64",
                [owner, address, length],
            ) => {
                let owner_kind = if name == "snapshot_region" || name == "snapshot_ref" {
                    Scalar::Region
                } else {
                    Scalar::Regions
                };
                if self.expr(owner, scope)? != owner_kind {
                    return Err(format!("process.{name} owner has the wrong type"));
                }
                let owner_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", owner_slot * 8).unwrap();
                let address_kind = if name == "snapshot_ref" {
                    Scalar::Str
                } else if name == "snapshot_at_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                };
                if self.expr_expected(address, scope, Some(address_kind))? != address_kind {
                    return Err(format!("process.{name} address/offset has the wrong type"));
                }
                if name == "snapshot_at" {
                    self.code
                        .push_str("    test rax, rax\n    js gak_process_address_range\n");
                }
                let address_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    address_slot * 8
                )
                .unwrap();
                if self.expr_expected(length, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err(format!("process.{name} length must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {}", self.arg0(), owner_slot * 8, self.arg1(), address_slot * 8, self.arg2(), match name { "snapshot_region" => "gak_native_process_snapshot_region", "snapshot_ref" => "gak_native_process_snapshot_ref", _ => "gak_native_process_snapshot_at" }).unwrap();
                self.process_source_result()?;
                self.uses_process = true;
                Ok(Scalar::Source)
            }
            ("snapshot" | "snapshot_u64", [pid, address, length]) => {
                if self.expr_expected(pid, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err("process.snapshot pid must be i64".into());
                }
                let pid_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", pid_slot * 8).unwrap();
                let expected_address = if name == "snapshot_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                };
                if self.expr_expected(address, scope, Some(expected_address))? != expected_address {
                    return Err(format!("process.{name} address has the wrong type"));
                }
                if name == "snapshot" {
                    self.code
                        .push_str("    test rax, rax\n    js gak_process_address_range\n");
                }
                let address_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    address_slot * 8
                )
                .unwrap();
                if self.expr_expected(length, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err(format!("process.{name} length must be i64"));
                }
                self.code
                    .push_str("    test rax, rax\n    js gak_process_length_range\n");
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_process_snapshot", self.arg0(), pid_slot * 8, self.arg1(), address_slot * 8, self.arg2()).unwrap();
                self.process_source_result()?;
                self.uses_process = true;
                Ok(Scalar::Source)
            }
            _ => Err(format!(
                "unknown native process function or wrong arguments: {name}"
            )),
        }
    }

    fn process_checked_result(&mut self) {
        let ready = self.label();
        writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
    }

    fn process_source_result(&mut self) -> Result<(), String> {
        self.process_checked_result();
        let slot = self.reserve_slot()?;
        let source_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    mov r11, QWORD PTR [r10]\n    mov r8, QWORD PTR [rip+gak_source_backing_bytes]\n    lea r9, [r11+8]\n    add r8, r9\n    jc gak_source_backing_limit\n    cmp r8, 536870920\n    ja gak_source_backing_limit\n    mov QWORD PTR [rip+gak_source_backing_bytes], r8\n    mov rax, r10\n    xor edx, edx\n    xor r10d, r10d\n    xor r8d, r8d\n    call gak_alloc_source\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+8]\n    mov QWORD PTR [rax+80], r10\n    mov r10, QWORD PTR [r11+16]\n    mov QWORD PTR [rax+88], r10\n    mov QWORD PTR [rbp-{}], rax\n    mov {}, r11\n    call free\n    mov rax, QWORD PTR [rbp-{}]", slot * 8, slot * 8, source_slot * 8, self.arg0(), source_slot * 8).unwrap();
        Ok(())
    }

    fn net_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if name == "cidr_contains" && args.len() == 2 {
            if self.expr_expected(&args[0], scope, Some(Scalar::Str))? != Scalar::Str {
                return Err("net.cidr_contains expects CIDR and IP strings".into());
            }
            let cidr_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", cidr_slot * 8).unwrap();
            if self.expr_expected(&args[1], scope, Some(Scalar::Str))? != Scalar::Str {
                return Err("net.cidr_contains expects CIDR and IP strings".into());
            }
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_net_cidr_contains", self.arg0(), cidr_slot * 8, self.arg1()).unwrap();
            let valid = self.label();
            writeln!(self.code, "    cmp eax, -1\n    jne {valid}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{valid}:\n    movzx eax, al").unwrap();
            self.uses_net = true;
            return Ok(Scalar::Bool);
        }
        if matches!(name, "resolve" | "probe") && args.len() == 3 {
            let mut slots = [0_usize; 3];
            for (index, argument) in args.iter().enumerate() {
                let expected = if index == 0 { Scalar::Str } else { Scalar::Int };
                if self.expr_expected(argument, scope, Some(expected))? != expected {
                    return Err(format!("net.{name} argument {} has the wrong type", index + 1));
                }
                slots[index] = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slots[index] * 8).unwrap();
            }
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_net_{name}", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8).unwrap();
            self.process_checked_result();
            self.uses_net = true;
            return Ok(if name == "probe" { Scalar::Str } else { Scalar::ListStr });
        }
        if name == "request" && args.len() == 6 {
            let mut slots = Vec::with_capacity(6);
            for (index, argument) in args.iter().enumerate() {
                let expected_kind = match index {
                    0 | 1 => Scalar::Str,
                    2 => Scalar::ListStr,
                    _ => Scalar::Int,
                };
                let kind = if index == 3 {
                    self.expr(argument, scope)?
                } else {
                    self.expr_expected(argument, scope, Some(expected_kind))?
                };
                if index == 3 && kind == Scalar::PythonDynamic {
                    self.unbox_dynamic_net_payload("net.request")?;
                }
                let valid = match index {
                    0 | 1 => kind == Scalar::Str,
                    2 => matches!(kind, Scalar::ListStr | Scalar::ListEmpty),
                    3 => matches!(kind, Scalar::Str | Scalar::Bytes | Scalar::PythonDynamic),
                    _ => kind == Scalar::Int,
                };
                if !valid {
                    return Err(format!("net.request argument {} has the wrong type", index + 1));
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                slots.push(slot);
            }
            let array = (0..6).map(|_| self.reserve_slot()).collect::<Result<Vec<_>, _>>()?;
            for (index, slot) in slots.iter().enumerate() {
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rbp-{}], r10", slot * 8, array[5 - index] * 8).unwrap();
            }
            let response = self.reserve_slot()?;
            writeln!(self.code, "    lea {}, [rbp-{}]\n    call gak_native_net_request", self.arg0(), array[5] * 8).unwrap();
            self.process_checked_result();
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    call gak_native_net_response_payload", response * 8, self.arg0()).unwrap();
            self.process_source_result()?;
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_net_response_set_body\n    mov rax, QWORD PTR [rbp-{}]", self.arg0(), response * 8, self.arg1(), response * 8).unwrap();
            self.uses_net = true;
            return Ok(Scalar::HttpResponse);
        }
        if (name == "status" || name == "header_count") && args.len() == 1 {
            if self.expr(&args[0], scope)? != Scalar::HttpResponse {
                return Err(format!("net.{name} expects HttpResponse"));
            }
            if name == "status" {
                self.code.push_str("    mov rax, QWORD PTR [rax+24]\n");
            } else {
                writeln!(self.code, "    mov {}, rax\n    call gak_native_net_response_header_count", self.arg0()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                self.uses_net = true;
            }
            return Ok(Scalar::Int);
        }
        if (name == "header_name" || name == "header_value") && args.len() == 2 {
            if self.expr(&args[0], scope)? != Scalar::HttpResponse {
                return Err(format!("net.{name} expects HttpResponse"));
            }
            let response = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", response * 8).unwrap();
            if self.expr_expected(&args[1], scope, Some(Scalar::Int))? != Scalar::Int {
                return Err(format!("net.{name} index must be i64"));
            }
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {}\n    call gak_native_net_response_header_field", self.arg0(), response * 8, self.arg1(), self.arg2(), if name == "header_name" { 0 } else { 1 }).unwrap();
            self.process_checked_result();
            self.uses_net = true;
            return Ok(Scalar::Str);
        }
        if name == "body" && args.len() == 1 {
            if self.expr(&args[0], scope)? != Scalar::HttpResponse {
                return Err("net.body expects HttpResponse".into());
            }
            self.code.push_str("    mov rax, QWORD PTR [rax+8]\n");
            return Ok(Scalar::Source);
        }
        if name == "headers" && args.len() == 2 {
            if self.expr(&args[0], scope)? != Scalar::HttpResponse {
                return Err("net.headers expects HttpResponse".into());
            }
            let response = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", response * 8).unwrap();
            if self.expr_expected(&args[1], scope, Some(Scalar::Str))? != Scalar::Str {
                return Err("net.headers name must be str".into());
            }
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_net_response_headers", self.arg0(), response * 8, self.arg1()).unwrap();
            self.process_checked_result();
            self.uses_net = true;
            return Ok(Scalar::ListStr);
        }
        if name == "fetch" && args.len() == 3 {
            let mut slots = [0; 3];
            for (index, argument) in args.iter().enumerate() {
                let kind = self.expr_expected(argument, scope, Some(if index == 0 { Scalar::Str } else { Scalar::Int }))?;
                if kind != if index == 0 { Scalar::Str } else { Scalar::Int } {
                    return Err(format!("net.fetch argument {} has the wrong type", index + 1));
                }
                slots[index] = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slots[index] * 8).unwrap();
            }
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_net_fetch", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8).unwrap();
            self.process_source_result()?;
            self.uses_net = true;
            return Ok(Scalar::Source);
        }
        if !matches!(name, "exchange" | "datagram") || args.len() != 5 {
            return Err(format!(
                "unknown native net function or wrong arguments: {name}"
            ));
        }
        let mut slots = Vec::with_capacity(5);
        for (index, argument) in args.iter().enumerate() {
            let kind = if index == 2 {
                self.expr(argument, scope)?
            } else {
                self.expr_expected(argument, scope, Some(if index == 0 { Scalar::Str } else { Scalar::Int }))?
            };
            if index == 2 && kind == Scalar::PythonDynamic {
                self.unbox_dynamic_net_payload(&format!("net.{name}"))?;
            }
            let expected = match index {
                0 => kind == Scalar::Str,
                2 => matches!(kind, Scalar::Str | Scalar::Bytes | Scalar::PythonDynamic),
                _ => kind == Scalar::Int,
            };
            if !expected {
                return Err(format!(
                    "net.{name} argument {} has the wrong type",
                    index + 1
                ));
            }
            let slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
            slots.push(slot);
        }
        for (index, slot) in slots.iter().take(4).enumerate() {
            let register = match index {
                0 => self.arg0(),
                1 => self.arg1(),
                2 => self.arg2(),
                _ => self.arg3(),
            };
            writeln!(
                self.code,
                "    mov {register}, QWORD PTR [rbp-{}]",
                slot * 8
            )
            .unwrap();
        }
        if self.windows {
            writeln!(self.code, "    sub rsp, 48\n    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rsp+32], r10\n    call gak_native_net_{name}\n    add rsp, 48", slots[4] * 8).unwrap();
        } else {
            writeln!(
                self.code,
                "    mov r8, QWORD PTR [rbp-{}]\n    call gak_native_net_{name}",
                slots[4] * 8
            )
            .unwrap();
        }
        self.process_source_result()?;
        self.uses_net = true;
        Ok(Scalar::Source)
    }

    fn unbox_dynamic_net_payload(&mut self, operation: &str) -> Result<(), String> {
        let ready = self.label();
        let message = self.literal(&format!("{operation} expects str or bytes"))?;
        writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    cmp r10, 4\n    je {ready}\n    cmp r10, 5\n    je {ready}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{ready}:\n    mov rax, QWORD PTR [rax+8]").unwrap();
        Ok(())
    }

    fn formats_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("tls_hello_record_version_u64" | "tls_hello_legacy_version_u64" |
             "tls_hello_cipher_count" | "tls_hello_extension_count" |
             "tls_hello_alpn_count" | "tls_hello_server_name", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, rax\n    mov {}, 0", self.arg0(), self.arg1()).unwrap();
                if name == "tls_hello_server_name" {
                    writeln!(self.code, "    mov {}, 0\n    call gak_native_formats_tls_hello_text", self.arg2()).unwrap();
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                let part = match name {
                    "tls_hello_record_version_u64" => 0,
                    "tls_hello_legacy_version_u64" => 1,
                    "tls_hello_cipher_count" => 2,
                    "tls_hello_extension_count" => 3,
                    _ => 4,
                };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_tls_hello_number", self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if part >= 2 { Scalar::Int } else { Scalar::UInt });
            }
            ("tls_hello_cipher_u64" | "tls_hello_extension_type_u64" |
             "tls_hello_extension_data" | "tls_hello_alpn", [source, index]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                self.uses_formats = true;
                if name == "tls_hello_extension_data" {
                    self.code.push_str("    call gak_native_formats_tls_hello_data\n");
                    return self.formats_range_result();
                }
                if name == "tls_hello_alpn" {
                    writeln!(self.code, "    mov {}, 1\n    call gak_native_formats_tls_hello_text", self.arg2()).unwrap();
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                let part = if name == "tls_hello_cipher_u64" { 5 } else { 6 };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_tls_hello_number", self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::UInt);
            }
            ("dns_id_u64" | "dns_flags_u64" | "dns_question_count" | "dns_answer_count", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                self.uses_formats = true;
                let part = match name {
                    "dns_id_u64" => 0, "dns_flags_u64" => 1,
                    "dns_question_count" => 2, _ => 3,
                };
                writeln!(self.code, "    mov {}, rax\n    mov {}, 0\n    mov {}, {part}\n    call gak_native_formats_dns_number",
                    self.arg0(), self.arg1(), self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if part >= 2 { Scalar::Int } else { Scalar::UInt });
            }
            ("dns_question_name" | "dns_question_type_u64" | "dns_question_class_u64" |
             "dns_answer_name" | "dns_answer_type_u64" | "dns_answer_class_u64" |
             "dns_answer_ttl_u64" | "dns_answer_data", [source, index]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                self.uses_formats = true;
                if name == "dns_answer_data" {
                    self.code.push_str("    call gak_native_formats_dns_data\n");
                    return self.formats_range_result();
                }
                if name.ends_with("_name") {
                    let selected = if name.starts_with("dns_question_") { 1 } else { 2 };
                    writeln!(self.code, "    mov {}, {selected}\n    call gak_native_formats_dns_text", self.arg2()).unwrap();
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                let part = match name {
                    "dns_question_type_u64" => 4,
                    "dns_question_class_u64" => 5,
                    "dns_answer_type_u64" => 6,
                    "dns_answer_class_u64" => 7,
                    _ => 8,
                };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_dns_number", self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::UInt);
            }
            ("glibc_chunk_size_u64" | "glibc_chunk_prev_size_u64" |
             "glibc_chunk_flags_u64" | "glibc_chunk_body" |
             "glibc_chunk_next_prev_inuse", [source, offset, bitness]) => {
                let mut slots = Vec::new();
                for (expr, expected) in [(source, Scalar::Source), (offset, Scalar::Int), (bitness, Scalar::Int)] {
                    if self.expr_expected(expr, scope, Some(expected))? != expected {
                        return Err(format!("formats.{name} expects Source, i64 offset, and i64 bitness"));
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]",
                    self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8).unwrap();
                if name == "glibc_chunk_body" {
                    self.code.push_str("    call gak_native_formats_glibc_chunk_body\n");
                    return self.formats_range_result();
                }
                if name == "glibc_chunk_next_prev_inuse" {
                    self.code.push_str("    call gak_native_formats_glibc_chunk_next_prev_inuse\n");
                    let ready = self.label();
                    writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Bool);
                }
                let part = match name {
                    "glibc_chunk_size_u64" => 0,
                    "glibc_chunk_prev_size_u64" => 1,
                    _ => 2,
                };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_glibc_chunk_number", self.arg3()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::UInt);
            }
            ("ethernet_type_u64" | "ethernet_payload" |
             "ipv4_protocol" | "ipv4_fragment_offset" | "ipv4_more_fragments" |
             "ipv4_source" | "ipv4_destination" | "ipv4_payload" |
             "ipv6_next_header" | "ipv6_hop_limit" | "ipv6_fragment_offset" |
             "ipv6_more_fragments" | "ipv6_source" | "ipv6_destination" | "ipv6_payload" |
             "tcp_source_port" | "tcp_destination_port" | "tcp_flags_u64" | "tcp_payload" |
             "udp_source_port" | "udp_destination_port" | "udp_payload", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                self.uses_formats = true;
                let kind = if name.starts_with("ethernet_") { 0 }
                    else if name.starts_with("ipv4_") { 1 }
                    else if name.starts_with("ipv6_") { 4 }
                    else if name.starts_with("tcp_") { 2 } else { 3 };
                writeln!(self.code, "    mov {}, rax", self.arg0()).unwrap();
                if name.ends_with("_payload") {
                    writeln!(self.code, "    mov {}, {kind}\n    call gak_native_formats_packet_payload", self.arg1()).unwrap();
                    return self.formats_range_result();
                }
                if matches!(name, "ipv4_source" | "ipv4_destination" | "ipv6_source" | "ipv6_destination") {
                    let part = u8::from(name.ends_with("_destination"));
                    writeln!(self.code, "    mov {}, {part}\n    mov {}, {kind}\n    call gak_native_formats_packet_text", self.arg1(), self.arg2()).unwrap();
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                let part = match name {
                    "ipv4_fragment_offset" | "ipv6_fragment_offset" | "tcp_destination_port" | "udp_destination_port" => 1,
                    "ipv4_more_fragments" | "ipv6_more_fragments" | "tcp_flags_u64" => 2,
                    "ipv6_hop_limit" => 3,
                    _ => 0,
                };
                writeln!(self.code, "    mov {}, {kind}\n    mov {}, {part}\n    call gak_native_formats_packet_number", self.arg1(), self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(match name {
                    "ethernet_type_u64" | "tcp_flags_u64" => Scalar::UInt,
                    "ipv4_more_fragments" | "ipv6_more_fragments" => Scalar::Bool,
                    _ => Scalar::Int,
                });
            }
            ("pcapng_count", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("formats.pcapng_count expects Source".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_pcapng_count", self.arg0()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::Int);
            }
            ("pcapng_link_type_u64" | "pcapng_interface_u64" | "pcapng_section_u64" |
             "pcapng_timestamp_ticks_u64" | "pcapng_timestamp_ns_u64" |
             "pcapng_captured_size" | "pcapng_original_size" |
             "pcapng_data", [source, index]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                self.uses_formats = true;
                if name == "pcapng_data" {
                    self.code.push_str("    call gak_native_formats_pcapng_data\n");
                    return self.formats_range_result();
                }
                let part = match name {
                    "pcapng_link_type_u64" => 0,
                    "pcapng_interface_u64" => 1,
                    "pcapng_section_u64" => 2,
                    "pcapng_timestamp_ticks_u64" => 3,
                    "pcapng_captured_size" => 4,
                    "pcapng_original_size" => 5,
                    _ => 6,
                };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_pcapng_number", self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if part <= 3 || part == 6 { Scalar::UInt } else { Scalar::Int });
            }
            ("pcap_count" | "pcap_link_type_u64", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, rax", self.arg0()).unwrap();
                self.code.push_str(if name == "pcap_count" {
                    "    call gak_native_formats_pcap_count\n"
                } else {
                    "    call gak_native_formats_pcap_link_type\n"
                });
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if name == "pcap_count" { Scalar::Int } else { Scalar::UInt });
            }
            ("pcap_timestamp_ns_u64" | "pcap_captured_size" | "pcap_original_size" | "pcap_data", [source, index]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                self.uses_formats = true;
                if name == "pcap_data" {
                    self.code.push_str("    call gak_native_formats_pcap_data\n");
                    return self.formats_range_result();
                }
                let part = match name {
                    "pcap_timestamp_ns_u64" => 0,
                    "pcap_captured_size" => 1,
                    _ => 2,
                };
                writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_pcap_number", self.arg2()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if part == 0 { Scalar::UInt } else { Scalar::Int });
            }
            ("archive_count", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("formats.archive_count expects Source".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_archive_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("archive_index", [source, member_name]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("formats.archive_index expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(member_name, scope)? != Scalar::Str {
                    return Err("formats.archive_index name must be str".into());
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_archive_index",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                let ready = self.label();
                writeln!(self.code, "    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                self.uses_formats = true;
                return Ok(Scalar::Int);
            }
            ("archive_name" | "archive_offset_u64" | "archive_size" | "archive_data", [source, index]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("formats.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(), source_slot * 8, self.arg1()).unwrap();
                self.uses_formats = true;
                if matches!(name, "archive_offset_u64" | "archive_size") {
                    let part = u8::from(name == "archive_size");
                    writeln!(self.code, "    mov {}, {part}\n    call gak_native_formats_archive_number",
                        self.arg2()).unwrap();
                    let ready = self.label();
                    writeln!(self.code, "    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(if name == "archive_size" { Scalar::Int } else { Scalar::UInt });
                }
                self.code.push_str(if name == "archive_name" {
                    "    call gak_native_formats_archive_name\n"
                } else {
                    "    call gak_native_formats_archive_data\n"
                });
                if name == "archive_data" {
                    return self.formats_range_result();
                }
                let ready = self.label();
                writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::Str);
            }
            ("load_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.load_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_load_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("load_index_at_address", [report, address]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.load_index_at_address expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(address, scope)? != Scalar::UInt {
                    return Err("formats.load_index_at_address address must be u64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_load_index_at_address\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::Int);
            }
            (
                "load_offset_u64" | "load_file_size_u64" | "load_address_u64"
                | "load_memory_size_u64" | "load_flags_u64",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let field = match name {
                    "load_offset_u64" => 0,
                    "load_file_size_u64" => 1,
                    "load_address_u64" => 2,
                    "load_memory_size_u64" => 3,
                    _ => 4,
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {field}\n    call gak_native_formats_load_field_u64\n    mov r10, rax\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    test rax, rax\n    jz {ready}\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov rax, r10", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::UInt);
            }
            ("load_data", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.load_data expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.load_data index must be i64".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_load_data", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return self.formats_range_result();
            }
            ("symbol_count" | "static_symbol_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let ready = self.label();
                let mode = if name == "static_symbol_count" { 1 } else { 0 };
                writeln!(self.code, "    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_symbol_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
                return Ok(Scalar::Int);
            }
            ("symbol_at_address" | "static_symbol_at_address", [report, address]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(address, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} address must be u64"));
                }
                self.uses_formats = true;
                let mode = u8::from(name == "static_symbol_at_address");
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_symbol_at_address\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Int);
            }
            (
                "symbol_at_address_at" | "static_symbol_at_address_at",
                [report, load_bias, address],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(load_bias, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} load bias must be u64"));
                }
                let bias_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", bias_slot * 8).unwrap();
                if self.expr(address, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} address must be u64"));
                }
                self.uses_formats = true;
                let mode = u8::from(name == "static_symbol_at_address_at");
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_symbol_at_address_at\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), bias_slot * 8, self.arg2(), self.arg3()).unwrap();
                return Ok(Scalar::Int);
            }
            ("symbol_view" | "static_symbol_view", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let mode = u8::from(name == "static_symbol_view");
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_symbol_view", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return self.formats_range_result();
            }
            (
                "symbol_name"
                | "symbol_binding"
                | "symbol_type"
                | "symbol_visibility"
                | "symbol_role"
                | "symbol_address"
                | "symbol_address_u64"
                | "symbol_size"
                | "symbol_section"
                | "symbol_defined"
                | "symbol_summary"
                | "static_symbol_name"
                | "static_symbol_binding"
                | "static_symbol_type"
                | "static_symbol_visibility"
                | "static_symbol_role"
                | "static_symbol_address"
                | "static_symbol_address_u64"
                | "static_symbol_size"
                | "static_symbol_section"
                | "static_symbol_defined"
                | "static_symbol_summary",
                [report, index],
            ) => {
                let mode = if name.starts_with("static_") { 1 } else { 0 };
                let property = name.strip_prefix("static_").unwrap_or(name);
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let ready = self.label();
                if property == "symbol_address_u64" {
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_symbol_address_u64\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                    return Ok(Scalar::UInt);
                }
                if matches!(
                    property,
                    "symbol_size" | "symbol_section" | "symbol_defined"
                ) {
                    let part = match property {
                        "symbol_size" => 0,
                        "symbol_section" => 1,
                        _ => 2,
                    };
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    mov {}, {mode}\n    call gak_native_formats_symbol_number\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2(), self.arg3()).unwrap();
                    return Ok(if property == "symbol_defined" {
                        Scalar::Bool
                    } else {
                        Scalar::Int
                    });
                }
                let part = match property {
                    "symbol_name" => 0,
                    "symbol_binding" => 1,
                    "symbol_type" => 2,
                    "symbol_visibility" => 3,
                    "symbol_role" => 4,
                    "symbol_address" => 5,
                    _ => 6,
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    mov {}, {mode}\n    call gak_native_formats_symbol_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2(), self.arg3()).unwrap();
                return Ok(Scalar::Str);
            }
            ("coff_symbol_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.coff_symbol_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_coff_symbol_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("coff_symbol_name", [report, index]) | ("coff_symbol_field", [report, index, _]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                if name == "coff_symbol_name" {
                    self.uses_formats = true;
                    let ready = self.label();
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_coff_symbol_name\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                    return Ok(Scalar::Str);
                }
                let index_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", index_slot * 8).unwrap();
                if self.expr(&args[2], scope)? != Scalar::Str {
                    return Err("formats.coff_symbol_field field must be str".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_coff_symbol_field\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), index_slot * 8, self.arg2()).unwrap();
                return Ok(Scalar::Int);
            }
            ("relocation_location", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.relocation_location expects Format".into());
                }
                self.uses_formats = true;
                writeln!(
                    self.code,
                    "    mov {}, rax\n    call gak_native_formats_relocation_location",
                    self.arg0()
                )
                .unwrap();
                return Ok(Scalar::Str);
            }
            ("relocation_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.relocation_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_relocation_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            (
                "relocation_rva"
                | "relocation_address"
                | "relocation_address_u64"
                | "relocation_type"
                | "relocation_kind"
                | "relocation_summary"
                | "relocation_symbol"
                | "relocation_addend",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let ready = self.label();
                if name == "relocation_address_u64" {
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_relocation_address_u64\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                    return Ok(Scalar::UInt);
                }
                if matches!(
                    name,
                    "relocation_rva"
                        | "relocation_type"
                        | "relocation_symbol"
                        | "relocation_addend"
                ) {
                    let part = match name {
                        "relocation_rva" => 0,
                        "relocation_type" => 1,
                        "relocation_symbol" => 2,
                        _ => 3,
                    };
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_relocation_number\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                    return Ok(Scalar::Int);
                }
                let part = match name {
                    "relocation_address" => 0,
                    "relocation_kind" => 1,
                    _ => 2,
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_relocation_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Str);
            }
            ("certificate_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.certificate_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_certificate_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("debug_count" | "tls_callback_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let ready = self.label();
                let target = if name == "debug_count" {
                    "gak_native_formats_debug_count"
                } else {
                    "gak_native_formats_tls_callback_count"
                };
                writeln!(self.code, "    mov {}, rax\n    call {target}\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("tls_callback_address_u64", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.tls_callback_address_u64 expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.tls_callback_address_u64 index must be i64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_tls_callback_address_u64\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::UInt);
            }
            ("clr_metadata_version" | "clr_stream_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let helper = if name == "clr_metadata_version" {
                    "gak_native_formats_clr_metadata_version"
                } else {
                    "gak_native_formats_clr_stream_count"
                };
                let ready = self.label();
                if name == "clr_metadata_version" {
                    writeln!(self.code, "    mov {}, rax\n    call {helper}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                    return Ok(Scalar::Str);
                }
                writeln!(self.code, "    mov {}, rax\n    call {helper}\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("clr_module_name" | "clr_module_mvid", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let part = if name == "clr_module_name" { 0 } else { 1 };
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_clr_module_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
                return Ok(Scalar::Str);
            }
            ("clr_string", [report, offset]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.clr_string expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8)
                    .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("formats.clr_string offset must be i64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_clr_string\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::Str);
            }
            ("clr_blob", [report, offset]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.clr_blob expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8)
                    .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("formats.clr_blob offset must be i64".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_clr_blob", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return self.formats_range_result();
            }
            ("clr_guid", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.clr_guid expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8)
                    .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.clr_guid index must be i64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_clr_guid\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::Str);
            }
            ("clr_type_ref_full_name", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.clr_type_ref_full_name expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.clr_type_ref_full_name index must be i64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_clr_type_ref_full_name\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::Str);
            }
            ("clr_type_name" | "clr_type_namespace" | "clr_type_ref_name" | "clr_type_ref_namespace", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8)
                    .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let part = if name == "clr_type_name" || name == "clr_type_ref_name" { 0 } else { 1 };
                let helper = if name.starts_with("clr_type_ref_") {
                    "gak_native_formats_clr_type_ref_text"
                } else {
                    "gak_native_formats_clr_type_text"
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call {helper}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Str);
            }
            ("clr_method_name" | "clr_method_rva" | "clr_method_impl_flags" | "clr_method_flags" | "clr_method_owner" | "clr_method_max_stack" | "clr_method_local_sig_token" | "clr_method_eh_count" | "clr_method_signature" | "clr_method_il" | "clr_method_signature_text", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let helper = if name == "clr_method_name" {
                    "gak_native_formats_clr_method_name"
                } else if name == "clr_method_signature" {
                    "gak_native_formats_clr_method_signature"
                } else if name == "clr_method_il" {
                    "gak_native_formats_clr_method_il"
                } else if name == "clr_method_signature_text" {
                    "gak_native_formats_clr_method_signature_text"
                } else if name == "clr_method_impl_flags" {
                    "gak_native_formats_clr_method_impl_flags"
                } else if name == "clr_method_flags" {
                    "gak_native_formats_clr_method_flags"
                } else if name == "clr_method_owner" {
                    "gak_native_formats_clr_method_owner"
                } else if name == "clr_method_max_stack" {
                    "gak_native_formats_clr_method_max_stack"
                } else if name == "clr_method_local_sig_token" {
                    "gak_native_formats_clr_method_local_sig_token"
                } else if name == "clr_method_eh_count" {
                    "gak_native_formats_clr_method_eh_count"
                } else {
                    "gak_native_formats_clr_method_rva"
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call {helper}", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                if name == "clr_method_signature" || name == "clr_method_il" {
                    return self.formats_range_result();
                }
                if name == "clr_method_name" || name == "clr_method_signature_text" {
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if matches!(name, "clr_method_owner" | "clr_method_eh_count") { Scalar::Int } else { Scalar::UInt });
            }
            ("clr_method_eh_field", [report, method, clause, field]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.clr_method_eh_field expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(method, scope)? != Scalar::Int {
                    return Err("formats.clr_method_eh_field method index must be i64".into());
                }
                let method_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", method_slot * 8).unwrap();
                if self.expr(clause, scope)? != Scalar::Int {
                    return Err("formats.clr_method_eh_field clause index must be i64".into());
                }
                let clause_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", clause_slot * 8).unwrap();
                if self.expr(field, scope)? != Scalar::Str {
                    return Err("formats.clr_method_eh_field field must be str".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_clr_method_eh_field\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), method_slot * 8, self.arg2(), clause_slot * 8, self.arg3()).unwrap();
                return Ok(Scalar::UInt);
            }
            (
                "clr_stream_name" | "clr_stream_rva" | "clr_stream_size" | "clr_stream_data",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let helper = match name {
                    "clr_stream_name" => "gak_native_formats_clr_stream_name",
                    "clr_stream_data" => "gak_native_formats_clr_stream_data",
                    _ => "gak_native_formats_clr_stream_number",
                };
                writeln!(
                    self.code,
                    "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax",
                    self.arg0(),
                    report_slot * 8,
                    self.arg1()
                )
                .unwrap();
                if name == "clr_stream_rva" || name == "clr_stream_size" {
                    let part = if name == "clr_stream_rva" { 0 } else { 1 };
                    writeln!(self.code, "    mov {}, {part}", self.arg2()).unwrap();
                }
                writeln!(self.code, "    call {helper}").unwrap();
                if name == "clr_stream_data" {
                    return self.formats_range_result();
                }
                let ready = self.label();
                if name == "clr_stream_name" {
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::UInt);
            }
            ("clr_table_present" | "clr_table_rows", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                let helper = match self.expr(index, scope)? {
                    Scalar::Int => "gak_native_formats_clr_table_number",
                    Scalar::Str => "gak_native_formats_clr_table_named",
                    _ => return Err(format!("formats.{name} expects i64 index or str name")),
                };
                self.uses_formats = true;
                let part = if name == "clr_table_present" { 1 } else { 0 };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call {helper}\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(if name == "clr_table_present" {
                    Scalar::Bool
                } else {
                    Scalar::Int
                });
            }
            (
                "clr_runtime_major" | "clr_runtime_minor" | "clr_metadata_rva"
                | "clr_metadata_size" | "clr_flags" | "clr_entry_point",
                [report],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let part = match name {
                    "clr_runtime_major" => 0,
                    "clr_runtime_minor" => 1,
                    "clr_metadata_rva" => 2,
                    "clr_metadata_size" => 3,
                    "clr_flags" => 4,
                    _ => 5,
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_clr_field_u64\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
                return Ok(Scalar::UInt);
            }
            (
                "debug_data" | "debug_size" | "debug_timestamp" | "debug_kind" | "debug_type"
                | "debug_pdb_path" | "debug_pdb_guid" | "debug_pdb_age",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                if name == "debug_data" {
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_debug_data", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                    return self.formats_range_result();
                }
                let ready = self.label();
                if matches!(name, "debug_type" | "debug_pdb_path" | "debug_pdb_guid") {
                    let part = match name {
                        "debug_type" => 0,
                        "debug_pdb_path" => 1,
                        _ => 2,
                    };
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_debug_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                    return Ok(Scalar::Str);
                }
                let part = match name {
                    "debug_kind" => 0,
                    "debug_timestamp" => 1,
                    "debug_size" => 2,
                    _ => 3,
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_debug_number\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Int);
            }
            (
                "certificate_data"
                | "certificate_offset"
                | "certificate_size"
                | "certificate_revision"
                | "certificate_type",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                if name == "certificate_data" {
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_certificate_data", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                    return self.formats_range_result();
                }
                let part = match name {
                    "certificate_offset" => 0,
                    "certificate_size" => 1,
                    "certificate_revision" => 2,
                    _ => 3,
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_certificate_number\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Int);
            }
            ("export_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.export_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_export_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("export_view", [report, index, count]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.export_view expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.export_view index must be i64".into());
                }
                let index_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", index_slot * 8).unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("formats.export_view length must be i64".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_export_view", self.arg0(), report_slot * 8, self.arg1(), index_slot * 8, self.arg2()).unwrap();
                return self.formats_range_result();
            }
            (
                "export_name" | "export_ordinal" | "export_address" | "export_target"
                | "export_kind" | "export_summary",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let ready = self.label();
                if matches!(name, "export_ordinal" | "export_address") {
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {}\n    call gak_native_formats_export_number\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2(), if name == "export_address" { 1 } else { 0 }).unwrap();
                    return Ok(Scalar::Int);
                }
                let part = match name {
                    "export_name" => 0,
                    "export_target" => 1,
                    "export_kind" => 2,
                    _ => 3,
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_export_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Str);
            }
            ("import_count" | "delay_import_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    mov {}, {}\n    call gak_native_formats_import_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1(), if name.starts_with("delay_") { 1 } else { 0 }).unwrap();
                return Ok(Scalar::Int);
            }
            ("import_fingerprint" | "dependency_fingerprint", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                self.uses_import_fingerprint = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_{name}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Str);
            }
            ("import_iat_rva" | "delay_import_iat_rva", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {}\n    call gak_native_formats_import_iat_rva\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2(), if name.starts_with("delay_") { 1 } else { 0 }).unwrap();
                return Ok(Scalar::UInt);
            }
            (
                "import_library"
                | "import_symbol"
                | "import_kind"
                | "import_summary"
                | "delay_import_library"
                | "delay_import_symbol"
                | "delay_import_kind"
                | "delay_import_summary",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                let part = if name.ends_with("_library") {
                    0
                } else if name.ends_with("_symbol") {
                    1
                } else if name.ends_with("_kind") {
                    2
                } else {
                    3
                };
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {}\n    mov {}, {part}\n    call gak_native_formats_import_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2(), if name.starts_with("delay_") { 1 } else { 0 }, self.arg3()).unwrap();
                return Ok(Scalar::Str);
            }
            ("dependency_count" | "needed_count" | "delay_dependency_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let ready = self.label();
                let mode = if name == "needed_count" {
                    1
                } else if name == "delay_dependency_count" {
                    2
                } else {
                    0
                };
                writeln!(self.code, "    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_dependency_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
                return Ok(Scalar::Int);
            }
            ("dependency_name" | "needed_name" | "delay_dependency_name", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let ready = self.label();
                let mode = if name == "needed_name" {
                    1
                } else if name == "delay_dependency_name" {
                    2
                } else {
                    0
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {mode}\n    call gak_native_formats_dependency_name\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Str);
            }
            ("image_base", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.image_base expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_image_base\n    mov r10, rax\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    test rax, rax\n    jz {ready}\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov rax, r10", self.arg0()).unwrap();
                return Ok(Scalar::UInt);
            }
            ("overlay", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.overlay expects Format".into());
                }
                self.uses_formats = true;
                writeln!(
                    self.code,
                    "    mov {}, rax\n    call gak_native_formats_overlay",
                    self.arg0()
                )
                .unwrap();
                return self.formats_range_result();
            }
            ("entry_view", [report, count]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.entry_view expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("formats.entry_view length must be i64".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_entry_view", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return self.formats_range_result();
            }
            ("resource_directory_view", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.resource_directory_view expects Format".into());
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_resource_directory_view", self.arg0()).unwrap();
                return self.formats_range_result();
            }
            ("resource_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.resource_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_resource_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("note_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.note_count expects Format".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call gak_native_formats_note_count\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(Scalar::Int);
            }
            ("core_file_count" | "core_file_page_size_u64" | "core_auxv_count" | "core_thread_count", [report]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                self.uses_formats = true;
                let helper = match name {
                    "core_file_count" => "gak_native_formats_core_file_count",
                    "core_auxv_count" => "gak_native_formats_core_auxv_count",
                    "core_thread_count" => "gak_native_formats_core_thread_count",
                    _ => "gak_native_formats_core_file_page_size",
                };
                let ready = self.label();
                writeln!(self.code, "    mov {}, rax\n    call {helper}\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
                return Ok(if matches!(name, "core_file_count" | "core_auxv_count" | "core_thread_count") { Scalar::Int } else { Scalar::UInt });
            }
            ("core_thread_pid" | "core_thread_signal", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let part = if name == "core_thread_pid" { 0 } else { 1 };
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call gak_native_formats_core_thread_number\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                return Ok(Scalar::Int);
            }
            ("core_thread_register_u64", [report, index, register]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.core_thread_register_u64 expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("formats.core_thread_register_u64 index must be i64".into());
                }
                let index_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", index_slot * 8).unwrap();
                if self.expr(register, scope)? != Scalar::Str {
                    return Err("formats.core_thread_register_u64 register must be str".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_core_thread_register\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1(), index_slot * 8, self.arg2()).unwrap();
                return Ok(Scalar::UInt);
            }
            ("core_auxv_tag_u64" | "core_auxv_value_u64" | "core_auxv_find_u64", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                let lookup = name == "core_auxv_find_u64";
                if self.expr(index, scope)? != if lookup { Scalar::UInt } else { Scalar::Int } {
                    return Err(format!("formats.{name} index or tag has the wrong type"));
                }
                self.uses_formats = true;
                let helper = if lookup { "gak_native_formats_core_auxv_find" } else { "gak_native_formats_core_auxv_number" };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                if !lookup {
                    writeln!(self.code, "    mov {}, {}", self.arg2(), if name == "core_auxv_tag_u64" { 0 } else { 1 }).unwrap();
                }
                let ready = self.label();
                writeln!(self.code, "    call {helper}\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(Scalar::UInt);
            }
            ("core_file_index_at_address", [report, address]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err("formats.core_file_index_at_address expects Format".into());
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(address, scope)? != Scalar::UInt {
                    return Err("formats.core_file_index_at_address address must be u64".into());
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_core_file_index_at_address\n    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(Scalar::Int);
            }
            ("core_file_start_u64" | "core_file_end_u64" | "core_file_offset_u64" | "core_file_path", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let helper = if name == "core_file_path" {
                    "gak_native_formats_core_file_path"
                } else {
                    "gak_native_formats_core_file_number"
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                if name != "core_file_path" {
                    let part = match name {
                        "core_file_start_u64" => 0,
                        "core_file_end_u64" => 1,
                        _ => 2,
                    };
                    writeln!(self.code, "    mov {}, {part}", self.arg2()).unwrap();
                }
                writeln!(self.code, "    call {helper}").unwrap();
                let ready = self.label();
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if name == "core_file_path" { Scalar::Str } else { Scalar::UInt });
            }
            ("note_name" | "note_type_u64" | "note_offset_u64" | "note_size" | "note_data", [report, index]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let helper = match name {
                    "note_name" => "gak_native_formats_note_name",
                    "note_data" => "gak_native_formats_note_data",
                    _ => "gak_native_formats_note_number",
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                if !matches!(name, "note_name" | "note_data") {
                    let part = match name {
                        "note_type_u64" => 0,
                        "note_offset_u64" => 1,
                        _ => 2,
                    };
                    writeln!(self.code, "    mov {}, {part}", self.arg2()).unwrap();
                }
                writeln!(self.code, "    call {helper}").unwrap();
                if name == "note_data" {
                    return self.formats_range_result();
                }
                let ready = self.label();
                if name == "note_name" {
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if name == "note_size" { Scalar::Int } else { Scalar::UInt });
            }
            ("resource_index", [report, kind, resource_name, language]) => {
                let mut slots = [0_usize; 4];
                for (position, (argument, expected)) in [
                    (report, Scalar::Format),
                    (kind, Scalar::Str),
                    (resource_name, Scalar::Str),
                    (language, Scalar::Str),
                ]
                .into_iter()
                .enumerate()
                {
                    if self.expr_expected(argument, scope, Some(expected))? != expected {
                        return Err(format!("formats.resource_index argument {} has the wrong type", position + 1));
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots[position] = slot;
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_resource_index\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8, self.arg3(), slots[3] * 8).unwrap();
                return Ok(Scalar::Int);
            }
            (
                "resource_type" | "resource_name" | "resource_language" | "resource_rva"
                | "resource_size" | "resource_codepage" | "resource_data",
                [report, index],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} index must be i64"));
                }
                self.uses_formats = true;
                let helper = if name == "resource_data" {
                    "gak_native_formats_resource_data"
                } else if matches!(name, "resource_type" | "resource_name" | "resource_language") {
                    "gak_native_formats_resource_text"
                } else {
                    "gak_native_formats_resource_number"
                };
                let part = match name {
                    "resource_type" | "resource_rva" => 0,
                    "resource_name" | "resource_size" => 1,
                    _ => 2,
                };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {part}\n    call {helper}", self.arg0(), report_slot * 8, self.arg1(), self.arg2()).unwrap();
                if name == "resource_data" {
                    return self.formats_range_result();
                }
                let ready = self.label();
                if matches!(name, "resource_type" | "resource_name" | "resource_language") {
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                    return Ok(Scalar::Str);
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_formats_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                return Ok(if name == "resource_size" { Scalar::Int } else { Scalar::UInt });
            }
            ("rva" | "va" | "va_u64" | "pe_va", [report, address, count]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(address, scope)?
                    != if matches!(name, "va_u64" | "pe_va") {
                        Scalar::UInt
                    } else {
                        Scalar::Int
                    }
                {
                    return Err(format!("formats.{name} address has the wrong integer type"));
                }
                let address_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    address_slot * 8
                )
                .unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} length must be i64"));
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_{name}", self.arg0(), report_slot * 8, self.arg1(), address_slot * 8, self.arg2()).unwrap();
                return self.formats_range_result();
            }
            ("pe_va_at" | "elf_va_at", [report, load_base, address, count]) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(load_base, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} load base or bias must be u64"));
                }
                let base_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", base_slot * 8).unwrap();
                if self.expr(address, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} address must be u64"));
                }
                let address_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    address_slot * 8
                )
                .unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err(format!("formats.{name} length must be i64"));
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_{name}", self.arg0(), report_slot * 8, self.arg1(), base_slot * 8, self.arg2(), address_slot * 8, self.arg3()).unwrap();
                return self.formats_range_result();
            }
            (
                "rva_offset" | "va_offset" | "offset_rva" | "offset_va" | "va_offset_u64"
                | "offset_va_u64" | "pe_va_offset" | "offset_pe_va",
                [report, address],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(address, scope)?
                    != if matches!(name, "va_offset_u64" | "pe_va_offset") {
                        Scalar::UInt
                    } else {
                        Scalar::Int
                    }
                {
                    return Err(format!("formats.{name} address has the wrong integer type"));
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_{name}\n    mov r10, rax\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    test rax, rax\n    jz {ready}\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov rax, r10", self.arg0(), report_slot * 8, self.arg1()).unwrap();
                return Ok(if matches!(name, "offset_va_u64" | "offset_pe_va") {
                    Scalar::UInt
                } else {
                    Scalar::Int
                });
            }
            (
                "pe_va_offset_at" | "offset_pe_va_at" | "elf_va_offset_at" | "offset_elf_va_at",
                [report, load_base, address],
            ) => {
                if self.expr(report, scope)? != Scalar::Format {
                    return Err(format!("formats.{name} expects Format"));
                }
                let report_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    report_slot * 8
                )
                .unwrap();
                if self.expr(load_base, scope)? != Scalar::UInt {
                    return Err(format!("formats.{name} load base must be u64"));
                }
                let base_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", base_slot * 8).unwrap();
                let expected = if matches!(name, "pe_va_offset_at" | "elf_va_offset_at") {
                    Scalar::UInt
                } else {
                    Scalar::Int
                };
                if self.expr(address, scope)? != expected {
                    return Err(format!("formats.{name} address has the wrong integer type"));
                }
                self.uses_formats = true;
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_{name}\n    mov r10, rax\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    test rax, rax\n    jz {ready}\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov rax, r10", self.arg0(), report_slot * 8, self.arg1(), base_slot * 8, self.arg2()).unwrap();
                return Ok(if matches!(name, "offset_pe_va_at" | "offset_elf_va_at") {
                    Scalar::UInt
                } else {
                    Scalar::Int
                });
            }
            _ => {}
        }
        if let ("section" | "section_at_offset" | "section_at_address", [report, index]) =
            (name, args)
        {
            if self.expr(report, scope)? != Scalar::Format {
                return Err(format!("formats.{name} expects Format"));
            }
            let report_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                report_slot * 8
            )
            .unwrap();
            let expected = if name == "section_at_address" {
                Scalar::UInt
            } else {
                Scalar::Int
            };
            if self.expr(index, scope)? != expected {
                return Err(format!("formats.{name} address has the wrong integer type"));
            }
            self.uses_formats = true;
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_{name}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
            return Ok(Scalar::Section);
        }
        if let [section] = args {
            let (result, helper) = match name {
                "name" => (Scalar::Str, "gak_native_formats_section_name"),
                "address" => (Scalar::Str, "gak_native_formats_section_address"),
                "address_u64" => (Scalar::UInt, "gak_native_formats_section_address_u64"),
                "flags" => (Scalar::Str, "gak_native_formats_section_flags"),
                "flags_u64" => (Scalar::UInt, "gak_native_formats_section_flags_u64"),
                "offset" => (Scalar::Int, "gak_native_formats_section_offset"),
                "size" => (Scalar::Int, "gak_native_formats_section_size"),
                "virtual_size" => (Scalar::Int, "gak_native_formats_section_virtual_size"),
                "writable" => (Scalar::Bool, "gak_native_formats_section_writable"),
                "executable" => (Scalar::Bool, "gak_native_formats_section_executable"),
                "data" => (Scalar::Source, "gak_native_formats_section_data"),
                _ => (Scalar::Section, ""),
            };
            if !helper.is_empty() {
                if self.expr(section, scope)? != Scalar::Section {
                    return Err(format!("formats.{name} expects Section"));
                }
                self.uses_formats = true;
                writeln!(self.code, "    mov {}, rax\n    call {helper}", self.arg0()).unwrap();
                if matches!(name, "name" | "address" | "flags" | "data") {
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                }
                if name == "data" {
                    self.code.push_str("    mov r9, rax\n    mov rdx, QWORD PTR [r9]\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    mov r10, QWORD PTR [r9+16]\n    add r10, QWORD PTR [rdx+16]\n    mov r11, r10\n    add r11, QWORD PTR [r9+24]\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source\n");
                }
                if matches!(name, "offset" | "size" | "virtual_size") {
                    let message = self.literal(match name {
                        "offset" => "section offset outside i64 range",
                        "size" => "section size outside i64 range",
                        _ => "virtual section size outside i64 range",
                    })?;
                    let ready = self.label();
                    writeln!(self.code, "    test rax, rax\n    jns {ready}\n    lea rax, [rip+{message}]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
                }
                return Ok(result);
            }
        }
        if let ("field", [report, field]) = (name, args) {
            if self.expr(report, scope)? != Scalar::Format {
                return Err("formats.field expects Format".into());
            }
            let report_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                report_slot * 8
            )
            .unwrap();
            if self.expr(field, scope)? != Scalar::Str {
                return Err("formats.field name must be str".into());
            }
            self.uses_formats = true;
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_field\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov r9, rax\n    mov rax, QWORD PTR [r9]\n    mov rdx, QWORD PTR [r9+8]\n    mov r10, QWORD PTR [r9+16]\n    mov r8, QWORD PTR [r9+24]\n    mov r11, QWORD PTR [r9+32]\n    call gak_alloc_observation", self.arg0(), report_slot * 8, self.arg1()).unwrap();
            return Ok(Scalar::Observation);
        }
        if let ("signal", [report, signal]) = (name, args) {
            if self.expr(report, scope)? != Scalar::Format {
                return Err("formats.signal expects Format".into());
            }
            let report_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                report_slot * 8
            )
            .unwrap();
            if self.expr(signal, scope)? != Scalar::Str {
                return Err("formats.signal name must be str".into());
            }
            self.uses_formats = true;
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_formats_signal\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), report_slot * 8, self.arg1()).unwrap();
            return Ok(Scalar::Str);
        }
        let (argument, result, helper) = match (name, args) {
            ("probe", [source]) => (source, Scalar::Format, "gak_native_formats_probe"),
            ("kind", [report]) => (report, Scalar::Str, "gak_native_formats_kind"),
            ("bits", [report]) => (report, Scalar::Int, "gak_native_formats_bits"),
            ("endian", [report]) => (report, Scalar::Str, "gak_native_formats_endian"),
            ("arch", [report]) => (report, Scalar::Str, "gak_native_formats_arch"),
            ("build_id", [report]) => (report, Scalar::Str, "gak_native_formats_build_id"),
            ("count", [report]) => (report, Scalar::Int, "gak_native_formats_count"),
            _ => return Err(format!("native formats.{name} is not yet supported")),
        };
        let expected = if name == "probe" {
            Scalar::Source
        } else {
            Scalar::Format
        };
        if self.expr_expected(argument, scope, Some(expected))? != expected {
            return Err(format!(
                "formats.{name} expects {}",
                if name == "probe" { "Source" } else { "Format" }
            ));
        }
        self.uses_formats = true;
        writeln!(self.code, "    mov {}, rax\n    call {helper}", self.arg0()).unwrap();
        if matches!(name, "probe" | "build_id") {
            let ready = self.label();
            writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
        }
        Ok(result)
    }

    fn formats_range_result(&mut self) -> Result<Scalar, String> {
        let ready = self.label();
        let range_slot = self.reserve_slot()?;
        writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax\n    mov r9, rax\n    mov rdx, QWORD PTR [r9]\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    mov r10, QWORD PTR [r9+8]\n    add r10, QWORD PTR [rdx+16]\n    mov r11, QWORD PTR [r9+16]\n    add r11, QWORD PTR [rdx+16]\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source\n    mov r9, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r9+24]\n    mov QWORD PTR [rax+96], r10\n    mov r10, QWORD PTR [r9+32]\n    mov QWORD PTR [rax+104], r10", range_slot * 8, range_slot * 8).unwrap();
        Ok(Scalar::Source)
    }

    fn audit_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if matches!(name, "passed" | "failed") {
            let [finding] = args else {
                return Err(format!("audit.{name} expects Finding"));
            };
            if self.expr(finding, scope)? != Scalar::Finding {
                return Err(format!("audit.{name} expects Finding"));
            }
            self.code
                .push_str("    mov rax, QWORD PTR [rax+32]\n    shr rax, 2\n    and rax, 1\n");
            if name == "failed" {
                self.code.push_str("    xor rax, 1\n");
            }
            return Ok(Scalar::Bool);
        }
        if let ("hunt", [source, pattern, rule]) = (name, args) {
            let hunt = self.emit_hunt(source, pattern, Some(rule), Some(4096), scope)?;
            let digest_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_hunt_digest\n    mov QWORD PTR [rbp-{}], rax", hunt.needle * 8, hunt.mask * 8, hunt.kind * 8, digest_slot * 8).unwrap();
            let flags_slot = self.reserve_slot()?;
            let no_match = self.label();
            let flags_ready = self.label();
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], 0\n    je {no_match}\n    mov QWORD PTR [rbp-{}], 12\n    jmp {flags_ready}\n{no_match}:\n    mov QWORD PTR [rbp-{}], 8\n{flags_ready}:", hunt.offsets * 8, flags_slot * 8, flags_slot * 8).unwrap();
            self.code.push_str("    mov r10, QWORD PTR [rip+gak_finding_bytes]\n    add r10, 56\n    jc gak_finding_limit\n    cmp r10, 67108864\n    ja gak_finding_limit\n    mov QWORD PTR [rip+gak_finding_bytes], r10\n");
            writeln!(
                self.code,
                "    mov {}, 56\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure",
                self.arg0()
            )
            .unwrap();
            for (offset, slot) in [
                (0, hunt.source),
                (8, hunt.rule.expect("hunt rule slot")),
                (24, digest_slot),
                (32, flags_slot),
                (40, hunt.offsets),
                (48, hunt.kind),
            ] {
                writeln!(
                    self.code,
                    "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+{offset}], r10",
                    slot * 8
                )
                .unwrap();
            }
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10]\n    mov QWORD PTR [rax+16], r10", hunt.needle * 8).unwrap();
            return Ok(Scalar::Finding);
        }
        if let ("signal", [report, signal, expected, rule]) = (name, args) {
            if self.expr(report, scope)? != Scalar::Format {
                return Err("audit.signal expects Format".into());
            }
            let report_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                report_slot * 8
            )
            .unwrap();
            if self.expr(signal, scope)? != Scalar::Str {
                return Err("audit.signal name must be str".into());
            }
            let signal_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                signal_slot * 8
            )
            .unwrap();
            if self.expr(expected, scope)? != Scalar::Str {
                return Err("audit.signal expectation must be str".into());
            }
            let expected_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                expected_slot * 8
            )
            .unwrap();
            let present = self.literal("present")?;
            let absent = self.literal("absent")?;
            let valid = self.label();
            writeln!(self.code, "    mov {}, rax\n    lea {}, [rip+{present}]\n    call gak_str_eq\n    test eax, eax\n    jnz {valid}\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{absent}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_audit_signal_expectation\n{valid}:", self.arg0(), self.arg1(), self.arg0(), expected_slot * 8, self.arg1()).unwrap();
            if self.expr(rule, scope)? != Scalar::Str {
                return Err("audit.signal rule must be str".into());
            }
            let rule_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    call gak_validate_rule\n    test eax, eax\n    jz gak_audit_rule", rule_slot * 8).unwrap();
            self.uses_formats = true;
            let actual_slot = self.reserve_slot()?;
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_signal\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax", self.arg0(), report_slot * 8, self.arg1(), signal_slot * 8, actual_slot * 8).unwrap();
            let flags_slot = self.reserve_slot()?;
            let unequal = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_str_eq\n    test eax, eax\n    jz {unequal}\n    mov QWORD PTR [rbp-{}], 20\n    jmp {unequal}_done\n{unequal}:\n    mov QWORD PTR [rbp-{}], 16\n{unequal}_done:", self.arg0(), actual_slot * 8, self.arg1(), expected_slot * 8, flags_slot * 8, flags_slot * 8).unwrap();
            let field_slot = self.reserve_slot()?;
            let field_ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_formats_signal_field\n    test rax, rax\n    jnz {field_ready}\n    mov r10, QWORD PTR [rip+gak_formats_error]\n    test r10, r10\n    jz {field_ready}\n    mov rax, r10\n    jmp gak_analyze_error_dynamic\n{field_ready}:\n    mov QWORD PTR [rbp-{}], rax", self.arg0(), report_slot * 8, self.arg1(), signal_slot * 8, field_slot * 8).unwrap();
            self.code.push_str("    mov r10, QWORD PTR [rip+gak_finding_bytes]\n    add r10, 56\n    jc gak_finding_limit\n    cmp r10, 67108864\n    ja gak_finding_limit\n    mov QWORD PTR [rip+gak_finding_bytes], r10\n");
            writeln!(
                self.code,
                "    mov {}, 56\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure",
                self.arg0()
            )
            .unwrap();
            for (offset, slot) in [
                (8, rule_slot),
                (16, signal_slot),
                (24, expected_slot),
                (32, flags_slot),
                (40, actual_slot),
                (48, field_slot),
            ] {
                writeln!(
                    self.code,
                    "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+{offset}], r10",
                    slot * 8
                )
                .unwrap();
            }
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10]\n    mov QWORD PTR [rax], r10", report_slot * 8).unwrap();
            return Ok(Scalar::Finding);
        }
        let (observation, min, max, rule) = match (name, args) {
            ("bound", [observation, min, max, rule]) => (observation, min, Some(max), rule),
            ("expect", [observation, expected, rule]) => (observation, expected, None, rule),
            _ => return Err(format!("native audit function {name} is not yet supported")),
        };
        if self.expr(observation, scope)? != Scalar::Observation {
            return Err(format!("audit.{name} expects Observation"));
        }
        let observation_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            observation_slot * 8
        )
        .unwrap();
        if self.expr(min, scope)? != Scalar::Int {
            return Err(format!("audit.{name} expects i64 limit"));
        }
        let min_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", min_slot * 8).unwrap();
        let max_slot = self.reserve_slot()?;
        if let Some(max) = max {
            if self.expr(max, scope)? != Scalar::Int {
                return Err("audit.bound expects i64 maximum".into());
            }
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", max_slot * 8).unwrap();
        } else {
            writeln!(
                self.code,
                "    mov rax, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rbp-{}], rax",
                min_slot * 8,
                max_slot * 8
            )
            .unwrap();
        }
        if self.expr(rule, scope)? != Scalar::Str {
            return Err(format!("audit.{name} expects str rule id"));
        }
        let rule_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax\n    call gak_validate_rule\n    test eax, eax\n    jz gak_audit_rule",
            rule_slot * 8
        )
        .unwrap();

        let actual_slot = self.reserve_slot()?;
        let flags_slot = self.reserve_slot()?;
        let signed = self.label();
        let signed_leb = self.label();
        let value_ready = self.label();
        let sleb = self.literal("sleb128")?;
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+24]\n    cmp BYTE PTR [r11+8], 105\n    je {signed}\n    mov {}, r11\n    lea {}, [rip+{sleb}]\n    call gak_str_eq\n    test eax, eax\n    jnz {signed_leb}\n    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rbp-{}], {}\n    mov rax, QWORD PTR [r10+32]\n    jmp {value_ready}\n{signed}:\n    mov QWORD PTR [rbp-{}], {}\n    mov rax, QWORD PTR [r10+32]\n    mov rcx, 64\n    mov r11, QWORD PTR [r10+16]\n    shl r11, 3\n    sub rcx, r11\n    shl rax, cl\n    sar rax, cl\n    jmp {value_ready}\n{signed_leb}:\n    mov QWORD PTR [rbp-{}], {}\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]\n    mov rcx, QWORD PTR [r10+16]\n    cmp rcx, 10\n    je {value_ready}\n    imul ecx, 7\n    mov r11d, 64\n    sub r11d, ecx\n    mov ecx, r11d\n    shl rax, cl\n    sar rax, cl\n{value_ready}:\n    mov QWORD PTR [rbp-{}], rax", observation_slot * 8, self.arg0(), self.arg1(), observation_slot * 8, flags_slot * 8, if max.is_some() { 2 } else { 0 }, flags_slot * 8, if max.is_some() { 3 } else { 1 }, flags_slot * 8, if max.is_some() { 3 } else { 1 }, observation_slot * 8, actual_slot * 8).unwrap();

        let unsigned = self.label();
        let compare = self.label();
        let failed = self.label();
        let complete = self.label();
        writeln!(
            self.code,
            "    test QWORD PTR [rbp-{}], 1\n    jz {unsigned}",
            flags_slot * 8
        )
        .unwrap();
        if max.is_some() {
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp r10, QWORD PTR [rbp-{}]\n    jl gak_audit_range\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [rbp-{}]\n    jl {failed}\n    cmp rax, r10\n    jg {failed}\n    jmp {complete}\n{unsigned}:\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_audit_min_negative\n    mov r11, QWORD PTR [rbp-{}]\n    test r11, r11\n    js gak_audit_max_negative\n    cmp r11, r10\n    jl gak_audit_range\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, r10\n    jb {failed}\n    cmp rax, r11\n    ja {failed}\n    jmp {complete}", max_slot * 8, min_slot * 8, actual_slot * 8, min_slot * 8, min_slot * 8, max_slot * 8, actual_slot * 8).unwrap();
        } else {
            writeln!(self.code, "    jmp {compare}\n{unsigned}:\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_audit_expected_negative\n{compare}:\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [rbp-{}]\n    jne {failed}\n    jmp {complete}", min_slot * 8, actual_slot * 8, min_slot * 8).unwrap();
        }
        writeln!(self.code, "{failed}:\n    jmp {complete}_failed\n{complete}:\n    or QWORD PTR [rbp-{}], 4\n{complete}_failed:", flags_slot * 8).unwrap();
        self.code.push_str("    mov r10, QWORD PTR [rip+gak_finding_bytes]\n    add r10, 48\n    jc gak_finding_limit\n    cmp r10, 67108864\n    ja gak_finding_limit\n    mov QWORD PTR [rip+gak_finding_bytes], r10\n");
        writeln!(
            self.code,
            "    mov {}, 48\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure",
            self.arg0()
        )
        .unwrap();
        for (offset, slot) in [
            (0, observation_slot),
            (8, rule_slot),
            (16, min_slot),
            (24, max_slot),
            (32, flags_slot),
            (40, actual_slot),
        ] {
            writeln!(
                self.code,
                "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+{offset}], r10",
                slot * 8
            )
            .unwrap();
        }
        Ok(Scalar::Finding)
    }

    fn emit_hunt(
        &mut self,
        source: &Expr,
        pattern: &Expr,
        rule: Option<&Expr>,
        max_width: Option<usize>,
        scope: &HashMap<String, Binding>,
    ) -> Result<NativeHunt, String> {
        if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
            return Err("hunt expects Source".into());
        }
        let source_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            source_slot * 8
        )
        .unwrap();
        let pattern_kind = self.expr(pattern, scope)?;
        if !matches!(pattern_kind, Scalar::Bytes | Scalar::Str) {
            return Err("hunt pattern must be bytes or str".into());
        }
        let pattern_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            pattern_slot * 8
        )
        .unwrap();
        let rule_slot = if let Some(rule) = rule {
            if self.expr(rule, scope)? != Scalar::Str {
                return Err("audit.hunt expects str rule id".into());
            }
            let slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    call gak_validate_rule\n    test eax, eax\n    jz gak_audit_rule", slot * 8).unwrap();
            Some(slot)
        } else {
            None
        };
        let kind_slot = self.reserve_slot()?;
        let default_kind = self.literal(if pattern_kind == Scalar::Bytes {
            "bytes"
        } else {
            "text"
        })?;
        writeln!(
            self.code,
            "    lea r10, [rip+{default_kind}]\n    mov QWORD PTR [rbp-{}], r10",
            kind_slot * 8
        )
        .unwrap();
        let raw = self.label();
        let ready = self.label();
        if pattern_kind == Scalar::Str {
            let hex_kind = self.literal("hex")?;
            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [rax], 4\n    jb {raw}\n    cmp DWORD PTR [rax+8], 0x3a786568\n    jne {raw}\n    call gak_parse_hunt_hex\n    test r11d, r11d\n    jz {ready}_hex\n    cmp r11d, 1\n    je gak_hunt_invalid_hex\n    cmp r11d, 2\n    je gak_hunt_hex_limit\n    cmp r11d, 3\n    je gak_hunt_odd_hex\n    jmp gak_hunt_mask_limit\n{ready}_hex:\n    lea r11, [rip+{hex_kind}]\n    mov QWORD PTR [rbp-{}], r11\n    jmp {ready}\n{raw}:", pattern_slot * 8, kind_slot * 8).unwrap();
        }
        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    xor edx, edx\n    xor r10d, r10d\n{ready}:\n    cmp QWORD PTR [rax], 0\n    je gak_hunt_empty", pattern_slot * 8).unwrap();
        if let Some(max_width) = max_width {
            writeln!(
                self.code,
                "    cmp QWORD PTR [rax], {max_width}\n    ja gak_audit_pattern_limit"
            )
            .unwrap();
        }
        let needle_slot = self.reserve_slot()?;
        let mask_slot = self.reserve_slot()?;
        let mode_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], rdx\n    mov QWORD PTR [rbp-{}], r10\n    mov r11, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r11+24]\n    sub rdx, QWORD PTR [r11+16]\n    mov r8, QWORD PTR [r11]\n    mov r10, QWORD PTR [r11+16]\n    lea rax, [r8+r10+8]\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [rbp-{}]\n    call gak_hunt_search\n    cmp rax, -1\n    je gak_hunt_many", needle_slot * 8, mask_slot * 8, mode_slot * 8, source_slot * 8, needle_slot * 8, mask_slot * 8, mode_slot * 8).unwrap();
        let offsets_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            offsets_slot * 8
        )
        .unwrap();
        Ok(NativeHunt {
            source: source_slot,
            needle: needle_slot,
            mask: mask_slot,
            kind: kind_slot,
            offsets: offsets_slot,
            rule: rule_slot,
        })
    }

    fn lab_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if name != "mutate" || !matches!(args.len(), 3 | 5) {
            return Err(format!(
                "unknown native lab function or wrong arguments: {name}"
            ));
        }
        if self.expr_expected(&args[0], scope, Some(Scalar::Source))? != Scalar::Source {
            return Err("lab.mutate expects Source".into());
        }
        let source_slot = self.reserve_slot()?;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-{}], rax",
            source_slot * 8
        )
        .unwrap();
        let offset_slot = self.reserve_slot()?;
        let length_slot = self.reserve_slot()?;
        if args.len() == 5 {
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err("lab.mutate offset must be i64".into());
            }
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                offset_slot * 8
            )
            .unwrap();
            if self.expr(&args[2], scope)? != Scalar::Int {
                return Err("lab.mutate length must be i64".into());
            }
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                length_slot * 8
            )
            .unwrap();
        } else {
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], 0\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]\n    mov QWORD PTR [rbp-{}], rax", offset_slot * 8, source_slot * 8, length_slot * 8).unwrap();
        }
        let mode_index = if args.len() == 5 { 3 } else { 1 };
        if self.expr(&args[mode_index], scope)? != Scalar::Str {
            return Err("lab.mutate strategy must be str".into());
        }
        let mode_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", mode_slot * 8).unwrap();
        if self.expr(&args[mode_index + 1], scope)? != Scalar::Int {
            return Err("lab.mutate count must be i64".into());
        }
        let count_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();

        self.uses_lab = true;
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]", self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), length_slot * 8, self.arg3(), mode_slot * 8).unwrap();
        if self.windows {
            writeln!(self.code, "    sub rsp, 48\n    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rsp+32], r10\n    call gak_native_lab_plan\n    add rsp, 48", count_slot * 8).unwrap();
        } else {
            writeln!(
                self.code,
                "    mov r8, QWORD PTR [rbp-{}]\n    call gak_native_lab_plan",
                count_slot * 8
            )
            .unwrap();
        }
        let planned = self.label();
        writeln!(self.code, "    test rax, rax\n    jnz {planned}\n    mov rax, QWORD PTR [rip+gak_lab_error]\n    jmp gak_analyze_error_dynamic\n{planned}:").unwrap();
        let plan_slot = self.reserve_slot()?;
        let list_slot = self.reserve_slot()?;
        let index_slot = self.reserve_slot()?;
        let case_slot = self.reserve_slot()?;
        let replacement_slot = self.reserve_slot()?;
        let produced_slot = self.reserve_slot()?;
        let label_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov rax, QWORD PTR [rax]\n    call gak_alloc_list\n    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0", plan_slot * 8, list_slot * 8, index_slot * 8).unwrap();
        let loop_start = self.label();
        let loop_done = self.label();
        let splice = self.label();
        let produced = self.label();
        writeln!(self.code, "{loop_start}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    cmp r10, QWORD PTR [r11]\n    jae {loop_done}\n    shl r10, 7\n    lea r11, [r11+r10+8]\n    mov QWORD PTR [rbp-{}], r11\n    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10+32], 64\n    jae gak_source_depth\n    cmp QWORD PTR [r11], 0\n    jne {splice}\n    mov rax, QWORD PTR [r10]\n    mov rdx, r10\n    mov r11, QWORD PTR [r10+24]\n    mov r8, QWORD PTR [rbp-{}]\n    sub r11, QWORD PTR [r8+16]\n    mov r8, QWORD PTR [r10+32]\n    inc r8\n    mov r10, QWORD PTR [r10+16]\n    call gak_alloc_source\n    jmp {produced}\n{splice}:\n    mov rax, 8\n    call gak_alloc_bytes\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+24]\n    mov QWORD PTR [rax], r11\n    mov r11, QWORD PTR [r10+32]\n    mov QWORD PTR [rax+8], r11\n    mov QWORD PTR [rbp-{}], rax", index_slot * 8, plan_slot * 8, case_slot * 8, source_slot * 8, case_slot * 8, case_slot * 8, replacement_slot * 8).unwrap();
        let patch = self.label();
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], 1\n    je {patch}\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r10+8]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10+16]\n    call gak_splice_source\n    jmp {produced}\n{patch}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r10+8]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_patch_source\n{produced}:\n    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+40]\n    call gak_alloc_str\n    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r10+48]\n    mov {}, QWORD PTR [r10+40]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+104], r10\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov QWORD PTR [r10+r11*8+8], rax\n    inc QWORD PTR [rbp-{}]\n    jmp {loop_start}\n{loop_done}:\n    mov {}, QWORD PTR [rbp-{}]\n    call free\n    mov rax, QWORD PTR [rbp-{}]", case_slot * 8, source_slot * 8, replacement_slot * 8, source_slot * 8, replacement_slot * 8, produced_slot * 8, case_slot * 8, label_slot * 8, self.arg0(), case_slot * 8, self.arg1(), self.arg2(), produced_slot * 8, label_slot * 8, list_slot * 8, index_slot * 8, index_slot * 8, self.arg0(), plan_slot * 8, list_slot * 8).unwrap();
        Ok(Scalar::ListSource)
    }

    fn asm_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if matches!(name, "linear" | "reachable_entry" | "function_entry") {
            if args.len() != 2 || self.expr(&args[0], scope)? != Scalar::Format {
                return Err(format!("asm.{name} expects Format and i64 count"));
            }
            self.uses_formats = true;
            let report_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} count must be i64"));
            }
            let count_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
            let mut info_slot = 0;
            for _ in 0..7 {
                info_slot = self.reserve_slot()?;
            }
            let mapped = self.label();
            let decoded = self.label();
            let helper = match name {
                "linear" => "gak_native_asm_linear_entry",
                "function_entry" => "gak_native_asm_function_entry",
                _ => "gak_native_asm_reachable_entry",
            };
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rbp-{}]\n    call gak_native_formats_x86_entry_region_info\n    test eax, eax\n    jnz {mapped}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{mapped}:\n    lea {}, [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call {helper}\n    test rax, rax\n    jnz {decoded}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{decoded}:", self.arg0(), report_slot * 8, self.arg1(), info_slot * 8, self.arg0(), info_slot * 8, self.arg1(), count_slot * 8).unwrap();
            if name == "linear" {
                let disassembly_slot = self.reserve_slot()?;
                let end_slot = self.reserve_slot()?;
                let end_ready = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    call gak_native_asm_linear_end\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {end_ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{end_ready}:\n    mov QWORD PTR [rbp-{}], rax", disassembly_slot * 8, self.arg0(), end_slot * 8).unwrap();
                writeln!(self.code, "    mov rdx, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    mov r10, QWORD PTR [rbp-{}+8]\n    add r10, QWORD PTR [rdx+16]\n    mov r11, QWORD PTR [rbp-{}]\n    add r11, QWORD PTR [rdx+16]\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source\n    mov r10, QWORD PTR [rbp-{}+40]\n    mov QWORD PTR [rax+96], r10\n    mov r10, QWORD PTR [rbp-{}+32]\n    mov QWORD PTR [rax+104], r10\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+88]\n    mov QWORD PTR [rax+88], r10\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_set_display_source\n    mov rax, QWORD PTR [rbp-{}]", info_slot * 8, info_slot * 8, end_slot * 8, info_slot * 8, info_slot * 8, info_slot * 8, self.arg0(), disassembly_slot * 8, self.arg1(), disassembly_slot * 8).unwrap();
            }
            return Ok(Scalar::Disassembly);
        }
        if name == "entry" {
            if args.len() != 1 || self.expr(&args[0], scope)? != Scalar::Format {
                return Err("asm.entry expects Format".into());
            }
            self.uses_formats = true;
            let report_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", report_slot * 8).unwrap();
            let mut info_slot = 0;
            for _ in 0..7 {
                info_slot = self.reserve_slot()?;
            }
            let mapped = self.label();
            let decoded = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rbp-{}]\n    call gak_native_formats_x86_entry_info\n    test eax, eax\n    jnz {mapped}\n    mov rax, QWORD PTR [rip+gak_formats_error]\n    jmp gak_analyze_error_dynamic\n{mapped}:\n    lea {}, [rbp-{}]\n    call gak_native_asm_entry\n    test rax, rax\n    jnz {decoded}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{decoded}:", self.arg0(), report_slot * 8, self.arg1(), info_slot * 8, self.arg0(), info_slot * 8).unwrap();
            return Ok(Scalar::Instruction);
        }
        if matches!(name, "source" | "bytes") {
            if args.len() != 1 || self.expr(&args[0], scope)? != Scalar::Instruction {
                return Err(format!("asm.{name} expects Instruction"));
            }
            let instruction_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", instruction_slot * 8).unwrap();
            let source_slot = self.reserve_slot()?;
            let size_slot = self.reserve_slot()?;
            let ready = self.label();
            writeln!(self.code, "    mov {}, rax\n    call gak_native_asm_parent_source\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:\n    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, 1\n    call gak_native_asm_number", self.arg0(), source_slot * 8, self.arg0(), instruction_slot * 8, self.arg1()).unwrap();
            let size_ready = self.label();
            writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {size_ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{size_ready}:\n    mov QWORD PTR [rbp-{}], rax", size_slot * 8).unwrap();
            if name == "source" {
                self.build_instruction_source_view(instruction_slot, source_slot, size_slot)?;
                return Ok(Scalar::Source);
            }
            writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r11+16]\n    mov r10, QWORD PTR [rbp-{}]\n    add rdx, QWORD PTR [r10+16]\n    mov rax, QWORD PTR [r10]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_bytes_extract", instruction_slot * 8, source_slot * 8, size_slot * 8).unwrap();
            return Ok(Scalar::Bytes);
        }
        if name == "ret_gadget_starts" && args.len() == 3 {
            if self.expr_expected(&args[0], scope, Some(Scalar::Source))? != Scalar::Source {
                return Err("asm.ret_gadget_starts expects Source".into());
            }
            let source_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err("asm.ret_gadget_starts bitness must be i64".into());
            }
            let bitness_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", bitness_slot * 8).unwrap();
            if self.expr(&args[2], scope)? != Scalar::Int {
                return Err("asm.ret_gadget_starts count must be i64".into());
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_ret_gadget_starts\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), source_slot * 8, self.arg1(), bitness_slot * 8, self.arg2()).unwrap();
            return Ok(Scalar::Offsets);
        }
        if matches!(name, "reachable" | "function_reachable" | "linear_source") && args.len() == 5 {
            if self.expr_expected(&args[0], scope, Some(Scalar::Source))? != Scalar::Source {
                return Err(format!("asm.{name} expects Source"));
            }
            let source_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} offset must be i64"));
            }
            let offset_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", offset_slot * 8).unwrap();
            if self.expr(&args[2], scope)? != Scalar::UInt {
                return Err(format!("asm.{name} base address must be u64"));
            }
            let base_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", base_slot * 8).unwrap();
            if self.expr(&args[3], scope)? != Scalar::Int {
                return Err(format!("asm.{name} bitness must be i64"));
            }
            let bitness_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", bitness_slot * 8).unwrap();
            if self.expr(&args[4], scope)? != Scalar::Int {
                return Err(format!("asm.{name} count must be i64"));
            }
            let count_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
            let helper = match name {
                "function_reachable" => "gak_native_asm_function_reachable",
                "linear_source" => "gak_native_asm_linear_source",
                _ => "gak_native_asm_reachable",
            };
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]", self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), base_slot * 8, self.arg3(), bitness_slot * 8).unwrap();
            if self.windows {
                writeln!(self.code, "    sub rsp, 48\n    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rsp+32], r10\n    call {helper}\n    add rsp, 48", count_slot * 8).unwrap();
            } else {
                writeln!(self.code, "    mov r8, QWORD PTR [rbp-{}]\n    call {helper}", count_slot * 8).unwrap();
            }
            let ready = self.label();
            writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
            return Ok(Scalar::Disassembly);
        }
        if name == "at" && args.len() == 2 {
            if self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err("asm.at expects Disassembly".into());
            }
            let lines_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", lines_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err("asm.at index must be i64".into());
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_at\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), lines_slot * 8, self.arg1()).unwrap();
            return Ok(Scalar::Instruction);
        }
        if name == "block_instruction" && args.len() == 3 {
            if self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err("asm.block_instruction expects Disassembly".into());
            }
            let lines_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", lines_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err("asm.block_instruction block index must be i64".into());
            }
            let block_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", block_slot * 8).unwrap();
            if self.expr(&args[2], scope)? != Scalar::Int {
                return Err("asm.block_instruction instruction index must be i64".into());
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_block_instruction\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), lines_slot * 8, self.arg1(), block_slot * 8, self.arg2()).unwrap();
            return Ok(Scalar::Instruction);
        }
        if matches!(name, "register_reads" | "register_writes" | "flags_read" | "flags_modified") {
            if args.len() != 1 || self.expr(&args[0], scope)? != Scalar::Instruction {
                return Err(format!("asm.{name} expects Instruction"));
            }
            let field = match name {
                "register_reads" => 1,
                "register_writes" => 2,
                "flags_read" => 3,
                _ => 4,
            };
            let ready = self.label();
            writeln!(self.code, "    mov {}, rax\n    mov {}, {field}\n    call gak_native_asm_names\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), self.arg1()).unwrap();
            return Ok(Scalar::ListStr);
        }
        if name == "successors" && args.len() == 1 {
            if self.expr(&args[0], scope)? != Scalar::Instruction {
                return Err("asm.successors expects Instruction".into());
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, rax\n    call gak_native_asm_instruction_successors\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0()).unwrap();
            return Ok(Scalar::ListUInt);
        }
        if matches!(name, "block_successors" | "block_predecessors" | "block_scc") && args.len() == 2 {
            if self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err(format!("asm.{name} expects Disassembly"));
            }
            let lines_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", lines_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} index must be i64"));
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_{name}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), lines_slot * 8, self.arg1()).unwrap();
            return Ok(Scalar::ListUInt);
        }
        if matches!(name, "block_path" | "block_dominators") && args.len() == 3 {
            if self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err(format!("asm.{name} expects Disassembly"));
            }
            let disassembly = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", disassembly * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} first index must be i64"));
            }
            let from = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", from * 8).unwrap();
            if self.expr(&args[2], scope)? != Scalar::Int {
                return Err(format!("asm.{name} second index must be i64"));
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_{name}\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), disassembly * 8, self.arg1(), from * 8, self.arg2()).unwrap();
            return Ok(Scalar::ListUInt);
        }
        if name == "block_natural_loop" && args.len() == 4 {
            if self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err("asm.block_natural_loop expects Disassembly".into());
            }
            let disassembly = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", disassembly * 8).unwrap();
            let mut indices = Vec::with_capacity(2);
            for (argument, label) in [(1, "entry"), (2, "header")] {
                if self.expr(&args[argument], scope)? != Scalar::Int {
                    return Err(format!("asm.block_natural_loop {label} index must be i64"));
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                indices.push(slot);
            }
            if self.expr(&args[3], scope)? != Scalar::Int {
                return Err("asm.block_natural_loop latch index must be i64".into());
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_block_natural_loop\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), disassembly * 8, self.arg1(), indices[0] * 8, self.arg2(), indices[1] * 8, self.arg3()).unwrap();
            return Ok(Scalar::ListUInt);
        }
        if matches!(name, "call_targets" | "data_refs" | "xrefs" | "data_xrefs") {
            let expected = if matches!(name, "xrefs" | "data_xrefs") { 2 } else { 1 };
            if args.len() != expected || self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err(format!("asm.{name} expects Disassembly"));
            }
            let lines_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", lines_slot * 8).unwrap();
            if expected == 2 {
                if self.expr(&args[1], scope)? != Scalar::UInt {
                    return Err(format!("asm.{name} target must be u64"));
                }
            } else {
                self.code.push_str("    xor eax, eax\n");
            }
            let kind = match name {
                "call_targets" => 1,
                "data_refs" => 2,
                "xrefs" => 3,
                _ => 4,
            };
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {kind}\n    mov {}, rax\n    call gak_native_asm_references\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), lines_slot * 8, self.arg1(), self.arg2()).unwrap();
            return Ok(Scalar::ListUInt);
        }
        let disassembly_field = match name {
            "count" => Some((1, Scalar::Int, 1)),
            "block_count" => Some((2, Scalar::Int, 1)),
            "overlap_count" => Some((3, Scalar::Int, 1)),
            "overlap_at" => Some((4, Scalar::Bool, 2)),
            "block_start" => Some((5, Scalar::UInt, 2)),
            "block_end" => Some((6, Scalar::UInt, 2)),
            "block_instruction_count" => Some((7, Scalar::Int, 2)),
            "block_unresolved" => Some((8, Scalar::Bool, 2)),
            _ => None,
        };
        if let Some((field, result, arity)) = disassembly_field {
            if args.len() != arity || self.expr(&args[0], scope)? != Scalar::Disassembly {
                return Err(format!("asm.{name} expects Disassembly"));
            }
            let lines_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", lines_slot * 8).unwrap();
            if arity == 2 {
                if self.expr(&args[1], scope)? != Scalar::Int {
                    return Err(format!("asm.{name} index must be i64"));
                }
            } else {
                self.code.push_str("    xor eax, eax\n");
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {field}\n    call gak_native_asm_disassembly_number\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), lines_slot * 8, self.arg1(), self.arg2()).unwrap();
            return Ok(result);
        }
        if matches!(name, "decode" | "decode_u64") && matches!(args.len(), 3 | 4) {
            if name == "decode_u64" && args.len() != 4 {
                return Err("asm.decode_u64 expects four arguments".into());
            }
            if self.expr_expected(&args[0], scope, Some(Scalar::Source))? != Scalar::Source {
                return Err(format!("asm.{name} expects Source"));
            }
            let source_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} offset must be i64"));
            }
            let offset_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", offset_slot * 8).unwrap();
            let ip_slot = if args.len() == 4 {
                let kind = self.expr(&args[2], scope)?;
                if kind != if name == "decode_u64" { Scalar::UInt } else { Scalar::Int } {
                    return Err(format!("asm.{name} address has the wrong type"));
                }
                if kind == Scalar::Int {
                    let valid = self.label();
                    let message = self.literal("instruction address must be nonnegative")?;
                    writeln!(self.code, "    test rax, rax\n    jns {valid}\n    lea rax, [rip+{message}]\n    jmp gak_analyze_error_dynamic\n{valid}:").unwrap();
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                slot
            } else {
                offset_slot
            };
            let bitness_index = args.len() - 1;
            if self.expr(&args[bitness_index], scope)? != Scalar::Int {
                return Err(format!("asm.{name} bitness must be i64"));
            }
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_decode\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), ip_slot * 8, self.arg3()).unwrap();
            return Ok(Scalar::Instruction);
        }
        let operand_field = match name {
            "operand_kind" => Some((1, Scalar::Str)),
            "operand_access" => Some((3, Scalar::Str)),
            "operand_register" => Some((2, Scalar::Str)),
            "operand_immediate_u64" => Some((0, Scalar::UInt)),
            "operand_immediate_i64" => Some((0, Scalar::Int)),
            _ => None,
        };
        if let Some((field, result)) = operand_field {
            if args.len() != 2 || self.expr(&args[0], scope)? != Scalar::Instruction {
                return Err(format!("asm.{name} expects Instruction, i64"));
            }
            let instruction_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", instruction_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} index must be i64"));
            }
            let ready = self.label();
            if result == Scalar::Str {
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {field}\n    call gak_native_asm_operand_text\n    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), instruction_slot * 8, self.arg1(), self.arg2()).unwrap();
            } else {
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_asm_operand_number\n    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:", self.arg0(), instruction_slot * 8, self.arg1()).unwrap();
            }
            return Ok(result);
        }
        let memory_field = match name {
            "memory_access_kind" => Some((1, Scalar::Str)),
            "memory_access_segment" => Some((2, Scalar::Str)),
            "memory_access_base" => Some((3, Scalar::Str)),
            "memory_access_index" => Some((4, Scalar::Str)),
            "memory_access_scale" => Some((1, Scalar::Int)),
            "memory_access_displacement_u64" => Some((2, Scalar::UInt)),
            "memory_access_displacement_i64" => Some((4, Scalar::Int)),
            "memory_access_size" => Some((3, Scalar::Int)),
            _ => None,
        };
        if let Some((field, result)) = memory_field {
            if args.len() != 2 || self.expr(&args[0], scope)? != Scalar::Instruction {
                return Err(format!("asm.{name} expects Instruction, i64"));
            }
            let instruction_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", instruction_slot * 8).unwrap();
            if self.expr(&args[1], scope)? != Scalar::Int {
                return Err(format!("asm.{name} index must be i64"));
            }
            let helper = if result == Scalar::Str {
                "gak_native_asm_memory_text"
            } else {
                "gak_native_asm_memory_number"
            };
            let ready = self.label();
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {field}\n    call {helper}", self.arg0(), instruction_slot * 8, self.arg1(), self.arg2()).unwrap();
            if result == Scalar::Str {
                writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
            } else {
                writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
            }
            return Ok(result);
        }
        let (field, result) = match name {
            "text" => (1, Scalar::Str),
            "mnemonic" => (2, Scalar::Str),
            "flow" => (3, Scalar::Str),
            "address" => (4, Scalar::Str),
            "target" => (5, Scalar::Str),
            "size" => (1, Scalar::Int),
            "offset" => (2, Scalar::Int),
            "next" => (3, Scalar::Int),
            "address_u64" => (4, Scalar::UInt),
            "target_u64" => (5, Scalar::UInt),
            "data_target_u64" => (6, Scalar::UInt),
            "register_usage_complete" => (7, Scalar::Bool),
            "memory_read" => (8, Scalar::Bool),
            "memory_write" => (9, Scalar::Bool),
            "memory_usage_complete" => (10, Scalar::Bool),
            "implicit_stack_delta" => (11, Scalar::Int),
            "memory_access_count" => (12, Scalar::Int),
            "operand_count" => (13, Scalar::Int),
            _ => return Err(format!("unknown native asm function or wrong arguments: {name}")),
        };
        if args.len() != 1 || self.expr(&args[0], scope)? != Scalar::Instruction {
            return Err(format!("asm.{name} expects Instruction"));
        }
        let helper = if result == Scalar::Str {
            "gak_native_asm_text"
        } else {
            "gak_native_asm_number"
        };
        let ready = self.label();
        writeln!(self.code, "    mov {}, rax\n    mov {}, {field}\n    call {helper}", self.arg0(), self.arg1()).unwrap();
        if result == Scalar::Str {
            writeln!(self.code, "    test rax, rax\n    jnz {ready}\n    mov rax, QWORD PTR [rip+gak_asm_error]\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
        } else {
            writeln!(self.code, "    mov r11, QWORD PTR [rip+gak_asm_error]\n    test r11, r11\n    jz {ready}\n    mov rax, r11\n    jmp gak_analyze_error_dynamic\n{ready}:").unwrap();
        }
        Ok(result)
    }

    fn file_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        let ("write" | "write_text", [path, data]) = (name, args) else {
            return Err(format!("unknown native file function or wrong arguments: {name}"));
        };
        if self.expr_expected(path, scope, Some(Scalar::Str))? != Scalar::Str {
            return Err(format!("file.{name} path must be str"));
        }
        let path_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", path_slot * 8).unwrap();
        let value_kind = if name == "write_text" {
            self.expr_expected(data, scope, Some(Scalar::Str))?
        } else {
            self.expr(data, scope)?
        };
        let dynamic_kind_slot = if value_kind == Scalar::PythonDynamic && name == "write" {
            let slot = self.reserve_slot()?;
            let bytes = self.label();
            let source = self.label();
            let ready = self.label();
            self.branch_dynamic_bytes_or_source("file.write", &bytes, &source)?;
            writeln!(self.code, "{bytes}:\n    mov QWORD PTR [rbp-{}], 0\n    jmp {ready}\n{source}:\n    mov QWORD PTR [rbp-{}], 1\n{ready}:", slot * 8, slot * 8).unwrap();
            Some(slot)
        } else {
            None
        };
        let kind = match (name, value_kind) {
            ("write", Scalar::Bytes) => 0,
            ("write", Scalar::Source) => 1,
            ("write", Scalar::PythonDynamic) => 0,
            ("write_text", Scalar::Str) => 2,
            ("write_text", _) => return Err("file.write_text data must be str".into()),
            _ => return Err("file.write data must be bytes or Source".into()),
        };
        let module_dir = self.active_module.parent()
            .and_then(|path| path.to_str())
            .ok_or("native module directory is not UTF-8")?
            .to_owned();
        let base = self.literal(&module_dir)?;
        let ready = self.label();
        let kind_operand = dynamic_kind_slot
            .map(|slot| format!("QWORD PTR [rbp-{}]", slot * 8))
            .unwrap_or_else(|| kind.to_string());
        writeln!(self.code,
            "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    mov {}, {kind_operand}\n    lea {}, [rip+{base}]\n    call gak_native_write_file\n    cmp rax, -1\n    jne {ready}\n    mov rax, QWORD PTR [rip+gak_file_error]\n    jmp gak_analyze_error_dynamic\n{ready}:",
            self.arg0(), path_slot * 8, self.arg1(), self.arg2(), self.arg3()
        ).unwrap();
        self.uses_file_read = true;
        Ok(Scalar::Int)
    }

    fn branch_dynamic_bytes_or_source(
        &mut self,
        operation: &str,
        bytes: &str,
        source: &str,
    ) -> Result<(), String> {
        let message = self.literal(&format!("{operation} expects bytes or Source"))?;
        writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    mov rax, QWORD PTR [rax+8]\n    cmp r10, 5\n    je {bytes}\n    cmp r10, 13\n    je {source}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic").unwrap();
        Ok(())
    }

    fn binary_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if matches!(name, "find" | "contains") && matches!(args.len(), 2 | 3) {
            if self.expr_expected(&args[0], scope, Some(Scalar::Source))? != Scalar::Source {
                return Err(format!("binary.{name} expects Source"));
            }
            let source_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                source_slot * 8
            )
            .unwrap();
            if !matches!(self.expr(&args[1], scope)?, Scalar::Str | Scalar::Bytes) {
                return Err(format!("binary.{name} pattern must be str or bytes"));
            }
            let needle_slot = self.reserve_slot()?;
            writeln!(
                self.code,
                "    mov QWORD PTR [rbp-{}], rax",
                needle_slot * 8
            )
            .unwrap();
            if args.len() == 3 {
                if self.expr(&args[2], scope)? != Scalar::Int {
                    return Err(format!("binary.{name} offset must be i64"));
                }
                self.code
                    .push_str("    test rax, rax\n    js gak_binary_offset_negative\n");
            } else {
                self.code.push_str("    xor eax, eax\n");
            }
            self.uses_text = true;
            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_source_find\n    cmp rax, -2\n    je gak_text_search_alloc\n    cmp rax, -3\n    je gak_binary_out_of_bounds", self.arg0(), source_slot * 8, self.arg1(), needle_slot * 8, self.arg2()).unwrap();
            if name == "contains" {
                self.code
                    .push_str("    cmp rax, -1\n    setne al\n    movzx eax, al\n");
                return Ok(Scalar::Bool);
            }
            return Ok(Scalar::Int);
        }
        match (name, args) {
            ("from_hex", _) => self.bytes_call("from_hex", args, scope),
            ("glibc_chunk_offsets", args) if args.len() == 3 || args.len() == 4 => {
                let (source, start, max_chunks) = (&args[0], &args[1], &args[2]);
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.glibc_chunk_offsets expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(start, scope)? != Scalar::Int {
                    return Err("binary.glibc_chunk_offsets start must be i64".into());
                }
                let start_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", start_slot * 8).unwrap();
                if self.expr(max_chunks, scope)? != Scalar::Int {
                    return Err("binary.glibc_chunk_offsets count must be i64".into());
                }
                let count_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
                if args.len() == 4 {
                    if self.expr(&args[3], scope)? != Scalar::Int {
                        return Err("binary.glibc_chunk_offsets bitness must be i64".into());
                    }
                    writeln!(self.code, "    mov {}, rax", self.arg3()).unwrap();
                } else {
                    writeln!(self.code, "    mov {}, 64", self.arg3()).unwrap();
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_glibc_chunk_offsets", self.arg0(), source_slot * 8, self.arg1(), start_slot * 8, self.arg2(), count_slot * 8).unwrap();
                self.process_checked_result();
                self.uses_file_read = true;
                Ok(Scalar::Offsets)
            }
            ("glibc_chunk_size" | "glibc_chunk_flags" | "glibc_chunk_prev_size_u64", [source, offset]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("binary.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err(format!("binary.{name} offset must be i64"));
                }
                writeln!(self.code, "    test rax, rax\n    js gak_binary_offset_negative\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+24]\n    sub r10, QWORD PTR [r11+16]\n    cmp rax, r10\n    ja gak_binary_out_of_bounds\n    sub r10, rax\n    cmp r10, 16\n    jb gak_glibc_chunk_truncated\n    add rax, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea r11, [r11+rax+8]\n    mov rdx, QWORD PTR [r11+8]\n    mov r8, rdx\n    and r8, -8\n    cmp r8, 32\n    jb gak_glibc_chunk_invalid_size\n    test r8, 15\n    jnz gak_glibc_chunk_invalid_size\n    cmp r8, r10\n    ja gak_glibc_chunk_truncated", source_slot * 8).unwrap();
                match name {
                    "glibc_chunk_size" => self.code.push_str("    mov rax, r8\n"),
                    "glibc_chunk_flags" => self.code.push_str("    mov rax, rdx\n    and rax, 7\n"),
                    _ => self.code.push_str("    mov rax, QWORD PTR [r11]\n"),
                }
                Ok(if name == "glibc_chunk_prev_size_u64" { Scalar::UInt } else { Scalar::Int })
            }
            ("analyze", [path, max_bytes]) => {
                if self.expr(path, scope)? != Scalar::Str {
                    return Err("binary.analyze path must be str".into());
                }
                let path_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", path_slot * 8).unwrap();
                if self.expr(max_bytes, scope)? != Scalar::Int {
                    return Err("binary.analyze max_bytes must be i64".into());
                }
                let module_dir = self
                    .active_module
                    .parent()
                    .and_then(|path| path.to_str())
                    .ok_or("native module directory is not UTF-8")?
                    .to_owned();
                let base = self.literal(&module_dir)?;
                writeln!(self.code, "    test rax, rax\n    js gak_analyze_max\n    cmp rax, 536870912\n    ja gak_analyze_max\n    mov {}, rax\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{base}]\n    call gak_native_read_file", self.arg1(), self.arg0(), path_slot * 8, self.arg2()).unwrap();
                self.process_source_result()?;
                self.uses_file_read = true;
                Ok(Scalar::Source)
            }
            ("snapshot", [data]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err("binary.snapshot expects bytes".into());
                }
                self.code.push_str("    xor edx, edx\n    xor r10d, r10d\n    mov r11, QWORD PTR [rax]\n    xor r8d, r8d\n    call gak_alloc_source\n");
                Ok(Scalar::Source)
            }
            ("size", [data]) => {
                match self.expr(data, scope)? {
                    Scalar::Bytes => self.code.push_str("    mov rax, QWORD PTR [rax]\n"),
                    Scalar::Source => self.code.push_str(
                        "    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    mov rax, r10\n",
                    ),
                    Scalar::PythonDynamic => {
                        let source = self.label();
                        let bytes = self.label();
                        let done = self.label();
                        let message = self.literal("binary.size expects bytes or Source")?;
                        writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    mov rax, QWORD PTR [rax+8]\n    cmp r10, 5\n    je {bytes}\n    cmp r10, 13\n    je {source}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{bytes}:\n    mov rax, QWORD PTR [rax]\n    jmp {done}\n{source}:\n    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    mov rax, r10\n{done}:").unwrap();
                    }
                    _ => return Err("binary.size expects bytes or Source".into()),
                }
                Ok(Scalar::Int)
            }
            ("sha256", [data]) => {
                match self.expr(data, scope)? {
                    Scalar::Bytes => self.code.push_str(
                        "    mov rdx, QWORD PTR [rax]\n    lea rax, [rax+8]\n    call gak_sha256\n",
                    ),
                    Scalar::Source => self.source_sha256(),
                    Scalar::PythonDynamic => {
                        let source = self.label();
                        let bytes = self.label();
                        let done = self.label();
                        let message = self.literal("binary.sha256 expects bytes or Source")?;
                        writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    mov rax, QWORD PTR [rax+8]\n    cmp r10, 5\n    je {bytes}\n    cmp r10, 13\n    je {source}\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{bytes}:\n    mov rdx, QWORD PTR [rax]\n    lea rax, [rax+8]\n    call gak_sha256\n    jmp {done}\n{source}:\n    mov rax, QWORD PTR [rax+40]\n{done}:").unwrap();
                    }
                    _ => return Err("binary.sha256 expects bytes or Source".into()),
                }
                Ok(Scalar::Str)
            }
            ("crc32", args) if matches!(args.len(), 1 | 2) => {
                let kind = self.expr(&args[0], scope)?;
                let data_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", data_slot * 8).unwrap();
                if args.len() == 2 {
                    if self.expr(&args[1], scope)? != Scalar::UInt {
                        return Err("binary.crc32 previous value must be u64".into());
                    }
                    self.code.push_str(
                        "    mov r11, rax\n    shr rax, 32\n    jnz gak_crc32_seed_range\n",
                    );
                } else {
                    self.code.push_str("    xor r11d, r11d\n");
                }
                writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", data_slot * 8).unwrap();
                match kind {
                    Scalar::Bytes => self.code.push_str(
                        "    mov rdx, QWORD PTR [rax]\n    lea rax, [rax+8]\n    call gak_crc32\n",
                    ),
                    Scalar::Source => self.code.push_str(
                        "    mov rdx, QWORD PTR [rax+24]\n    sub rdx, QWORD PTR [rax+16]\n    mov r10, QWORD PTR [rax+16]\n    mov rax, QWORD PTR [rax]\n    lea rax, [rax+r10+8]\n    call gak_crc32\n",
                    ),
                    Scalar::PythonDynamic => {
                        let bytes = self.label();
                        let source = self.label();
                        let done = self.label();
                        self.branch_dynamic_bytes_or_source(&format!("binary.{name}"), &bytes, &source)?;
                        writeln!(self.code, "{bytes}:\n    mov rdx, QWORD PTR [rax]\n    lea rax, [rax+8]\n    call gak_crc32\n    jmp {done}\n{source}:\n    mov rdx, QWORD PTR [rax+24]\n    sub rdx, QWORD PTR [rax+16]\n    mov r10, QWORD PTR [rax+16]\n    mov rax, QWORD PTR [rax]\n    lea rax, [rax+r10+8]\n    call gak_crc32\n{done}:").unwrap();
                    }
                    _ => return Err("binary.crc32 expects bytes or Source".into()),
                }
                Ok(Scalar::UInt)
            }
            ("histogram", [data]) => {
                let kind = self.expr(data, scope)?;
                let data_slot = self.reserve_slot()?;
                let list_slot = self.reserve_slot()?;
                let zero = self.label();
                let scan = self.label();
                let done = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov rax, 256\n    call gak_alloc_list\n    mov QWORD PTR [rbp-{}], rax\n    mov rdx, rax\n    xor r10d, r10d\n{zero}:\n    mov QWORD PTR [rdx+r10*8+8], 0\n    inc r10\n    cmp r10, 256\n    jb {zero}", data_slot * 8, list_slot * 8).unwrap();
                match kind {
                    Scalar::Bytes => writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10]\n    lea r10, [r10+8]", data_slot * 8).unwrap(),
                    Scalar::Source => writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+24]\n    sub r11, QWORD PTR [r10+16]\n    mov rax, QWORD PTR [r10]\n    add rax, QWORD PTR [r10+16]\n    lea r10, [rax+8]", data_slot * 8).unwrap(),
                    Scalar::PythonDynamic => {
                        let bytes = self.label();
                        let source = self.label();
                        let ready = self.label();
                        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", data_slot * 8).unwrap();
                        self.branch_dynamic_bytes_or_source(&format!("binary.{name}"), &bytes, &source)?;
                        writeln!(self.code, "{bytes}:\n    mov r11, QWORD PTR [rax]\n    lea r10, [rax+8]\n    jmp {ready}\n{source}:\n    mov r11, QWORD PTR [rax+24]\n    sub r11, QWORD PTR [rax+16]\n    mov r10, QWORD PTR [rax]\n    add r10, QWORD PTR [rax+16]\n    add r10, 8\n{ready}:").unwrap();
                    }
                    _ => return Err("binary.histogram expects bytes or Source".into()),
                }
                writeln!(self.code, "    mov rdx, QWORD PTR [rbp-{}]\n    xor ecx, ecx\n{scan}:\n    cmp rcx, r11\n    jae {done}\n    movzx eax, BYTE PTR [r10+rcx]\n    inc QWORD PTR [rdx+rax*8+8]\n    inc rcx\n    jmp {scan}\n{done}:\n    mov rax, rdx", list_slot * 8).unwrap();
                Ok(Scalar::ListInt)
            }
            ("entropy", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.entropy expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                let decoder = self.literal("entropy_milli")?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax+16]\n    mov rdx, QWORD PTR [rax+24]\n    sub rdx, r10\n    mov r11, QWORD PTR [rax]\n    lea rax, [r11+r10+8]\n    call gak_entropy_milli\n    mov r8, rax\n    mov rax, QWORD PTR [rbp-{}]\n    xor edx, edx\n    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    lea r11, [rip+{decoder}]\n    call gak_alloc_observation", source_slot * 8, source_slot * 8).unwrap();
                Ok(Scalar::Observation)
            }
            ("entropy_windows", [source, window, step]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.entropy_windows expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", source_slot * 8).unwrap();
                if self.expr(window, scope)? != Scalar::Int {
                    return Err("binary.entropy_windows window must be i64".into());
                }
                let window_slot = self.reserve_slot()?;
                writeln!(self.code, "    cmp rax, 1\n    jl gak_entropy_window_range\n    cmp rax, 4096\n    jg gak_entropy_window_range\n    mov QWORD PTR [rbp-{}], rax", window_slot * 8).unwrap();
                if self.expr(step, scope)? != Scalar::Int {
                    return Err("binary.entropy_windows step must be i64".into());
                }
                let step_slot = self.reserve_slot()?;
                writeln!(self.code, "    cmp rax, 1\n    jl gak_entropy_step_range\n    cmp rax, 4096\n    jg gak_entropy_step_range\n    mov QWORD PTR [rbp-{}], rax", step_slot * 8).unwrap();
                let empty = self.label();
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+24]\n    sub rax, QWORD PTR [r10+16]\n    cmp rax, QWORD PTR [rbp-{}]\n    jb {empty}\n    sub rax, QWORD PTR [rbp-{}]\n    xor edx, edx\n    div QWORD PTR [rbp-{}]\n    inc rax\n    cmp rax, 10000\n    ja gak_entropy_windows_limit\n    jmp {ready}\n{empty}:\n    xor eax, eax\n{ready}:\n    call gak_alloc_list", source_slot * 8, window_slot * 8, window_slot * 8, step_slot * 8).unwrap();
                let list_slot = self.reserve_slot()?;
                let index_slot = self.reserve_slot()?;
                let offset_slot = self.reserve_slot()?;
                let decoder = self.literal("entropy_milli")?;
                let loop_label = self.label();
                let done = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0\n{loop_label}:\n    mov r11, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r11]\n    jae {done}\n    imul rax, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10]\n    mov r10, QWORD PTR [r10+16]\n    add r10, rax\n    lea rax, [r11+r10+8]\n    mov rdx, QWORD PTR [rbp-{}]\n    call gak_entropy_milli\n    mov r8, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    lea r11, [rip+{decoder}]\n    call gak_alloc_observation\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov QWORD PTR [r10+r11*8+8], rax\n    inc QWORD PTR [rbp-{}]\n    jmp {loop_label}\n{done}:\n    mov rax, QWORD PTR [rbp-{}]", list_slot * 8, index_slot * 8, list_slot * 8, index_slot * 8, step_slot * 8, offset_slot * 8, source_slot * 8, window_slot * 8, source_slot * 8, offset_slot * 8, window_slot * 8, list_slot * 8, index_slot * 8, index_slot * 8, list_slot * 8).unwrap();
                Ok(Scalar::ListObservation)
            }
            ("bits" | "signed_bits", [source, offset, count, order]) => {
                self.uses_bits = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err(format!("binary.{name} expects Source"));
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err(format!("binary.{name} offset must be i64"));
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    test rax, rax\n    js gak_bits_offset\n    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err(format!("binary.{name} count must be i64"));
                }
                let count_slot = self.reserve_slot()?;
                writeln!(self.code, "    cmp rax, 1\n    jl gak_bits_count\n    cmp rax, 64\n    jg gak_bits_count\n    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
                if self.expr(order, scope)? != Scalar::Str {
                    return Err(format!("binary.{name} order must be str"));
                }
                let order_slot = self.reserve_slot()?;
                let mode_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", order_slot * 8).unwrap();
                let msb = self.label();
                let ready = self.label();
                let lsb_label = self.literal("lsb0")?;
                let msb_label = self.literal("msb0")?;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{lsb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz {msb}\n    mov QWORD PTR [rbp-{}], 0\n    jmp {ready}\n{msb}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{msb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_bits_order\n    mov QWORD PTR [rbp-{}], 1\n{ready}:", self.arg0(), order_slot * 8, self.arg1(), mode_slot * 8, self.arg0(), order_slot * 8, self.arg1(), mode_slot * 8).unwrap();
                writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+24]\n    sub r10, QWORD PTR [r11+16]\n    shl r10, 3\n    mov r8, QWORD PTR [rbp-{}]\n    add r8, QWORD PTR [rbp-{}]\n    jc gak_bits_bounds\n    cmp r8, r10\n    ja gak_bits_bounds\n    mov rax, r11\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    call gak_read_bits", source_slot * 8, offset_slot * 8, count_slot * 8, offset_slot * 8, count_slot * 8, mode_slot * 8).unwrap();
                if name == "signed_bits" {
                    writeln!(self.code, "    mov rcx, 64\n    sub rcx, QWORD PTR [rbp-{}]\n    shl rax, cl\n    sar rax, cl", count_slot * 8).unwrap();
                    Ok(Scalar::Int)
                } else {
                    Ok(Scalar::UInt)
                }
            }
            ("patch_bits" | "patch_signed_bits", [source, offset, count, value, order]) => {
                self.uses_bits = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.patch_bits expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.patch_bits offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    test rax, rax\n    js gak_bits_offset\n    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("binary.patch_bits count must be i64".into());
                }
                let count_slot = self.reserve_slot()?;
                writeln!(self.code, "    cmp rax, 1\n    jl gak_bits_count\n    cmp rax, 64\n    jg gak_bits_count\n    mov QWORD PTR [rbp-{}], rax", count_slot * 8).unwrap();
                let expected = if name == "patch_signed_bits" {
                    Scalar::Int
                } else {
                    Scalar::UInt
                };
                if self.expr(value, scope)? != expected {
                    return Err(format!(
                        "binary.{name} value must be {}",
                        if name == "patch_signed_bits" {
                            "i64"
                        } else {
                            "u64"
                        }
                    ));
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(order, scope)? != Scalar::Str {
                    return Err("binary.patch_bits order must be str".into());
                }
                let order_slot = self.reserve_slot()?;
                let mode_slot = self.reserve_slot()?;
                let start_slot = self.reserve_slot()?;
                let length_slot = self.reserve_slot()?;
                let replacement_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", order_slot * 8).unwrap();
                let msb = self.label();
                let ready = self.label();
                let lsb_label = self.literal("lsb0")?;
                let msb_label = self.literal("msb0")?;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{lsb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz {msb}\n    mov QWORD PTR [rbp-{}], 0\n    jmp {ready}\n{msb}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{msb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_bits_order\n    mov QWORD PTR [rbp-{}], 1\n{ready}:", self.arg0(), order_slot * 8, self.arg1(), mode_slot * 8, self.arg0(), order_slot * 8, self.arg1(), mode_slot * 8).unwrap();
                let value_ready = self.label();
                if name == "patch_signed_bits" {
                    writeln!(self.code, "    mov rcx, 64\n    sub rcx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    shl r10, cl\n    sar r10, cl\n    cmp r10, QWORD PTR [rbp-{}]\n    jne gak_bits_signed_value", count_slot * 8, value_slot * 8, value_slot * 8).unwrap();
                } else {
                    writeln!(self.code, "    mov rcx, QWORD PTR [rbp-{}]\n    cmp rcx, 64\n    je {value_ready}\n    mov r10, QWORD PTR [rbp-{}]\n    shr r10, cl\n    test r10, r10\n    jnz gak_bits_value\n{value_ready}:", count_slot * 8, value_slot * 8).unwrap();
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r11+32], 64\n    jae gak_source_depth\n    mov r10, QWORD PTR [r11+24]\n    sub r10, QWORD PTR [r11+16]\n    shl r10, 3\n    mov r8, QWORD PTR [rbp-{}]\n    add r8, QWORD PTR [rbp-{}]\n    jc gak_bits_bounds\n    cmp r8, r10\n    ja gak_bits_bounds\n    mov r10, QWORD PTR [rbp-{}]\n    shr r10, 3\n    mov QWORD PTR [rbp-{}], r10\n    add r8, 7\n    shr r8, 3\n    sub r8, r10\n    mov QWORD PTR [rbp-{}], r8\n    mov rax, r8\n    call gak_alloc_bytes\n    mov QWORD PTR [rbp-{}], rax", source_slot * 8, offset_slot * 8, count_slot * 8, offset_slot * 8, start_slot * 8, length_slot * 8, replacement_slot * 8).unwrap();
                let copy = self.label();
                let copy_done = self.label();
                writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11]\n    mov r8, QWORD PTR [r11+16]\n    add r8, QWORD PTR [rbp-{}]\n    lea r10, [r10+r8+8]\n    xor r9d, r9d\n{copy}:\n    cmp r9, QWORD PTR [rbp-{}]\n    jae {copy_done}\n    mov dl, BYTE PTR [r10+r9]\n    mov BYTE PTR [rax+r9+8], dl\n    inc r9\n    jmp {copy}\n{copy_done}:", source_slot * 8, start_slot * 8, length_slot * 8).unwrap();
                writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [rbp-{}]\n    mov r9, QWORD PTR [rbp-{}]\n    call gak_write_bits\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_patch_source", replacement_slot * 8, offset_slot * 8, start_slot * 8, count_slot * 8, value_slot * 8, mode_slot * 8, source_slot * 8, start_slot * 8, replacement_slot * 8).unwrap();
                Ok(Scalar::Source)
            }
            ("deep", [source, offset, decoder]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.deep expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.deep offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(decoder, scope)? != Scalar::Str {
                    return Err("binary.deep decoder must be str".into());
                }
                let decoder_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_binary_offset_negative", decoder_slot * 8, offset_slot * 8).unwrap();
                let done = self.label();
                let fixed = self.label();
                let sleb_start = self.label();
                let loop_start = self.label();
                let read_byte = self.label();
                let complete = self.label();
                let uleb = self.literal("uleb128")?;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{uleb}]\n    call gak_str_eq\n    test eax, eax\n    jz {sleb_start}\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r11+24]\n    sub rdx, QWORD PTR [r11+16]\n    cmp r10, rdx\n    jae gak_binary_out_of_bounds\n    sub rdx, r10\n    add r10, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea r11, [r11+r10+8]\n    xor r8d, r8d\n    xor r9d, r9d\n{loop_start}:\n    cmp r9, rdx\n    jae gak_uleb_truncated\n    movzx eax, BYTE PTR [r11+r9]\n    cmp r9, 9\n    jne {read_byte}\n    cmp eax, 1\n    ja gak_uleb_overflow\n{read_byte}:\n    mov r10d, eax\n    and r10d, 127\n    mov ecx, r9d\n    imul ecx, 7\n    shl r10, cl\n    or r8, r10\n    inc r9\n    test al, 128\n    jnz {loop_start}_continuation\n    cmp r9, 1\n    jbe {complete}\n    test al, al\n    jz gak_uleb_noncanonical\n{complete}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, r9\n    mov r11, QWORD PTR [rbp-{}]\n    call gak_alloc_observation\n    jmp {done}\n{loop_start}_continuation:\n    cmp r9, 10\n    jae gak_uleb_overflow\n    jmp {loop_start}\n{sleb_start}:", self.arg0(), decoder_slot * 8, self.arg1(), offset_slot * 8, source_slot * 8, source_slot * 8, offset_slot * 8, decoder_slot * 8).unwrap();
                let sleb = self.literal("sleb128")?;
                let sleb_loop = self.label();
                let sleb_byte = self.label();
                let sleb_check_negative = self.label();
                let sleb_complete = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{sleb}]\n    call gak_str_eq\n    test eax, eax\n    jz {fixed}\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r11+24]\n    sub rdx, QWORD PTR [r11+16]\n    cmp r10, rdx\n    jae gak_binary_out_of_bounds\n    sub rdx, r10\n    add r10, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea r11, [r11+r10+8]\n    xor r8d, r8d\n    xor r9d, r9d\n{sleb_loop}:\n    cmp r9, rdx\n    jae gak_sleb_truncated\n    movzx eax, BYTE PTR [r11+r9]\n    cmp r9, 9\n    jne {sleb_byte}\n    cmp eax, 0\n    je {sleb_byte}\n    cmp eax, 127\n    jne gak_sleb_overflow\n{sleb_byte}:\n    mov r10d, eax\n    and r10d, 127\n    mov ecx, r9d\n    imul ecx, 7\n    shl r10, cl\n    or r8, r10\n    inc r9\n    test al, 128\n    jnz {sleb_loop}_continuation\n    cmp r9, 1\n    jbe {sleb_complete}\n    test al, al\n    jne {sleb_check_negative}\n    movzx r10d, BYTE PTR [r11+r9-2]\n    test r10b, 64\n    jz gak_sleb_noncanonical\n    jmp {sleb_complete}\n{sleb_check_negative}:\n    cmp al, 127\n    jne {sleb_complete}\n    movzx r10d, BYTE PTR [r11+r9-2]\n    test r10b, 64\n    jnz gak_sleb_noncanonical\n{sleb_complete}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10, r9\n    mov r11, QWORD PTR [rbp-{}]\n    call gak_alloc_observation\n    jmp {done}\n{sleb_loop}_continuation:\n    cmp r9, 10\n    jae gak_sleb_overflow\n    jmp {sleb_loop}\n{fixed}:", self.arg0(), decoder_slot * 8, self.arg1(), offset_slot * 8, source_slot * 8, source_slot * 8, offset_slot * 8, decoder_slot * 8).unwrap();
                for (format, width, big_endian) in [
                    ("u8", 1_usize, false),
                    ("u16le", 2, false),
                    ("u16be", 2, true),
                    ("u24le", 3, false),
                    ("u24be", 3, true),
                    ("u32le", 4, false),
                    ("u32be", 4, true),
                    ("u64le", 8, false),
                    ("u64be", 8, true),
                    ("i8", 1, false),
                    ("i16le", 2, false),
                    ("i16be", 2, true),
                    ("i24le", 3, false),
                    ("i24be", 3, true),
                    ("i32le", 4, false),
                    ("i32be", 4, true),
                    ("i64le", 8, false),
                    ("i64be", 8, true),
                ] {
                    let next = self.label();
                    let literal = self.literal(format)?;
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{literal}]\n    call gak_str_eq\n    test eax, eax\n    jz {next}", self.arg0(), decoder_slot * 8, self.arg1()).unwrap();
                    writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [r11+24]\n    sub r8, QWORD PTR [r11+16]\n    mov r9, r10\n    add r9, {width}\n    jc gak_binary_range_overflow\n    cmp r9, r8\n    ja gak_binary_out_of_bounds\n    add r10, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea r11, [r11+r10+8]\n    xor eax, eax", offset_slot * 8, source_slot * 8).unwrap();
                    for index in 0..width {
                        if big_endian {
                            self.code.push_str("    shl rax, 8\n");
                        }
                        writeln!(self.code, "    movzx r10d, BYTE PTR [r11+{index}]").unwrap();
                        if !big_endian && index != 0 {
                            writeln!(self.code, "    shl r10, {}", index * 8).unwrap();
                        }
                        self.code.push_str("    or rax, r10\n");
                    }
                    writeln!(self.code, "    mov r8, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    mov r10d, {width}\n    mov r11, QWORD PTR [rbp-{}]\n    call gak_alloc_observation\n    jmp {done}\n{next}:", source_slot * 8, offset_slot * 8, decoder_slot * 8).unwrap();
                }
                writeln!(self.code, "    jmp gak_binary_unknown_decoder\n{done}:").unwrap();
                Ok(Scalar::Observation)
            }
            ("value" | "value_u64" | "signed_value" | "offset" | "width", [observation]) => {
                if self.expr(observation, scope)? != Scalar::Observation {
                    return Err(format!("binary.{name} expects Observation"));
                }
                if matches!(name, "value" | "signed_value") {
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    let signed8 = self.label();
                    let signed16 = self.label();
                    let signed24 = self.label();
                    let signed32 = self.label();
                    let signed64 = self.label();
                    let signed_leb = self.label();
                    let done = self.label();
                    for (decoder, target) in [
                        ("i8", &signed8),
                        ("i16le", &signed16),
                        ("i16be", &signed16),
                        ("i24le", &signed24),
                        ("i24be", &signed24),
                        ("i32le", &signed32),
                        ("i32be", &signed32),
                        ("i64le", &signed64),
                        ("i64be", &signed64),
                        ("sleb128", &signed_leb),
                    ] {
                        let literal = self.literal(decoder)?;
                        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [{}+24]\n    lea {}, [rip+{literal}]\n    call gak_str_eq\n    test eax, eax\n    jnz {target}", self.arg0(), slot * 8, self.arg0(), self.arg0(), self.arg1()).unwrap();
                    }
                    if name == "signed_value" {
                        for (decoder, target) in [
                            ("u8", &signed8),
                            ("u16le", &signed16),
                            ("u16be", &signed16),
                            ("u24le", &signed24),
                            ("u24be", &signed24),
                            ("u32le", &signed32),
                            ("u32be", &signed32),
                            ("u64le", &signed64),
                            ("u64be", &signed64),
                        ] {
                            let literal = self.literal(decoder)?;
                            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [{}+24]\n    lea {}, [rip+{literal}]\n    call gak_str_eq\n    test eax, eax\n    jnz {target}", self.arg0(), slot * 8, self.arg0(), self.arg0(), self.arg1()).unwrap();
                        }
                        let invalid = self.literal("Observation is not an integer field")?;
                        writeln!(
                            self.code,
                            "    lea rax, [rip+{invalid}]\n    jmp gak_analyze_error_dynamic"
                        )
                        .unwrap();
                    } else {
                        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    test rax, rax\n    js gak_observation_value_range\n    jmp {done}", slot * 8).unwrap();
                    }
                    writeln!(self.code, "{signed8}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    shl rax, 56\n    sar rax, 56\n    jmp {done}\n{signed16}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    shl rax, 48\n    sar rax, 48\n    jmp {done}\n{signed24}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    shl rax, 40\n    sar rax, 40\n    jmp {done}\n{signed32}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    shl rax, 32\n    sar rax, 32\n    jmp {done}\n{signed64}:\n    mov rax, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [rax+32]\n    jmp {done}\n{signed_leb}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10+32]\n    mov rcx, QWORD PTR [r10+16]\n    cmp rcx, 10\n    je {done}\n    imul ecx, 7\n    mov r11d, 64\n    sub r11d, ecx\n    mov ecx, r11d\n    shl rax, cl\n    sar rax, cl\n{done}:", slot * 8, slot * 8, slot * 8, slot * 8, slot * 8, slot * 8).unwrap();
                    return Ok(Scalar::Int);
                }
                match name {
                    "value_u64" => self.code.push_str("    mov rax, QWORD PTR [rax+32]\n"),
                    "offset" => self.code.push_str("    mov rax, QWORD PTR [rax+8]\n"),
                    "width" => self.code.push_str("    mov rax, QWORD PTR [rax+16]\n"),
                    _ => unreachable!(),
                }
                Ok(if name == "value_u64" {
                    Scalar::UInt
                } else {
                    Scalar::Int
                })
            }
            ("hexdump", [source]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.hexdump expects Source".into());
                }
                let ready = self.label();
                writeln!(self.code, "    mov r10, QWORD PTR [rax+16]\n    mov rdx, QWORD PTR [rax+24]\n    sub rdx, r10\n    cmp rdx, 256\n    jbe {ready}\n    mov edx, 256\n{ready}:\n    mov r11, QWORD PTR [rax]\n    lea rax, [r11+r10+8]\n    xor r10d, r10d\n    call gak_hexdump").unwrap();
                Ok(Scalar::Str)
            }
            ("hexdump", [source, offset, length]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.hexdump expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.hexdump offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(length, scope)? != Scalar::Int {
                    return Err("binary.hexdump length must be i64".into());
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_binary_offset_negative\n    test rax, rax\n    js gak_binary_length_negative\n    mov rdx, rax\n    add r10, rdx\n    jc gak_binary_range_overflow\n    mov r11, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [r11+24]\n    sub r8, QWORD PTR [r11+16]\n    cmp r10, r8\n    ja gak_binary_out_of_bounds\n    cmp rdx, 4096\n    ja gak_hexdump_limit\n    mov r10, QWORD PTR [rbp-{}]\n    add r10, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea rax, [r11+r10+8]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_hexdump", offset_slot * 8, source_slot * 8, offset_slot * 8, offset_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("read_text", [source, offset, max_chars, encoding]) => {
                self.uses_text = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.read_text expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.read_text offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(max_chars, scope)? != Scalar::Int {
                    return Err("binary.read_text max_chars must be i64".into());
                }
                let max_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", max_slot * 8).unwrap();
                if self.expr(encoding, scope)? != Scalar::Str {
                    return Err("binary.read_text encoding must be str".into());
                }
                let encoding_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_text_offset_negative\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_max_chars_range\n    cmp r10, 1\n    jb gak_max_chars_limit\n    cmp r10, 4096\n    ja gak_max_chars_limit", encoding_slot * 8, offset_slot * 8, max_slot * 8).unwrap();
                let ascii = self.literal("ascii")?;
                let utf8 = self.literal("utf8")?;
                let utf16le = self.literal("utf16le")?;
                let utf16be = self.literal("utf16be")?;
                let utf16_label = self.label();
                let utf16be_label = self.label();
                let utf8_label = self.label();
                let ready = self.label();
                let not_limit = self.label();
                let source_offset = source_slot * 8;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{ascii}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf16_label}\n    mov r8d, 1\n    jmp {ready}\n{utf16_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf16le}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf16be_label}\n    mov r8d, 2\n    jmp {ready}\n{utf16be_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf16be}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf8_label}\n    mov r8d, 3\n    jmp {ready}\n{utf8_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf8}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_text_encoding\n    mov r8d, 4\n{ready}:\n    mov r11, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r11+24]\n    sub rdx, QWORD PTR [r11+16]\n    mov r10, QWORD PTR [rbp-{}]\n    cmp r10, rdx\n    jae gak_text_offset_bounds\n    mov r9, QWORD PTR [r11+16]\n    mov r11, QWORD PTR [r11]\n    lea rax, [r11+r9+8]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r9, QWORD PTR [rbp-{source_offset}]\n    call gak_read_text\n    cmp rax, -1\n    jne {not_limit}\n    mov rax, QWORD PTR [rbp-{}]\n    call gak_text_limit_message\n    jmp gak_text_limit_dynamic\n{not_limit}:\n    test rax, rax\n    jz gak_text_not_printable", self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), source_slot * 8, offset_slot * 8, max_slot * 8, max_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("read_cstring", [source, offset, max_bytes]) => {
                self.uses_text = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.read_cstring expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.read_cstring offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(max_bytes, scope)? != Scalar::Int {
                    return Err("binary.read_cstring max_bytes must be i64".into());
                }
                let max_slot = self.reserve_slot()?;
                let length_slot = self.reserve_slot()?;
                let bounds = self.label();
                let unterminated = self.label();
                let done = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_cstring_offset_negative\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_cstring_max_range\n    cmp r10, 1\n    jb gak_cstring_max_limit\n    cmp r10, 4096\n    ja gak_cstring_max_limit\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rbp-{}]\n    call gak_native_read_cstring\n    cmp eax, 1\n    je {bounds}\n    cmp eax, 2\n    je {unterminated}\n    cmp eax, 3\n    je gak_cstring_utf8\n    mov rax, QWORD PTR [rbp-{}]\n    call gak_alloc_str", max_slot * 8, offset_slot * 8, max_slot * 8, self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), max_slot * 8, self.arg3(), length_slot * 8, length_slot * 8).unwrap();
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+16]\n    add r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r11]\n    lea {}, [r11+r10+8]\n    mov {}, QWORD PTR [rbp-{}]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]\n    jmp {done}\n{bounds}:\n    jmp gak_cstring_offset_bounds\n{unterminated}:\n    jmp gak_cstring_unterminated\n{done}:", result_slot * 8, self.arg0(), source_slot * 8, offset_slot * 8, self.arg1(), self.arg2(), length_slot * 8, result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("read_utf8", [source, offset, length]) => {
                self.uses_text = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.read_utf8 expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.read_utf8 offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(length, scope)? != Scalar::Int {
                    return Err("binary.read_utf8 length must be i64".into());
                }
                let length_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_cstring_offset_negative\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_utf8_length_range\n    cmp r10, 4096\n    ja gak_utf8_length_limit\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_native_read_utf8\n    cmp eax, 1\n    je gak_utf8_bounds\n    cmp eax, 2\n    je gak_cstring_utf8\n    mov rax, QWORD PTR [rbp-{}]\n    call gak_alloc_str", length_slot * 8, offset_slot * 8, length_slot * 8, self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), length_slot * 8, length_slot * 8).unwrap();
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11+16]\n    add r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r11]\n    lea {}, [r11+r10+8]\n    mov {}, QWORD PTR [rbp-{}]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]", result_slot * 8, self.arg0(), source_slot * 8, offset_slot * 8, self.arg1(), self.arg2(), length_slot * 8, result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("read_wstring", [source, offset, max_units, encoding]) => {
                self.uses_text = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.read_wstring expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.read_wstring offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(max_units, scope)? != Scalar::Int {
                    return Err("binary.read_wstring max_units must be i64".into());
                }
                let options_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    options_slot * 8
                )
                .unwrap();
                if self.expr(encoding, scope)? != Scalar::Str {
                    return Err("binary.read_wstring encoding must be str".into());
                }
                let encoding_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    encoding_slot * 8
                )
                .unwrap();
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_cstring_offset_negative\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_wstring_max_range\n    cmp r10, 1\n    jb gak_wstring_max_limit\n    cmp r10, 4096\n    ja gak_wstring_max_limit", offset_slot * 8, options_slot * 8).unwrap();
                let le = self.literal("utf16le")?;
                let be = self.literal("utf16be")?;
                let check_be = self.label();
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{le}]\n    call gak_str_eq\n    test eax, eax\n    jz {check_be}\n    jmp {ready}\n{check_be}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{be}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_wstring_encoding\n    or QWORD PTR [rbp-{}], 65536\n{ready}:", self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), options_slot * 8).unwrap();
                let bounds = self.label();
                let unterminated = self.label();
                let invalid = self.label();
                let done = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    xor {}, {}\n    call gak_native_read_wstring\n    cmp rax, -1\n    je {bounds}\n    cmp rax, -2\n    je {unterminated}\n    cmp rax, -3\n    je {invalid}", self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), options_slot * 8, self.arg3(), self.arg3()).unwrap();
                let length_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax\n    call gak_alloc_str",
                    length_slot * 8
                )
                .unwrap();
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rax+8]\n    call gak_native_read_wstring\n    mov rax, QWORD PTR [rbp-{}]\n    jmp {done}\n{bounds}:\n    jmp gak_cstring_offset_bounds\n{unterminated}:\n    jmp gak_wstring_unterminated\n{invalid}:\n    jmp gak_wstring_utf16\n{done}:", result_slot * 8, self.arg0(), source_slot * 8, self.arg1(), offset_slot * 8, self.arg2(), options_slot * 8, self.arg3(), result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("strings", [source, minimum, encoding]) => {
                self.uses_text = true;
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.strings expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(minimum, scope)? != Scalar::Int {
                    return Err("binary.strings minimum must be i64".into());
                }
                let minimum_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    minimum_slot * 8
                )
                .unwrap();
                if self.expr(encoding, scope)? != Scalar::Str {
                    return Err("binary.strings encoding must be str".into());
                }
                let encoding_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_strings_minimum_range\n    cmp r10, 1\n    jb gak_strings_minimum_limit\n    cmp r10, 4096\n    ja gak_strings_minimum_limit", encoding_slot * 8, minimum_slot * 8).unwrap();
                let ascii = self.literal("ascii")?;
                let utf8 = self.literal("utf8")?;
                let utf16le = self.literal("utf16le")?;
                let utf16be = self.literal("utf16be")?;
                let utf16_label = self.label();
                let utf16be_label = self.label();
                let utf8_label = self.label();
                let ready = self.label();
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{ascii}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf16_label}\n    mov r11d, 1\n    jmp {ready}\n{utf16_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf16le}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf16be_label}\n    mov r11d, 2\n    jmp {ready}\n{utf16be_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf16be}]\n    call gak_str_eq\n    test eax, eax\n    jz {utf8_label}\n    mov r11d, 3\n    jmp {ready}\n{utf8_label}:\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{utf8}]\n    call gak_str_eq\n    test eax, eax\n    jz gak_text_encoding\n    mov r11d, 4\n{ready}:\n    mov r8, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [r8+24]\n    sub rdx, QWORD PTR [r8+16]\n    mov r10, QWORD PTR [r8+16]\n    mov r8, QWORD PTR [r8]\n    lea rax, [r8+r10+8]\n    mov r10, QWORD PTR [rbp-{}]\n    call gak_find_strings\n    cmp rax, -1\n    je gak_strings_many", self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), self.arg0(), encoding_slot * 8, self.arg1(), source_slot * 8, minimum_slot * 8).unwrap();
                Ok(Scalar::Offsets)
            }
            ("hunt", [source, pattern]) => {
                let hunt = self.emit_hunt(source, pattern, None, None, scope)?;
                writeln!(
                    self.code,
                    "    mov rax, QWORD PTR [rbp-{}]",
                    hunt.offsets * 8
                )
                .unwrap();
                Ok(Scalar::Offsets)
            }
            ("diff", [left, right, limit]) => {
                if self.expr_expected(left, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.diff left must be Source".into());
                }
                let left_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", left_slot * 8).unwrap();
                if self.expr_expected(right, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.diff right must be Source".into());
                }
                let right_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", right_slot * 8).unwrap();
                if self.expr(limit, scope)? != Scalar::Int {
                    return Err("binary.diff max_differences must be i64".into());
                }
                writeln!(self.code, "    test rax, rax\n    js gak_diff_limit_negative\n    cmp rax, 10000\n    ja gak_diff_limit\n    mov r10, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov rdx, QWORD PTR [rbp-{}]\n    call gak_diff_source\n    cmp rax, -1\n    je gak_diff_many", left_slot * 8, right_slot * 8).unwrap();
                Ok(Scalar::Diff)
            }
            ("bit_distance", [left, right]) => {
                if self.expr_expected(left, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.bit_distance left must be Source".into());
                }
                let left_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", left_slot * 8).unwrap();
                if self.expr_expected(right, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.bit_distance right must be Source".into());
                }
                writeln!(self.code, "    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    mov r11, QWORD PTR [rdx+24]\n    sub r11, QWORD PTR [rdx+16]\n    cmp r10, r11\n    jne gak_bit_distance_length\n    call gak_bit_distance_source", left_slot * 8).unwrap();
                Ok(Scalar::Int)
            }
            ("diff_offsets", [diff]) => {
                if self.expr(diff, scope)? != Scalar::Diff {
                    return Err("binary.diff_offsets expects Diff".into());
                }
                self.code.push_str("    mov rax, QWORD PTR [rax+16]\n");
                Ok(Scalar::Offsets)
            }
            ("diff_count", [diff]) => {
                if self.expr(diff, scope)? != Scalar::Diff {
                    return Err("binary.diff_count expects Diff".into());
                }
                self.code
                    .push_str("    mov rax, QWORD PTR [rax+16]\n    mov rax, QWORD PTR [rax]\n");
                Ok(Scalar::Int)
            }
            ("patch", [source, offset, replacement]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.patch expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.patch offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(replacement, scope)? != Scalar::Bytes {
                    return Err("binary.patch replacement must be bytes".into());
                }
                writeln!(self.code, "    mov r11, QWORD PTR [rax]\n    test r11, r11\n    jz gak_patch_empty\n    cmp r11, 1048576\n    ja gak_patch_limit\n    mov rdx, QWORD PTR [rbp-{}]\n    test rdx, rdx\n    js gak_binary_offset_negative\n    mov r8, rdx\n    add r8, r11\n    jc gak_binary_range_overflow\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+24]\n    sub r11, QWORD PTR [r10+16]\n    cmp r8, r11\n    ja gak_binary_out_of_bounds\n    cmp QWORD PTR [r10+32], 64\n    jae gak_source_depth\n    mov r10, rax\n    mov rax, QWORD PTR [rbp-{}]\n    call gak_patch_source", offset_slot * 8, source_slot * 8, source_slot * 8).unwrap();
                Ok(Scalar::Source)
            }
            ("splice", [source, offset, removed, replacement]) => {
                if self.expr_expected(source, scope, Some(Scalar::Source))? != Scalar::Source {
                    return Err("binary.splice expects Source".into());
                }
                let source_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    source_slot * 8
                )
                .unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err("binary.splice offset must be i64".into());
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(removed, scope)? != Scalar::Int {
                    return Err("binary.splice removed length must be i64".into());
                }
                let removed_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    removed_slot * 8
                )
                .unwrap();
                if self.expr(replacement, scope)? != Scalar::Bytes {
                    return Err("binary.splice insertion must be bytes".into());
                }
                let replacement_slot = self.reserve_slot()?;
                let nonempty = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r11, QWORD PTR [rax]\n    cmp r11, 1048576\n    ja gak_splice_insert_limit\n    mov rdx, QWORD PTR [rbp-{}]\n    test rdx, rdx\n    js gak_binary_offset_negative\n    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_binary_length_negative\n    mov r8, rdx\n    add r8, r10\n    jc gak_binary_range_overflow\n    mov r9, QWORD PTR [rbp-{}]\n    mov rcx, QWORD PTR [r9+24]\n    sub rcx, QWORD PTR [r9+16]\n    cmp r8, rcx\n    ja gak_binary_out_of_bounds\n    test r10, r10\n    jnz {nonempty}\n    test r11, r11\n    jz gak_splice_empty\n{nonempty}:\n    cmp QWORD PTR [r9+32], 64\n    jae gak_source_depth\n    sub rcx, r10\n    add rcx, r11\n    jc gak_splice_size_overflow\n    cmp rcx, 536870912\n    ja gak_splice_size_limit\n    mov rax, r9\n    mov r11, QWORD PTR [rbp-{}]\n    call gak_splice_source", replacement_slot * 8, offset_slot * 8, removed_slot * 8, source_slot * 8, replacement_slot * 8).unwrap();
                Ok(Scalar::Source)
            }
            ("extract" | "view", [data, offset, length]) => {
                let kind = if name == "view" {
                    self.expr_expected(data, scope, Some(Scalar::Source))?
                } else {
                    self.expr(data, scope)?
                };
                if !matches!(kind, Scalar::Bytes | Scalar::Source | Scalar::PythonDynamic)
                    || (name == "view" && kind != Scalar::Source)
                {
                    return Err(format!(
                        "binary.{name} expects {}",
                        if name == "view" {
                            "Source"
                        } else {
                            "bytes or Source"
                        }
                    ));
                }
                let dynamic_source_slot = if kind == Scalar::PythonDynamic {
                    let slot = self.reserve_slot()?;
                    let bytes = self.label();
                    let source = self.label();
                    let ready = self.label();
                    self.branch_dynamic_bytes_or_source(&format!("binary.{name}"), &bytes, &source)?;
                    writeln!(self.code, "{bytes}:\n    mov QWORD PTR [rbp-{}], 0\n    jmp {ready}\n{source}:\n    mov QWORD PTR [rbp-{}], 1\n{ready}:", slot * 8, slot * 8).unwrap();
                    Some(slot)
                } else {
                    None
                };
                let data_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", data_slot * 8).unwrap();
                if self.expr(offset, scope)? != Scalar::Int {
                    return Err(format!("binary.{name} offset must be i64"));
                }
                let offset_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    offset_slot * 8
                )
                .unwrap();
                if self.expr(length, scope)? != Scalar::Int {
                    return Err(format!("binary.{name} length must be i64"));
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_binary_offset_negative\n    test rax, rax\n    js gak_binary_length_negative\n    add r10, rax\n    jc gak_binary_range_overflow\n    mov r11, QWORD PTR [rbp-{}]", offset_slot * 8, data_slot * 8).unwrap();
                if kind == Scalar::Source {
                    self.code.push_str("    mov r9, QWORD PTR [r11+24]\n    sub r9, QWORD PTR [r11+16]\n    cmp r10, r9\n");
                } else if let Some(slot) = dynamic_source_slot {
                    let bytes = self.label();
                    let checked = self.label();
                    writeln!(self.code, "    cmp QWORD PTR [rbp-{}], 0\n    je {bytes}\n    mov r9, QWORD PTR [r11+24]\n    sub r9, QWORD PTR [r11+16]\n    cmp r10, r9\n    jmp {checked}\n{bytes}:\n    cmp r10, QWORD PTR [r11]\n{checked}:", slot * 8).unwrap();
                } else {
                    self.code.push_str("    cmp r10, QWORD PTR [r11]\n");
                }
                self.code.push_str("    ja gak_binary_out_of_bounds\n");
                if name == "view" {
                    writeln!(self.code, "    mov rdx, QWORD PTR [rbp-{}]\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    mov r10, QWORD PTR [rbp-{}]\n    add r10, QWORD PTR [rdx+16]\n    mov r11, r10\n    add r11, rax\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source", data_slot * 8, offset_slot * 8).unwrap();
                    Ok(Scalar::Source)
                } else {
                    writeln!(
                        self.code,
                        "    mov r10, rax\n    mov rdx, QWORD PTR [rbp-{}]",
                        offset_slot * 8
                    )
                    .unwrap();
                    if kind == Scalar::Source {
                        writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]", data_slot * 8)
                            .unwrap();
                        self.code.push_str(
                            "    add rdx, QWORD PTR [r11+16]\n    mov rax, QWORD PTR [r11]\n",
                        );
                    } else if let Some(slot) = dynamic_source_slot {
                        let bytes = self.label();
                        let ready = self.label();
                        writeln!(self.code, "    cmp QWORD PTR [rbp-{}], 0\n    je {bytes}\n    mov r11, QWORD PTR [rbp-{}]\n    add rdx, QWORD PTR [r11+16]\n    mov rax, QWORD PTR [r11]\n    jmp {ready}\n{bytes}:\n    mov rax, QWORD PTR [rbp-{}]\n{ready}:", slot * 8, data_slot * 8, data_slot * 8).unwrap();
                    } else {
                        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", data_slot * 8)
                            .unwrap();
                    }
                    self.code.push_str("    call gak_bytes_extract\n");
                    Ok(Scalar::Bytes)
                }
            }
            _ => Err(format!(
                "native binary function {name} is not yet supported"
            )),
        }
    }

    fn bytes_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("from_latin1" | "to_latin1", [input]) => {
                let encode = name == "from_latin1";
                let expected = if encode { Scalar::Str } else { Scalar::Bytes };
                if self.expr(input, scope)? != expected {
                    return Err(format!("bytes.{name} expects {}", if encode { "str" } else { "bytes" }));
                }
                self.uses_text = true;
                let mode = i32::from(!encode);
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    mov {}, {mode}\n    xor {}, {}\n    call gak_native_latin1_convert\n    cmp rax, -1\n    je gak_latin1_unrepresentable\n    cmp rax, -2\n    je gak_bytes_limit\n    cmp rax, -3\n    je gak_cstring_utf8\n    test rax, rax\n    js gak_latin1_unrepresentable\n    call {}\n    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {mode}\n    lea {}, [rax+8]\n    call gak_native_latin1_convert\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_latin1_unrepresentable\n    mov rax, r10", input_slot * 8, self.arg0(), self.arg1(), self.arg2(), self.arg2(), if encode { "gak_alloc_bytes" } else { "gak_alloc_str" }, result_slot * 8, self.arg0(), input_slot * 8, self.arg1(), self.arg2(), result_slot * 8).unwrap();
                Ok(if encode { Scalar::Bytes } else { Scalar::Str })
            }
            ("from_utf16le" | "from_utf16be" | "to_utf16le" | "to_utf16be", [input]) => {
                let encode = name.starts_with("from_");
                let expected = if encode { Scalar::Str } else { Scalar::Bytes };
                if self.expr(input, scope)? != expected {
                    return Err(format!("bytes.{name} expects {}", if encode { "str" } else { "bytes" }));
                }
                self.uses_text = true;
                let mode = i32::from(name.ends_with("be")) + if encode { 0 } else { 2 };
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    mov {}, {mode}\n    xor {}, {}\n    call gak_native_utf16_convert\n    cmp rax, -1\n    je gak_utf16_invalid\n    cmp rax, -2\n    je gak_bytes_limit\n    test rax, rax\n    js gak_utf16_invalid\n    call {}\n    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {mode}\n    lea {}, [rax+8]\n    call gak_native_utf16_convert\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_utf16_invalid\n    mov rax, r10", input_slot * 8, self.arg0(), self.arg1(), self.arg2(), self.arg2(), if encode { "gak_alloc_bytes" } else { "gak_alloc_str" }, result_slot * 8, self.arg0(), input_slot * 8, self.arg1(), self.arg2(), result_slot * 8).unwrap();
                Ok(if encode { Scalar::Bytes } else { Scalar::Str })
            }
            ("from_utf8", [text]) => {
                if self.expr(text, scope)? != Scalar::Str {
                    return Err("bytes.from_utf8 expects str".into());
                }
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov rax, QWORD PTR [rax]\n    cmp rax, 1048576\n    ja gak_bytes_limit\n    call gak_alloc_bytes\n    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r10+8]\n    mov {}, QWORD PTR [r10]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]", input_slot * 8, result_slot * 8, self.arg0(), input_slot * 8, self.arg1(), self.arg2(), result_slot * 8).unwrap();
                Ok(Scalar::Bytes)
            }
            ("to_utf8", [data]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err("bytes.to_utf8 expects bytes".into());
                }
                self.uses_text = true;
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, rax\n    call gak_native_utf8_box_valid\n    test eax, eax\n    jz gak_cstring_utf8\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]\n    call gak_alloc_str\n    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r10+8]\n    mov {}, QWORD PTR [r10]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]", input_slot * 8, self.arg0(), input_slot * 8, result_slot * 8, self.arg0(), input_slot * 8, self.arg1(), self.arg2(), result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("from_base64" | "from_base64_url", [text]) => {
                if self.expr(text, scope)? != Scalar::Str {
                    return Err(format!("bytes.{name} expects str"));
                }
                self.uses_text = true;
                let mode = u8::from(name == "from_base64_url");
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", input_slot * 8).unwrap();
                writeln!(
                    self.code,
                    "    mov {}, rax\n    xor {}, {}\n    xor {}, {}\n    mov {}, {mode}\n    call gak_native_base64_decode\n    cmp rax, -1\n    je gak_base64_invalid\n    cmp rax, -2\n    je gak_bytes_limit\n    test rax, rax\n    js gak_base64_invalid\n    call gak_alloc_bytes",
                    self.arg0(),
                    self.arg1(),
                    self.arg1(),
                    self.arg2(),
                    self.arg2(),
                    self.arg3()
                )
                .unwrap();
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rax+8]\n    mov {}, QWORD PTR [rax]\n    mov {}, {mode}\n    call gak_native_base64_decode\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_base64_invalid\n    mov rax, r10",
                    result_slot * 8,
                    self.arg0(),
                    input_slot * 8,
                    self.arg1(),
                    self.arg2(),
                    self.arg3(),
                    result_slot * 8
                )
                .unwrap();
                Ok(Scalar::Bytes)
            }
            ("from_hex", [text]) => {
                if self.expr(text, scope)? != Scalar::Str {
                    return Err("bytes.from_hex expects str".into());
                }
                let done = self.label();
                writeln!(self.code, "    call gak_from_hex\n    test edx, edx\n    jz {done}\n    cmp edx, 1\n    je gak_hex_invalid\n    cmp edx, 2\n    je gak_hex_odd\n    jmp gak_hex_limit\n{done}:").unwrap();
                Ok(Scalar::Bytes)
            }
            ("to_hex", [data]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err("bytes.to_hex expects bytes".into());
                }
                self.code
                    .push_str("    mov rdx, QWORD PTR [rax]\n    call gak_to_hex\n");
                Ok(Scalar::Str)
            }
            ("to_base64" | "to_base64_url", [data]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes"));
                }
                self.uses_text = true;
                let mode = u8::from(name == "to_base64_url");
                let input_slot = self.reserve_slot()?;
                let result_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rax]\n    cmp r10, 1048576\n    ja gak_bytes_limit",
                    input_slot * 8
                )
                .unwrap();
                if mode == 1 {
                    self.code.push_str("    mov rax, r10\n    shl rax, 2\n    add rax, 2\n    xor edx, edx\n    mov r11, 3\n    div r11\n");
                } else {
                    self.code.push_str("    lea rax, [r10+2]\n    xor edx, edx\n    mov r11, 3\n    div r11\n    shl rax, 2\n");
                }
                writeln!(
                    self.code,
                    "    call gak_alloc_str\n    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rax+8]\n    mov {}, {mode}\n    call gak_native_base64_encode\n    mov rax, QWORD PTR [rbp-{}]",
                    result_slot * 8,
                    self.arg0(),
                    input_slot * 8,
                    self.arg1(),
                    self.arg2(),
                    result_slot * 8
                )
                .unwrap();
                Ok(Scalar::Str)
            }
            ("at", [data, index]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err("bytes.at expects bytes".into());
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                if self.expr(index, scope)? != Scalar::Int {
                    return Err("bytes.at index must be i64".into());
                }
                writeln!(
                    self.code,
                    "    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    test rdx, rdx\n    js gak_bytes_index\n    cmp rdx, QWORD PTR [rax]\n    jae gak_bytes_index\n    call gak_bytes_at",
                    slot * 8
                )
                .unwrap();
                Ok(Scalar::Int)
            }
            ("find" | "contains", [data, needle]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes arguments"));
                }
                let data_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", data_slot * 8).unwrap();
                if self.expr(needle, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes arguments"));
                }
                self.uses_text = true;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_bytes_find\n    cmp rax, -2\n    je gak_text_search_alloc", self.arg0(), data_slot * 8, self.arg1()).unwrap();
                if name == "contains" {
                    self.code
                        .push_str("    cmp rax, -1\n    setne al\n    movzx eax, al\n");
                    Ok(Scalar::Bool)
                } else {
                    Ok(Scalar::Int)
                }
            }
            ("concat" | "xor" | "bit_and" | "bit_or", [left, right]) => {
                if self.expr(left, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes arguments"));
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                if self.expr(right, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes arguments"));
                }
                if name == "concat" {
                    writeln!(self.code, "    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rax]\n    add r10, QWORD PTR [rdx]\n    jc gak_bytes_limit\n    cmp r10, 1048576\n    ja gak_bytes_limit\n    call gak_bytes_concat", slot * 8).unwrap();
                } else {
                    let empty_key = if name == "xor" {
                        "gak_xor_empty_key"
                    } else {
                        "gak_bitwise_empty_key"
                    };
                    writeln!(self.code, "    cmp QWORD PTR [rax], 0\n    je {empty_key}\n    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    call gak_bytes_{name}", slot * 8).unwrap();
                }
                Ok(Scalar::Bytes)
            }
            ("rotate_left" | "rotate_right", [data, count]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err(format!("bytes.{name} expects bytes and i64"));
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err(format!("bytes.{name} expects bytes and i64"));
                }
                writeln!(
                    self.code,
                    "    cmp rax, 7\n    ja gak_rotate_count\n    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov r10d, {}\n    call gak_bytes_rotate",
                    slot * 8,
                    u8::from(name == "rotate_right")
                )
                .unwrap();
                Ok(Scalar::Bytes)
            }
            ("repeat", [data, count]) => {
                if self.expr(data, scope)? != Scalar::Bytes {
                    return Err("bytes.repeat expects bytes and i64".into());
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("bytes.repeat expects bytes and i64".into());
                }
                writeln!(self.code, "    test rax, rax\n    js gak_repeat_negative\n    cmp rax, 1048576\n    ja gak_repeat_count_limit\n    mov rdx, rax\n    mov rax, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rax]\n    imul r10, rdx\n    cmp r10, 1048576\n    ja gak_bytes_limit\n    call gak_bytes_repeat", slot * 8).unwrap();
                Ok(Scalar::Bytes)
            }
            ("pack", [value, encoding]) => {
                let kind = self.expr(value, scope)?;
                if !matches!(kind, Scalar::Int | Scalar::UInt) {
                    return Err("bytes.pack expects i64 or u64 value".into());
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(encoding, scope)? != Scalar::Str {
                    return Err("bytes.pack expects str encoding".into());
                }
                let encoding_slot = self.reserve_slot()?;
                writeln!(
                    self.code,
                    "    mov QWORD PTR [rbp-{}], rax",
                    encoding_slot * 8
                )
                .unwrap();
                let done = self.label();
                for (format, width, max, signed_bounds, instruction) in [
                    ("u8", 1, Some(255_u64), None, "mov BYTE PTR [rax+8], r10b"),
                    ("u16le", 2, Some(65535), None, "mov WORD PTR [rax+8], r10w"),
                    (
                        "u16be",
                        2,
                        Some(65535),
                        None,
                        "rol r10w, 8\n    mov WORD PTR [rax+8], r10w",
                    ),
                    (
                        "u24le",
                        3,
                        Some(0xff_ffff),
                        None,
                        "mov BYTE PTR [rax+8], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+9], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+10], r10b",
                    ),
                    (
                        "u24be",
                        3,
                        Some(0xff_ffff),
                        None,
                        "mov BYTE PTR [rax+10], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+9], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+8], r10b",
                    ),
                    (
                        "u32le",
                        4,
                        Some(u32::MAX as u64),
                        None,
                        "mov DWORD PTR [rax+8], r10d",
                    ),
                    (
                        "u32be",
                        4,
                        Some(u32::MAX as u64),
                        None,
                        "bswap r10d\n    mov DWORD PTR [rax+8], r10d",
                    ),
                    ("u64le", 8, None, None, "mov QWORD PTR [rax+8], r10"),
                    (
                        "u64be",
                        8,
                        None,
                        None,
                        "bswap r10\n    mov QWORD PTR [rax+8], r10",
                    ),
                    (
                        "i8",
                        1,
                        None,
                        Some((-128, 127)),
                        "mov BYTE PTR [rax+8], r10b",
                    ),
                    (
                        "i16le",
                        2,
                        None,
                        Some((-32768, 32767)),
                        "mov WORD PTR [rax+8], r10w",
                    ),
                    (
                        "i16be",
                        2,
                        None,
                        Some((-32768, 32767)),
                        "rol r10w, 8\n    mov WORD PTR [rax+8], r10w",
                    ),
                    (
                        "i24le",
                        3,
                        None,
                        Some((-8_388_608, 8_388_607)),
                        "mov BYTE PTR [rax+8], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+9], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+10], r10b",
                    ),
                    (
                        "i24be",
                        3,
                        None,
                        Some((-8_388_608, 8_388_607)),
                        "mov BYTE PTR [rax+10], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+9], r10b\n    shr r10, 8\n    mov BYTE PTR [rax+8], r10b",
                    ),
                    (
                        "i32le",
                        4,
                        None,
                        Some((i32::MIN as i64, i32::MAX as i64)),
                        "mov DWORD PTR [rax+8], r10d",
                    ),
                    (
                        "i32be",
                        4,
                        None,
                        Some((i32::MIN as i64, i32::MAX as i64)),
                        "bswap r10d\n    mov DWORD PTR [rax+8], r10d",
                    ),
                    (
                        "i64le",
                        8,
                        None,
                        Some((i64::MIN, i64::MAX)),
                        "mov QWORD PTR [rax+8], r10",
                    ),
                    (
                        "i64be",
                        8,
                        None,
                        Some((i64::MIN, i64::MAX)),
                        "bswap r10\n    mov QWORD PTR [rax+8], r10",
                    ),
                ] {
                    let next = self.label();
                    let label = self.literal(format)?;
                    writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{label}]\n    call gak_str_eq\n    test eax, eax\n    jz {next}", self.arg0(), encoding_slot * 8, self.arg1()).unwrap();
                    if let Some((min, max)) = signed_bounds {
                        if kind == Scalar::UInt {
                            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov r10, {max}\n    cmp rax, r10\n    ja gak_pack_range_{format}", value_slot * 8).unwrap();
                        } else if min != i64::MIN || max != i64::MAX {
                            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov r10, {min}\n    cmp rax, r10\n    jl gak_pack_range_{format}\n    mov r10, {max}\n    cmp rax, r10\n    jg gak_pack_range_{format}", value_slot * 8).unwrap();
                        }
                    } else if kind == Scalar::Int {
                        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    test rax, rax\n    js gak_pack_negative", value_slot * 8).unwrap();
                    }
                    if let Some(max) = max {
                        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov r10, {max}\n    cmp rax, r10\n    ja gak_pack_range_{format}", value_slot * 8).unwrap();
                    }
                    writeln!(self.code, "    mov eax, {width}\n    call gak_alloc_bytes\n    mov r10, QWORD PTR [rbp-{}]\n    {instruction}\n    jmp {done}\n{next}:", value_slot * 8).unwrap();
                }
                let uleb_next = self.label();
                let uleb_count = self.label();
                let uleb_emit = self.label();
                let uleb_last = self.label();
                let uleb_label = self.literal("uleb128")?;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{uleb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz {uleb_next}", self.arg0(), encoding_slot * 8, self.arg1()).unwrap();
                if kind == Scalar::Int {
                    writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_pack_negative", value_slot * 8).unwrap();
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11d, 1\n{uleb_count}:\n    shr r10, 7\n    jz {uleb_count}_done\n    inc r11\n    jmp {uleb_count}\n{uleb_count}_done:\n    mov rax, r11\n    call gak_alloc_bytes\n    mov r10, QWORD PTR [rbp-{}]\n    xor r11d, r11d\n{uleb_emit}:\n    mov rdx, r10\n    and edx, 127\n    shr r10, 7\n    test r10, r10\n    jz {uleb_last}\n    or dl, 128\n{uleb_last}:\n    mov BYTE PTR [rax+r11+8], dl\n    inc r11\n    test r10, r10\n    jnz {uleb_emit}\n    jmp {done}\n{uleb_next}:", value_slot * 8, value_slot * 8).unwrap();
                let sleb_next = self.label();
                let sleb_count = self.label();
                let sleb_count_negative = self.label();
                let sleb_ready = self.label();
                let sleb_emit = self.label();
                let sleb_emit_negative = self.label();
                let sleb_continue = self.label();
                let sleb_last = self.label();
                let sleb_label = self.literal("sleb128")?;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rip+{sleb_label}]\n    call gak_str_eq\n    test eax, eax\n    jz {sleb_next}", self.arg0(), encoding_slot * 8, self.arg1()).unwrap();
                if kind == Scalar::UInt {
                    writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_pack_range_sleb128", value_slot * 8).unwrap();
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    xor r11d, r11d\n{sleb_count}:\n    mov rdx, r10\n    and edx, 127\n    sar r10, 7\n    inc r11\n    test dl, 64\n    jnz {sleb_count_negative}\n    test r10, r10\n    jz {sleb_ready}\n    jmp {sleb_count}\n{sleb_count_negative}:\n    cmp r10, -1\n    jne {sleb_count}\n{sleb_ready}:\n    mov rax, r11\n    call gak_alloc_bytes\n    mov r10, QWORD PTR [rbp-{}]\n    xor r11d, r11d\n{sleb_emit}:\n    mov rdx, r10\n    and edx, 127\n    sar r10, 7\n    test dl, 64\n    jnz {sleb_emit_negative}\n    test r10, r10\n    jz {sleb_last}\n    jmp {sleb_continue}\n{sleb_emit_negative}:\n    cmp r10, -1\n    je {sleb_last}\n{sleb_continue}:\n    or dl, 128\n{sleb_last}:\n    mov BYTE PTR [rax+r11+8], dl\n    inc r11\n    test dl, 128\n    jnz {sleb_emit}\n    jmp {done}\n{sleb_next}:", value_slot * 8, value_slot * 8).unwrap();
                if kind == Scalar::Int {
                    writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    test rax, rax\n    js gak_pack_negative", value_slot * 8).unwrap();
                }
                writeln!(self.code, "    jmp gak_pack_encoding\n{done}:").unwrap();
                Ok(Scalar::Bytes)
            }
            _ => Err(format!("native bytes function {name} is not yet supported")),
        }
    }

    fn text_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        self.uses_text = true;
        match (name, args) {
            ("length" | "byte_length", [value]) => {
                if self.expr(value, scope)? != Scalar::Str {
                    return Err(format!("text.{name} expects str"));
                }
                if name == "byte_length" {
                    self.code.push_str("    mov rax, QWORD PTR [rax]\n");
                } else {
                    writeln!(
                        self.code,
                        "    mov {}, rax\n    call gak_native_text_length",
                        self.arg0()
                    )
                    .unwrap();
                }
                Ok(Scalar::Int)
            }
            ("repeat", [value, count]) => {
                if self.expr(value, scope)? != Scalar::Str {
                    return Err("text.repeat expects str and i64".into());
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("text.repeat expects str and i64".into());
                }
                let count_slot = self.reserve_slot()?;
                writeln!(self.code, "    test rax, rax\n    js gak_repeat_negative\n    cmp rax, 1048576\n    ja gak_repeat_count_limit\n    mov QWORD PTR [rbp-{}], rax\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r11]\n    imul r10, rax\n    jo gak_str_limit\n    cmp r10, 67108856\n    ja gak_str_limit\n    mov rax, r10\n    call gak_alloc_str", count_slot * 8, value_slot * 8).unwrap();
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rax+8]\n    call gak_native_text_repeat\n    mov rax, QWORD PTR [rbp-{}]", result_slot * 8, self.arg0(), value_slot * 8, self.arg1(), count_slot * 8, self.arg2(), result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("replace", [value, pattern, replacement]) => {
                let mut slots = Vec::with_capacity(3);
                for argument in [value, pattern, replacement] {
                    if self.expr(argument, scope)? != Scalar::Str {
                        return Err("text.replace expects str, str, str".into());
                    }
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push(slot);
                }
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    xor {}, {}\n    call gak_native_text_replace\n    cmp rax, -1\n    je gak_alloc_failure\n    cmp rax, -2\n    je gak_str_limit\n    cmp rax, -3\n    je gak_text_replace_pattern\n    call gak_alloc_str", self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8, self.arg3(), self.arg3()).unwrap();
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rax+8]\n    call gak_native_text_replace\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_alloc_failure\n    mov rax, r10", result_slot * 8, self.arg0(), slots[0] * 8, self.arg1(), slots[1] * 8, self.arg2(), slots[2] * 8, self.arg3(), result_slot * 8).unwrap();
                Ok(Scalar::Str)
            }
            ("split", [value, separator]) => {
                if self.expr(value, scope)? != Scalar::Str {
                    return Err("text.split expects str and str".into());
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(separator, scope)? != Scalar::Str {
                    return Err("text.split expects str and str".into());
                }
                let separator_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", separator_slot * 8).unwrap();
                let value_offset = value_slot * 8;
                let separator_offset = separator_slot * 8;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{value_offset}]\n    mov {}, QWORD PTR [rbp-{separator_offset}]\n    xor {}, {}\n    call gak_native_text_split_plan\n    cmp rax, -1\n    je gak_text_split_empty\n    cmp rax, -2\n    je gak_text_split_limit\n    cmp rax, -3\n    je gak_text_split_pattern\n    cmp rax, -4\n    je gak_text_search_alloc\n    call gak_alloc_list", self.arg0(), self.arg1(), self.arg2(), self.arg2()).unwrap();
                let list_slot = self.reserve_slot()?;
                let list_offset = list_slot * 8;
                writeln!(self.code, "    mov QWORD PTR [rbp-{list_offset}], rax\n    mov {}, QWORD PTR [rbp-{value_offset}]\n    mov {}, QWORD PTR [rbp-{separator_offset}]\n    lea {}, [rax+8]\n    call gak_native_text_split_plan\n    mov r10, QWORD PTR [rbp-{list_offset}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_text_search_alloc", self.arg0(), self.arg1(), self.arg2()).unwrap();
                let next_slot = self.reserve_slot()?;
                let index_slot = self.reserve_slot()?;
                let start_slot = self.reserve_slot()?;
                let length_slot = self.reserve_slot()?;
                let part_slot = self.reserve_slot()?;
                let next_offset = next_slot * 8;
                let index_offset = index_slot * 8;
                let start_offset = start_slot * 8;
                let length_offset = length_slot * 8;
                let part_offset = part_slot * 8;
                let loop_label = self.label();
                let done = self.label();
                writeln!(self.code, "    mov r11, QWORD PTR [rbp-{value_offset}]\n    mov r10, QWORD PTR [r11]\n    mov r11, QWORD PTR [rbp-{separator_offset}]\n    add r10, QWORD PTR [r11]\n    mov QWORD PTR [rbp-{next_offset}], r10\n    mov r10, QWORD PTR [rbp-{list_offset}]\n    mov r10, QWORD PTR [r10]\n    mov QWORD PTR [rbp-{index_offset}], r10\n{loop_label}:\n    mov r10, QWORD PTR [rbp-{index_offset}]\n    test r10, r10\n    jz {done}\n    dec r10\n    mov QWORD PTR [rbp-{index_offset}], r10\n    mov r11, QWORD PTR [rbp-{list_offset}]\n    mov r10, QWORD PTR [r11+r10*8+8]\n    mov QWORD PTR [rbp-{start_offset}], r10\n    mov rax, QWORD PTR [rbp-{next_offset}]\n    mov r11, QWORD PTR [rbp-{separator_offset}]\n    sub rax, QWORD PTR [r11]\n    sub rax, r10\n    mov QWORD PTR [rbp-{length_offset}], rax\n    call gak_alloc_str\n    mov QWORD PTR [rbp-{part_offset}], rax").unwrap();
                writeln!(self.code, "    lea {}, [rax+8]\n    mov r11, QWORD PTR [rbp-{value_offset}]\n    mov r10, QWORD PTR [rbp-{start_offset}]\n    lea {}, [r11+r10+8]\n    mov {}, QWORD PTR [rbp-{length_offset}]\n    call memcpy\n    mov r10, QWORD PTR [rbp-{list_offset}]\n    mov r11, QWORD PTR [rbp-{index_offset}]\n    mov rax, QWORD PTR [rbp-{part_offset}]\n    mov QWORD PTR [r10+r11*8+8], rax\n    mov r10, QWORD PTR [rbp-{start_offset}]\n    mov QWORD PTR [rbp-{next_offset}], r10\n    jmp {loop_label}\n{done}:\n    mov rax, QWORD PTR [rbp-{list_offset}]", self.arg0(), self.arg1(), self.arg2()).unwrap();
                Ok(Scalar::ListStr)
            }
            ("join", [parts, separator]) => {
                if self.expr(parts, scope)? != Scalar::ListStr {
                    return Err("text.join expects List<str> and str".into());
                }
                let parts_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", parts_slot * 8).unwrap();
                if self.expr(separator, scope)? != Scalar::Str {
                    return Err("text.join expects List<str> and str".into());
                }
                let separator_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", separator_slot * 8).unwrap();
                let parts_offset = parts_slot * 8;
                let separator_offset = separator_slot * 8;
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{parts_offset}]\n    mov {}, QWORD PTR [rbp-{separator_offset}]\n    xor {}, {}\n    call gak_native_text_join\n    cmp rax, -1\n    je gak_str_limit\n    cmp rax, -2\n    je gak_text_join_limit\n    call gak_alloc_str", self.arg0(), self.arg1(), self.arg2(), self.arg2()).unwrap();
                let result_slot = self.reserve_slot()?;
                let result_offset = result_slot * 8;
                writeln!(self.code, "    mov QWORD PTR [rbp-{result_offset}], rax\n    mov {}, QWORD PTR [rbp-{parts_offset}]\n    mov {}, QWORD PTR [rbp-{separator_offset}]\n    lea {}, [rax+8]\n    call gak_native_text_join\n    mov r10, QWORD PTR [rbp-{result_offset}]\n    cmp rax, QWORD PTR [r10]\n    jne gak_alloc_failure\n    mov rax, r10", self.arg0(), self.arg1(), self.arg2()).unwrap();
                Ok(Scalar::Str)
            }
            ("find" | "contains" | "starts_with" | "ends_with", [value, needle]) => {
                if self.expr(value, scope)? != Scalar::Str {
                    return Err(format!("text.{name} expects str arguments"));
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(needle, scope)? != Scalar::Str {
                    return Err(format!("text.{name} expects str arguments"));
                }
                let helper = if name == "contains" { "find" } else { name };
                writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, rax\n    call gak_native_text_{helper}", self.arg0(), value_slot * 8, self.arg1()).unwrap();
                if matches!(name, "find" | "contains") {
                    self.code
                        .push_str("    cmp rax, -2\n    je gak_text_search_alloc\n");
                }
                if name == "contains" {
                    self.code
                        .push_str("    cmp rax, -1\n    setne al\n    movzx eax, al\n");
                } else if name != "find" {
                    self.code.push_str("    movzx eax, al\n");
                }
                Ok(if name == "find" {
                    Scalar::Int
                } else {
                    Scalar::Bool
                })
            }
            ("slice", [value, start, count]) => {
                if self.expr(value, scope)? != Scalar::Str {
                    return Err("text.slice expects str, i64, i64".into());
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if self.expr(start, scope)? != Scalar::Int {
                    return Err("text.slice expects str, i64, i64".into());
                }
                let start_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", start_slot * 8).unwrap();
                if self.expr(count, scope)? != Scalar::Int {
                    return Err("text.slice expects str, i64, i64".into());
                }
                self.emit_text_slice(value_slot, start_slot, "gak_text_slice_range")
            }
            _ => Err(format!(
                "unknown native text function or wrong arguments: {name}"
            )),
        }
    }

    fn emit_text_slice(
        &mut self,
        value_slot: usize,
        start_slot: usize,
        bounds_error: &str,
    ) -> Result<Scalar, String> {
        self.uses_text = true;
        let count_slot = self.reserve_slot()?;
        let length_slot = self.reserve_slot()?;
        let begin_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    lea {}, [rbp-{}]\n    call gak_native_text_slice_bounds\n    test eax, eax\n    jz {bounds_error}", count_slot * 8, self.arg0(), value_slot * 8, self.arg1(), start_slot * 8, self.arg2(), count_slot * 8, self.arg3(), begin_slot * 8).unwrap();
        writeln!(self.code, "    mov r11, QWORD PTR [rbp-{}]\n    cmp r11, 67108856\n    ja gak_str_limit\n    lea r8, [r11+8]\n    mov r9, QWORD PTR [rip+gak_str_bytes]\n    add r9, r8\n    jc gak_str_limit\n    cmp r9, 67108864\n    ja gak_str_limit\n    mov rax, r11\n    call gak_alloc_str", length_slot * 8).unwrap();
        let result_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    lea {}, [rax+8]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r11+r10+8]\n    mov {}, QWORD PTR [rbp-{}]\n    call memcpy\n    mov rax, QWORD PTR [rbp-{}]", result_slot * 8, self.arg0(), value_slot * 8, begin_slot * 8, self.arg1(), self.arg2(), length_slot * 8, result_slot * 8).unwrap();
        Ok(Scalar::Str)
    }

    fn iter_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if name != "range" || !(1..=3).contains(&args.len()) {
            return Err(format!(
                "unknown native iter function or wrong arguments: {name}"
            ));
        }
        let start_slot = self.reserve_slot()?;
        let end_slot = self.reserve_slot()?;
        let step_slot = self.reserve_slot()?;
        if args.len() >= 2 {
            if self.expr_expected(&args[0], scope, Some(Scalar::Int))? != Scalar::Int {
                return Err("range start must be i64".into());
            }
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", start_slot * 8).unwrap();
        } else {
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], 0", start_slot * 8).unwrap();
        }
        let end_arg = if args.len() == 1 { &args[0] } else { &args[1] };
        if self.expr_expected(end_arg, scope, Some(Scalar::Int))? != Scalar::Int {
            return Err("range end must be i64".into());
        }
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", end_slot * 8).unwrap();
        if args.len() == 3 {
            if self.expr_expected(&args[2], scope, Some(Scalar::Int))? != Scalar::Int {
                return Err("range step must be i64".into());
            }
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", step_slot * 8).unwrap();
        } else {
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], 1", step_slot * 8).unwrap();
        }
        let empty = self.label();
        let ready = self.label();
        let count_ready = self.label();
        let copy = self.label();
        let done = self.label();
        let forward = self.label();
        let span_ready = self.label();
        let start_offset = start_slot * 8;
        let end_offset = end_slot * 8;
        let step_offset = step_slot * 8;
        writeln!(self.code, "    mov rax, QWORD PTR [rbp-{start_offset}]\n    test rax, rax\n    js gak_range_start\n    mov r10, QWORD PTR [rbp-{end_offset}]\n    test r10, r10\n    js gak_range_end\n    mov r11, QWORD PTR [rbp-{step_offset}]\n    test r11, r11\n    jz gak_range_step\n    jns {forward}\n    cmp rax, r10\n    jle {empty}\n    sub rax, r10\n    neg r11\n    jmp {span_ready}\n{forward}:\n    cmp rax, r10\n    jge {empty}\n    sub r10, rax\n    mov rax, r10\n{span_ready}:\n    xor edx, edx\n    div r11\n    test rdx, rdx\n    jz {count_ready}\n    inc rax\n{count_ready}:\n    cmp rax, {MAX_RANGE_ITEMS}\n    ja gak_range_limit\n    jmp {ready}\n{empty}:\n    xor eax, eax\n{ready}:\n    call gak_alloc_list\n    mov r10, QWORD PTR [rbp-{start_offset}]\n    xor r11d, r11d\n    mov rcx, QWORD PTR [rax]\n{copy}:\n    cmp r11, rcx\n    jae {done}\n    mov QWORD PTR [rax+r11*8+8], r10\n    add r10, QWORD PTR [rbp-{step_offset}]\n    inc r11\n    jmp {copy}\n{done}:").unwrap();
        Ok(Scalar::Offsets)
    }

    fn list_call(
        &mut self,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        match (name, args) {
            ("count", [list]) => {
                let kind = self.expr(list, scope)?;
                if kind == Scalar::PythonDynamic {
                    writeln!(self.code, "    mov {}, rax\n    xor {}, {}\n    mov {}, 1\n    call gak_python_dynamic_list_op", self.arg0(), self.arg1(), self.arg1(), self.arg2()).unwrap();
                    self.python_check();
                    self.python_unbox(Scalar::Int)?;
                    return Ok(Scalar::Int);
                }
                if kind.element().is_none() && kind != Scalar::ListEmpty {
                    return Err("list.count needs a List value".into());
                }
                self.code.push_str("    mov rax, QWORD PTR [rax]\n");
                Ok(Scalar::Int)
            }
            ("contains" | "index_of", [list, value]) => {
                let position = name == "index_of";
                let list_kind = self.expr(list, scope)?;
                let list_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", list_slot * 8).unwrap();
                let value_kind = self.expr(value, scope)?;
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if list_kind == Scalar::PythonDynamic || value_kind == Scalar::PythonDynamic {
                    return self.dynamic_list_pair(list_slot, list_kind, value_slot, value_kind,
                        if position { 5 } else { 4 },
                        if position { Scalar::Int } else { Scalar::Bool });
                }
                let element = match list_kind {
                    Scalar::ListInt => Some(Scalar::Int),
                    Scalar::ListUInt => Some(Scalar::UInt),
                    Scalar::ListBool => Some(Scalar::Bool),
                    Scalar::ListStr => Some(Scalar::Str),
                    Scalar::ListBytes => Some(Scalar::Bytes),
                    Scalar::ListEmpty => None,
                    _ => return Err(format!("list.{name} needs a scalar List")),
                };
                if !matches!(value_kind, Scalar::Int | Scalar::UInt | Scalar::Bool | Scalar::Str | Scalar::Bytes)
                    || element.is_some_and(|kind| kind != value_kind)
                {
                    return Err(format!("list.{name} value has the wrong type"));
                }
                if element.is_none() {
                    self.code.push_str(if position { "    mov rax, -1\n" } else { "    xor eax, eax\n" });
                    return Ok(if position { Scalar::Int } else { Scalar::Bool });
                }
                let index_slot = self.reserve_slot()?;
                let loop_label = self.label();
                let found = self.label();
                let absent = self.label();
                let done = self.label();
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov QWORD PTR [rbp-{}], 0\n{loop_label}:\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    cmp r11, QWORD PTR [r10]\n    jae {absent}", value_slot * 8, index_slot * 8, list_slot * 8, index_slot * 8).unwrap();
                if matches!(value_kind, Scalar::Str | Scalar::Bytes) {
                    writeln!(self.code, "    mov {}, QWORD PTR [r10+r11*8+8]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_str_eq\n    test eax, eax\n    jnz {found}", self.arg0(), self.arg1(), value_slot * 8).unwrap();
                } else {
                    writeln!(self.code, "    mov rax, QWORD PTR [r10+r11*8+8]\n    cmp rax, QWORD PTR [rbp-{}]\n    je {found}", value_slot * 8).unwrap();
                }
                let found_value = if position {
                    format!("mov rax, QWORD PTR [rbp-{}]", index_slot * 8)
                } else {
                    "mov eax, 1".into()
                };
                let absent_value = if position { "mov rax, -1" } else { "xor eax, eax" };
                writeln!(self.code, "    inc QWORD PTR [rbp-{}]\n    jmp {loop_label}\n{found}:\n    {found_value}\n    jmp {done}\n{absent}:\n    {absent_value}\n{done}:", index_slot * 8).unwrap();
                Ok(if position { Scalar::Int } else { Scalar::Bool })
            }
            ("append", [list, value]) => {
                let list_kind = self.expr(list, scope)?;
                let list_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", list_slot * 8).unwrap();
                let value_kind = self.expr(value, scope)?;
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if list_kind == Scalar::PythonDynamic || value_kind == Scalar::PythonDynamic {
                    return self.dynamic_list_pair(list_slot, list_kind, value_slot, value_kind, 2,
                        Scalar::PythonDynamic);
                }
                if list_kind.element().is_none() && list_kind != Scalar::ListEmpty {
                    return Err("list.append needs a List value".into());
                }
                let result_kind = if list_kind == Scalar::ListEmpty {
                    Scalar::list_of(value_kind)?
                } else if list_kind.element() == Some(value_kind) {
                    list_kind
                } else {
                    return Err("list.append element has the wrong type".into());
                };
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]\n    add rax, 1\n    call gak_alloc_list\n    mov QWORD PTR [rbp-{}], rax", value_slot * 8, list_slot * 8, result_slot * 8).unwrap();
                self.copy_list_items(result_slot, list_slot, 0);
                writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10]\n    mov r11, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+r10*8+8], r11", result_slot * 8, list_slot * 8, value_slot * 8).unwrap();
                Ok(result_kind)
            }
            ("concat", [left, right]) => {
                let left_kind = self.expr(left, scope)?;
                let left_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", left_slot * 8).unwrap();
                let right_kind = self.expr(right, scope)?;
                let right_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", right_slot * 8).unwrap();
                if left_kind == Scalar::PythonDynamic || right_kind == Scalar::PythonDynamic {
                    return self.dynamic_list_pair(left_slot, left_kind, right_slot, right_kind, 3,
                        Scalar::PythonDynamic);
                }
                if (left_kind.element().is_none() && left_kind != Scalar::ListEmpty)
                    || (right_kind.element().is_none() && right_kind != Scalar::ListEmpty) {
                    return Err("list.concat needs List values".into());
                }
                let result_kind = if left_kind == Scalar::ListEmpty {
                    right_kind
                } else if right_kind == Scalar::ListEmpty || left_kind == right_kind {
                    left_kind
                } else {
                    return Err("list.concat values have different element types".into());
                };
                let result_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov rax, QWORD PTR [r10]\n    mov r10, QWORD PTR [rbp-{}]\n    add rax, QWORD PTR [r10]\n    call gak_alloc_list\n    mov QWORD PTR [rbp-{}], rax", left_slot * 8, right_slot * 8, result_slot * 8).unwrap();
                self.copy_list_items(result_slot, left_slot, 0);
                self.copy_list_items(result_slot, right_slot, left_slot);
                writeln!(
                    self.code,
                    "    mov rax, QWORD PTR [rbp-{}]",
                    result_slot * 8
                )
                .unwrap();
                Ok(result_kind)
            }
            _ => Err(format!("unknown native list function {name}")),
        }
    }

    fn dynamic_list_pair(&mut self, left_slot: usize, left_kind: Scalar,
                         right_slot: usize, right_kind: Scalar, operation: u8,
                         result_kind: Scalar) -> Result<Scalar, String> {
        for (slot, kind) in [(left_slot, left_kind), (right_slot, right_kind)] {
            if kind != Scalar::PythonDynamic {
                writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", slot * 8).unwrap();
                self.python_box(kind)?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
            }
        }
        writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {operation}\n    call gak_python_dynamic_list_op", self.arg0(), left_slot * 8,
            self.arg1(), right_slot * 8, self.arg2()).unwrap();
        self.python_check();
        if result_kind != Scalar::PythonDynamic {
            self.python_unbox(result_kind)?;
        }
        Ok(result_kind)
    }

    fn copy_list_items(&mut self, dest_slot: usize, source_slot: usize, offset_slot: usize) {
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r10+8]\n    mov r10, QWORD PTR [rbp-{}]\n    lea {}, [r10+8]\n    mov r10, QWORD PTR [r10]\n    shl r10, 3\n    mov {}, r10", dest_slot * 8, self.arg0(), source_slot * 8, self.arg1(), if self.windows { "r8" } else { "rdx" }).unwrap();
        if offset_slot != 0 {
            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r10, QWORD PTR [r10]\n    lea {}, [{}+r10*8]", offset_slot * 8, self.arg0(), self.arg0()).unwrap();
        }
        self.code.push_str("    call memcpy\n");
    }

    fn method_call(
        &mut self,
        receiver: &Expr,
        method: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        let Scalar::Record(id) = self.expr(receiver, scope)? else {
            return Err(format!("method {method} needs a class value"));
        };
        let record = self.records.get(&id).ok_or("unknown class type")?;
        let key = (
            record.module.clone(),
            syntax::class_method_key(&record.name, method),
        );
        if !self.functions.contains_key(&key) {
            return Err(format!("unknown method {method} on {}", record.name));
        }
        let slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
        let temporary = format!("__galeikan_receiver_{slot}");
        let mut method_scope = scope.clone();
        method_scope.insert(
            temporary.clone(),
            Binding {
                slot,
                kind: Scalar::Record(id),
                mutable: false,
            },
        );
        let mut method_args = Vec::with_capacity(args.len() + 1);
        method_args.push(Expr::variable(temporary, receiver.line, receiver.col));
        method_args.extend_from_slice(args);
        self.function_call_resolved(key, method, &method_args, &method_scope)
    }

    fn function_call_resolved(
        &mut self,
        key: (PathBuf, String),
        name: &str,
        args: &[Expr],
        caller_scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        if let Some(id) = self.record_lookup.get(&key).copied() {
            return self.record_constructor(id, name, args, caller_scope);
        }
        let function = self
            .functions
            .get(&key)
            .cloned()
            .ok_or_else(|| format!("native function {name} is unavailable"))?;
        let expected_type = function
            .result_type
            .as_deref()
            .map(|annotation| self.type_name(&function.module, annotation))
            .transpose()?;
        let result_type = expected_type.filter(|kind| matches!(kind, Scalar::Result(_)));
        if function.params.len() != args.len() {
            return Err(format!(
                "{name} expects {} arguments",
                function.params.len()
            ));
        }
        if let Some(frame) = self
            .active_frames
            .iter()
            .rev()
            .find(|frame| frame.key == key)
            .cloned()
        {
            return self.recursive_call(&frame, &function, name, args, caller_scope);
        }
        if self.active_calls.len() >= 64 {
            return Err("native inline call depth exceeds 64".into());
        }
        let mut locals = if function.module == self.root_module {
            self.root_scope.clone()
        } else {
            self.module_scopes
                .get(&function.module)
                .cloned()
                .unwrap_or_default()
        };
        let mut param_slots = Vec::with_capacity(args.len());
        for (param, arg) in function.params.iter().zip(args) {
            let expected = param
                .annotation
                .as_deref()
                .map(|annotation| self.type_name(&function.module, annotation))
                .transpose()?;
            let kind = self.expr_expected(arg, caller_scope, expected)?;
            if let Some(annotation) = &param.annotation {
                if !self.type_name(&function.module, annotation)?.accepts(kind) {
                    return Err(format!(
                        "{name}: parameter {} expects {annotation}",
                        param.name
                    ));
                }
            }
            let slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
            locals.insert(
                param.name.clone(),
                Binding {
                    slot,
                    kind: if let Some(annotation) = &param.annotation {
                        self.type_name(&function.module, annotation)?
                    } else {
                        kind
                    },
                    mutable: false,
                },
            );
            param_slots.push((slot, locals[&param.name].kind));
        }
        let body_label = self.label();
        let after_label = self.label();
        let call_reserve = if self.windows { 40 } else { 8 };
        writeln!(self.code, "    call {body_label}\n    jmp {after_label}\n{body_label}:\n    sub rsp, {call_reserve}").unwrap();
        let (stack_slot, depth_slot, base_slot) = if result_type.is_some() {
            let stack = self.reserve_slot()?;
            let depth = self.reserve_slot()?;
            let base = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rsp\n    mov r10, QWORD PTR [rip+gak_call_depth]\n    mov QWORD PTR [rbp-{}], r10\n    mov QWORD PTR [rbp-{}], rbp", stack * 8, depth * 8, base * 8).unwrap();
            (Some(stack), Some(depth), Some(base))
        } else {
            (None, None, None)
        };
        self.active_calls.push(key);
        self.active_frames.push(ActiveFrame {
            key: self.active_calls.last().unwrap().clone(),
            body_label,
            params: param_slots,
            return_kind: expected_type,
        });
        let caller_module = std::mem::replace(&mut self.active_module, function.module.clone());
        let kind = match &function.body {
            FunctionBody::Expression(expr) => {
                if result_type.is_some() {
                    let return_label = self.label();
                    self.return_contexts.push(ReturnContext {
                        label: return_label.clone(),
                        types: Vec::new(),
                        result_type,
                        expected_scalar: expected_type,
                        error_depth: self.error_prefixes.len(),
                        stack_slot,
                        depth_slot,
                        base_slot,
                    });
                    let expression_start = self.code.len();
                    let kind = self.result_return_expr(expr, &locals, expected_type)?;
                    let kind = self.normalize_result_return(kind, result_type)?;
                    self.capture_runtime_errors(expression_start)?;
                    self.return_contexts.pop();
                    writeln!(self.code, "{return_label}:").unwrap();
                    kind
                } else {
                    self.expr_expected(expr, &locals, expected_type)?
                }
            }
            FunctionBody::Block(steps, result) => {
                let return_label = self.label();
                self.return_contexts.push(ReturnContext {
                    label: return_label,
                    types: Vec::new(),
                    result_type,
                    expected_scalar: expected_type,
                    error_depth: self.error_prefixes.len(),
                    stack_slot,
                    depth_slot,
                    base_slot,
                });
                for step in steps {
                    self.tick();
                    self.block_step(step, &mut locals)?;
                }
                let fallback_start = self.code.len();
                let fallback_kind = result
                    .as_ref()
                    .map(|expr| self.result_return_expr(expr, &locals, expected_type))
                    .transpose()?;
                let fallback_kind = fallback_kind
                    .map(|kind| self.normalize_result_return(kind, result_type))
                    .transpose()?;
                self.capture_runtime_errors(fallback_start)?;
                let context = self.return_contexts.pop().unwrap();
                let mut kind = fallback_kind
                    .or_else(|| context.types.first().copied())
                    .ok_or_else(|| format!("{name}: function has no return value"))?;
                for returned in context.types {
                    kind = kind
                        .merge(returned)
                        .ok_or_else(|| format!("{name}: return paths have different types"))?;
                }
                if fallback_kind.is_none() {
                    self.code.push_str("    ud2\n");
                }
                writeln!(self.code, "{}:", context.label).unwrap();
                kind
            }
        };
        let kind = if let Some(annotation) = &function.result_type {
            let expected = expected_type.unwrap();
            if !expected.accepts(kind) {
                return Err(format!("{name}: return value expects {annotation}"));
            }
            expected
        } else {
            kind
        };
        self.active_calls.pop();
        self.active_frames.pop();
        self.active_module = caller_module;
        writeln!(
            self.code,
            "    mov QWORD PTR [rbp-16], rax\n    call gak_native_stack_guard\n    cmp QWORD PTR [rbp-8], rax\n    jne gak_native_stack_fail\n    mov rax, QWORD PTR [rbp-16]\n    add rsp, {call_reserve}\n    ret\n{after_label}:"
        )
        .unwrap();
        self.ensure_size()?;
        Ok(kind)
    }

    fn recursive_call(
        &mut self,
        frame: &ActiveFrame,
        function: &NativeFunction,
        name: &str,
        args: &[Expr],
        scope: &HashMap<String, Binding>,
    ) -> Result<Scalar, String> {
        let result = frame.return_kind.ok_or_else(|| {
            format!("native recursive function {name} needs a declared return type")
        })?;
        let mut arguments = Vec::with_capacity(args.len());
        for ((param, (target, expected)), arg) in
            function.params.iter().zip(&frame.params).zip(args)
        {
            let actual = self.expr_expected(arg, scope, Some(*expected))?;
            if !expected.accepts(actual) {
                return Err(format!(
                    "{name}: parameter {} has the wrong type",
                    param.name
                ));
            }
            let slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
            arguments.push((*target, slot));
        }
        let copy_slots = self.slots;
        let copy = self.label();
        let copied = self.label();
        self.code.push_str("    mov r10, QWORD PTR [rip+gak_call_depth]\n    cmp r10, 64\n    jae gak_call_depth_error\n    mov r10, QWORD PTR [rip+gak_main_rbp]\n    sub r10, rsp\n    add r10, gak_frame_reserve+48\n    cmp r10, 524288\n    jae gak_call_stack_error\n    add QWORD PTR [rip+gak_call_depth], 1\n    push rbp\n    mov rbp, rsp\n");
        self.reserve_stack("gak_frame_reserve+8");
        writeln!(self.code, "    mov r10, QWORD PTR [rbp]\n    sub r10, 8\n    lea r11, [rbp-8]\n    mov ecx, {copy_slots}\n{copy}:\n    test ecx, ecx\n    jz {copied}\n    mov rax, QWORD PTR [r10]\n    mov QWORD PTR [r11], rax\n    sub r10, 8\n    sub r11, 8\n    dec ecx\n    jmp {copy}\n{copied}:").unwrap();
        for (target, source) in arguments {
            writeln!(self.code, "    mov r10, QWORD PTR [rbp]\n    mov r11, QWORD PTR [r10-{}]\n    mov QWORD PTR [rbp-{}], r11", source * 8, target * 8).unwrap();
        }
        writeln!(
            self.code,
            "    call {}\n    mov QWORD PTR [rbp-16], rax\n    call gak_native_stack_guard\n    cmp QWORD PTR [rbp-8], rax\n    jne gak_native_stack_fail\n    mov rax, QWORD PTR [rbp-16]\n    mov rsp, rbp\n    pop rbp\n    sub QWORD PTR [rip+gak_call_depth], 1",
            frame.body_label
        )
        .unwrap();
        Ok(result)
    }

    fn result_return_expr(
        &mut self,
        expr: &Expr,
        scope: &HashMap<String, Binding>,
        expected: Option<Scalar>,
    ) -> Result<Scalar, String> {
        if matches!(expected, Some(Scalar::Result(_))) {
            self.expr(expr, scope)
        } else {
            self.expr_expected(expr, scope, expected)
        }
    }

    fn normalize_result_return(
        &mut self,
        actual: Scalar,
        expected: Option<Scalar>,
    ) -> Result<Scalar, String> {
        let Some(Scalar::Result(inner)) = expected else {
            return Ok(actual);
        };
        let result = Scalar::Result(inner);
        if let (Some(expected_value), Scalar::Result(Some(ResultValue::PythonDynamic))) = (inner, actual) {
            if expected_value != ResultValue::PythonDynamic {
                self.python_result_unbox(expected_value, true)?;
                return Ok(result);
            }
        }
        if let (Some(expected_value), Scalar::PythonDynamic) = (inner, actual) {
            if expected_value != ResultValue::PythonDynamic {
                self.python_return_unbox(expected_value.scalar())?;
            }
            self.code.push_str("    xor edx, edx\n    call gak_alloc_result\n");
            return Ok(result);
        }
        if result.accepts(actual) {
            return Ok(result);
        }
        if inner.is_some_and(|value| value.scalar().accepts(actual)) {
            self.code
                .push_str("    xor edx, edx\n    call gak_alloc_result\n");
            return Ok(result);
        }
        Err("native Result return value has the wrong type".into())
    }

    fn expr(&mut self, expr: &Expr, scope: &HashMap<String, Binding>) -> Result<Scalar, String> {
        match &expr.kind {
            ExprKind::List(items) => {
                if items.len() > MAX_RANGE_ITEMS as usize {
                    return Err(format!("list exceeds {MAX_RANGE_ITEMS} items"));
                }
                let mut slots = Vec::with_capacity(items.len());
                for item in items {
                    let kind = self.expr(item, scope)?;
                    let slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                    slots.push((slot, kind));
                }
                let dynamic = slots.iter().any(|(_, kind)| *kind == Scalar::PythonDynamic);
                if dynamic {
                    for &(slot, kind) in &slots {
                        if kind != Scalar::PythonDynamic {
                            if !matches!(kind, Scalar::Int | Scalar::UInt | Scalar::Bool | Scalar::Str | Scalar::Bytes) {
                                return Err("nested lists and Result values are not supported as list elements".into());
                            }
                            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", slot * 8).unwrap();
                            self.python_box(kind)?;
                            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                        }
                    }
                } else {
                    let mut element = None;
                    for &(_, kind) in &slots {
                        if let Some(previous) = element {
                            if previous != kind {
                                return Err("list elements must have one type".into());
                            }
                        } else {
                            Scalar::list_of(kind)?;
                            element = Some(kind);
                        }
                    }
                }
                writeln!(
                    self.code,
                    "    mov rax, {}\n    call gak_alloc_list",
                    items.len()
                )
                .unwrap();
                for (index, &(slot, _)) in slots.iter().enumerate() {
                    writeln!(
                        self.code,
                        "    mov r10, QWORD PTR [rbp-{}]\n    mov QWORD PTR [rax+{}], r10",
                        slot * 8,
                        (index + 1) * 8
                    )
                    .unwrap();
                }
                if dynamic {
                    writeln!(self.code, "    mov {}, rax\n    call gak_python_dynamic_list", self.arg0()).unwrap();
                    self.python_check();
                    Ok(Scalar::PythonDynamic)
                } else {
                    match slots.first() {
                        Some((_, kind)) => Scalar::list_of(*kind),
                        None => Ok(Scalar::ListEmpty),
                    }
                }
            }
            ExprKind::Index(list, index) => {
                let list_kind = self.expr(list, scope)?;
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                if self.expr_expected(index, scope, Some(Scalar::Int))? != Scalar::Int {
                    return Err("index must be i64".into());
                }
                match list_kind {
                    Scalar::PythonDynamic => {
                        writeln!(self.code, "    mov {}, rax\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_python_dynamic_index", self.arg1(), self.arg0(), slot * 8).unwrap();
                        self.python_check();
                        Ok(Scalar::PythonDynamic)
                    }
                    Scalar::Str => {
                        let index_slot = self.reserve_slot()?;
                        writeln!(
                            self.code,
                            "    mov QWORD PTR [rbp-{}], rax\n    mov rax, 1",
                            index_slot * 8
                        )
                        .unwrap();
                        self.emit_text_slice(slot, index_slot, "gak_text_index")
                    }
                    Scalar::Bytes => {
                        writeln!(self.code, "    test rax, rax\n    js gak_bytes_index\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jae gak_bytes_index\n    movzx eax, BYTE PTR [r10+rax+8]", slot * 8).unwrap();
                        Ok(Scalar::Int)
                    }
                    Scalar::Source => {
                        writeln!(self.code, "    test rax, rax\n    js gak_bytes_index\n    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [r10+24]\n    sub r11, QWORD PTR [r10+16]\n    cmp rax, r11\n    jae gak_bytes_index\n    add rax, QWORD PTR [r10+16]\n    mov r10, QWORD PTR [r10]\n    movzx eax, BYTE PTR [r10+rax+8]", slot * 8).unwrap();
                        Ok(Scalar::Int)
                    }
                    kind => {
                        let (element, index_error) = match kind {
                            Scalar::Offsets => (Scalar::Int, "gak_offset_index"),
                            Scalar::Regions => (Scalar::Region, "gak_region_index"),
                            _ => (
                                kind.element().ok_or("native indexing needs a typed List, Offsets, Regions, bytes, Source, or str value")?,
                                "gak_list_index",
                            ),
                        };
                        writeln!(self.code, "    test rax, rax\n    js {index_error}\n    mov r10, QWORD PTR [rbp-{}]\n    cmp rax, QWORD PTR [r10]\n    jae {index_error}\n    mov rax, QWORD PTR [r10+rax*8+8]", slot * 8).unwrap();
                        Ok(element)
                    }
                }
            }
            ExprKind::Slice(value, start, end) => {
                let kind = self.expr(value, scope)?;
                if !matches!(
                    kind,
                    Scalar::Bytes
                        | Scalar::Source
                        | Scalar::Str
                        | Scalar::PythonDynamic
                        | Scalar::Offsets
                        | Scalar::Regions
                        | Scalar::ListEmpty
                ) && kind.element().is_none()
                {
                    return Err(
                        "native slicing expects List, Offsets, Regions, bytes, Source, or str"
                            .into(),
                    );
                }
                let value_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", value_slot * 8).unwrap();
                if let Some(start) = start {
                    if self.expr_expected(start, scope, Some(Scalar::Int))? != Scalar::Int {
                        return Err("slice start must be i64".into());
                    }
                } else {
                    self.code.push_str("    xor eax, eax\n");
                }
                let start_slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", start_slot * 8).unwrap();
                if let Some(end) = end {
                    if self.expr_expected(end, scope, Some(Scalar::Int))? != Scalar::Int {
                        return Err("slice end must be i64".into());
                    }
                } else {
                    writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", value_slot * 8).unwrap();
                    match kind {
                        Scalar::PythonDynamic => self.code.push_str("    mov rax, -1\n"),
                        Scalar::Source => self.code.push_str("    mov r10, QWORD PTR [rax+24]\n    sub r10, QWORD PTR [rax+16]\n    mov rax, r10\n"),
                        Scalar::Str => {
                            self.uses_text = true;
                            writeln!(self.code, "    mov {}, rax\n    call gak_native_text_length", self.arg0()).unwrap();
                        }
                        _ => self.code.push_str("    mov rax, QWORD PTR [rax]\n"),
                    }
                }
                if kind == Scalar::PythonDynamic {
                    if end.is_some() {
                        self.code.push_str("    test rax, rax\n    js gak_slice_end\n");
                    }
                    let end_slot = self.reserve_slot()?;
                    writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, QWORD PTR [rbp-{}]\n    call gak_python_dynamic_slice", end_slot * 8, self.arg0(), value_slot * 8, self.arg1(), start_slot * 8, self.arg2(), end_slot * 8).unwrap();
                    self.python_check();
                    return Ok(Scalar::PythonDynamic);
                }
                writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    test r10, r10\n    js gak_slice_start\n    test rax, rax\n    js gak_slice_end\n    cmp r10, rax\n    ja gak_slice_bounds\n    mov r11, QWORD PTR [rbp-{}]", start_slot * 8, value_slot * 8).unwrap();
                if kind == Scalar::Str {
                    self.code.push_str("    sub rax, r10\n");
                    self.emit_text_slice(value_slot, start_slot, "gak_slice_bounds")?;
                } else if kind == Scalar::Bytes {
                    self.code.push_str("    cmp rax, QWORD PTR [r11]\n    ja gak_slice_bounds\n    mov rdx, r10\n    mov r10, rax\n    sub r10, rdx\n    mov rax, r11\n    call gak_bytes_extract\n");
                } else if kind == Scalar::Source {
                    self.code.push_str("    mov r9, QWORD PTR [r11+24]\n    sub r9, QWORD PTR [r11+16]\n    cmp rax, r9\n    ja gak_slice_bounds\n    mov rdx, r11\n    mov r8, QWORD PTR [rdx+32]\n    cmp r8, 64\n    jae gak_source_depth\n    inc r8\n    add r10, QWORD PTR [rdx+16]\n    mov r11, rax\n    add r11, QWORD PTR [rdx+16]\n    mov rax, QWORD PTR [rdx]\n    call gak_alloc_source\n");
                } else {
                    self.code.push_str("    cmp rax, QWORD PTR [r11]\n    ja gak_slice_bounds\n    sub rax, r10\n    call gak_alloc_list\n");
                    let result_slot = self.reserve_slot()?;
                    writeln!(
                        self.code,
                        "    mov QWORD PTR [rbp-{}], rax",
                        result_slot * 8
                    )
                    .unwrap();
                    let copy = self.label();
                    let done = self.label();
                    writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    mov r11, QWORD PTR [rbp-{}]\n    mov r9, QWORD PTR [rbp-{}]\n    mov rcx, QWORD PTR [r10]\n    xor r8d, r8d\n{copy}:\n    cmp r8, rcx\n    jae {done}\n    mov rax, QWORD PTR [r11+r9*8+8]\n    mov QWORD PTR [r10+r8*8+8], rax\n    inc r8\n    inc r9\n    jmp {copy}\n{done}:\n    mov rax, r10", result_slot * 8, value_slot * 8, start_slot * 8).unwrap();
                }
                Ok(kind)
            }
            ExprKind::Field(value, field) => {
                let kind = self.expr(value, scope)?;
                self.field(kind, field)
            }
            ExprKind::Int(value) => {
                writeln!(self.code, "    mov rax, {value}").unwrap();
                Ok(Scalar::Int)
            }
            ExprKind::UInt(value) => {
                writeln!(self.code, "    mov rax, {value}").unwrap();
                Ok(Scalar::UInt)
            }
            ExprKind::Bool(value) => {
                writeln!(self.code, "    mov eax, {}", u8::from(*value)).unwrap();
                Ok(Scalar::Bool)
            }
            ExprKind::Str(value) => {
                let label = self.literal(value)?;
                writeln!(self.code, "    lea rax, [rip+{label}]").unwrap();
                Ok(Scalar::Str)
            }
            ExprKind::Bytes(value) => {
                let label = self.literal_bytes(value)?;
                writeln!(self.code, "    lea rax, [rip+{label}]").unwrap();
                Ok(Scalar::Bytes)
            }
            ExprKind::Var(name) => {
                if let Some(import) = self.python_import(name) {
                    return self.python_call(
                        &import,
                        &[],
                        scope,
                        Scalar::PythonDynamic,
                        PythonRequestKind::GetDynamic,
                    );
                }
                let (binding, fields) = if let Some((alias, key)) = name.split_once('.') {
                    if let Some(NativeImport::Local(module)) = self
                        .module_imports
                        .get(&self.active_module)
                        .and_then(|imports| imports.get(alias))
                    {
                        let (base, fields) = key.split_once('.').unwrap_or((key, ""));
                        (
                            self.module_scopes
                                .get(module)
                                .and_then(|scope| scope.get(base))
                                .copied(),
                            fields,
                        )
                    } else {
                        (scope.get(alias).copied(), key)
                    }
                } else {
                    (scope.get(name).copied(), "")
                };
                let binding = binding.ok_or_else(|| format!("unknown native binding {name}"))?;
                writeln!(
                    self.code,
                    "    mov rax, QWORD PTR [rbp-{}]",
                    binding.slot * 8
                )
                .unwrap();
                let mut kind = binding.kind;
                if !fields.is_empty() {
                    for field in fields.split('.') {
                        kind = self.field(kind, field)?;
                    }
                }
                Ok(kind)
            }
            ExprKind::Neg(inner) => {
                let kind = self.expr(inner, scope)?;
                if kind == Scalar::PythonDynamic {
                    self.python_unary(1);
                    return Ok(Scalar::PythonDynamic);
                }
                if kind != Scalar::Int {
                    return Err("negation expects i64".into());
                }
                self.code.push_str("    neg rax\n    jo gak_overflow\n");
                Ok(Scalar::Int)
            }
            ExprKind::BitNot(inner) => {
                let kind = self.expr(inner, scope)?;
                if kind == Scalar::PythonDynamic {
                    self.python_unary(2);
                    return Ok(Scalar::PythonDynamic);
                }
                if !matches!(kind, Scalar::Int | Scalar::UInt) {
                    return Err("bitwise not expects i64 or u64".into());
                }
                self.code.push_str("    not rax\n");
                Ok(kind)
            }
            ExprKind::Not(inner) => {
                let kind = self.expr(inner, scope)?;
                if kind == Scalar::PythonDynamic {
                    self.python_unary(3);
                    return Ok(Scalar::PythonDynamic);
                }
                if kind != Scalar::Bool {
                    return Err("not expects bool".into());
                }
                self.code.push_str("    xor rax, 1\n");
                Ok(Scalar::Bool)
            }
            ExprKind::Binary(left, Op::And, right) => {
                if self.bool_expr(left, scope)? != Scalar::Bool {
                    return Err("and expects bool".into());
                }
                let end = self.label();
                self.code.push_str("    test rax, rax\n");
                writeln!(self.code, "    jz {end}").unwrap();
                if self.bool_expr(right, scope)? != Scalar::Bool {
                    return Err("and expects bool".into());
                }
                writeln!(self.code, "{end}:").unwrap();
                Ok(Scalar::Bool)
            }
            ExprKind::Binary(left, Op::Or, right) => {
                if self.bool_expr(left, scope)? != Scalar::Bool {
                    return Err("or expects bool".into());
                }
                let end = self.label();
                self.code.push_str("    test rax, rax\n");
                writeln!(self.code, "    jnz {end}").unwrap();
                if self.bool_expr(right, scope)? != Scalar::Bool {
                    return Err("or expects bool".into());
                }
                writeln!(self.code, "{end}:").unwrap();
                Ok(Scalar::Bool)
            }
            ExprKind::Binary(left, op, right) => self.binary(left, *op, right, scope, None),
            ExprKind::If(condition, yes, no) => {
                if self.bool_expr(condition, scope)? != Scalar::Bool {
                    return Err("if condition must be bool".into());
                }
                let else_label = self.label();
                let end_label = self.label();
                self.code.push_str("    test rax, rax\n");
                writeln!(self.code, "    jz {else_label}").unwrap();
                let yes_kind = self.expr(yes, scope)?;
                let yes_end = self.code.len();
                writeln!(self.code, "    jmp {end_label}\n{else_label}:").unwrap();
                let no_kind = self.expr(no, scope)?;
                let kind = if let Some(kind) = yes_kind.merge(no_kind) {
                    kind
                } else if let (Scalar::Result(Some(ResultValue::PythonDynamic)), Scalar::Result(Some(value))) = (yes_kind, no_kind) {
                    self.python_result_box(value)?;
                    Scalar::Result(Some(ResultValue::PythonDynamic))
                } else if let (Scalar::Result(Some(value)), Scalar::Result(Some(ResultValue::PythonDynamic))) = (yes_kind, no_kind) {
                    let generated = self.code.len();
                    self.python_result_box(value)?;
                    let boxing = self.code.split_off(generated);
                    self.code.insert_str(yes_end, &boxing);
                    Scalar::Result(Some(ResultValue::PythonDynamic))
                } else if yes_kind == Scalar::PythonDynamic {
                    self.python_box(no_kind)?;
                    Scalar::PythonDynamic
                } else if no_kind == Scalar::PythonDynamic {
                    let generated = self.code.len();
                    self.python_box(yes_kind)?;
                    let boxing = self.code.split_off(generated);
                    self.code.insert_str(yes_end, &boxing);
                    Scalar::PythonDynamic
                } else {
                    return Err("if branches must have the same native type".into());
                };
                writeln!(self.code, "{end_label}:").unwrap();
                Ok(kind)
            }
            ExprKind::Match(subject, arms, default) => {
                let subject_kind = self.expr(subject, scope)?;
                let dynamic_subject = subject_kind == Scalar::PythonDynamic;
                if !matches!(
                    subject_kind,
                    Scalar::Int | Scalar::UInt | Scalar::Bool | Scalar::Str | Scalar::Bytes | Scalar::PythonDynamic
                ) {
                    return Err("match subject must be i64, u64, bool, str, or bytes".into());
                }
                if dynamic_subject {
                    let valid = self.label();
                    let invalid = self.label();
                    let message = self.literal("match subject must be i64, u64, bool, str, or bytes")?;
                    writeln!(self.code, "    mov r10, QWORD PTR [rax]\n    cmp r10, 1\n    jb {invalid}\n    cmp r10, 5\n    jbe {valid}\n{invalid}:\n    lea rax, [rip+{message}]\n    jmp gak_python_error_dynamic\n{valid}:").unwrap();
                }
                let slot = self.reserve_slot()?;
                writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", slot * 8).unwrap();
                let end = self.label();
                let mut branch_ends = Vec::with_capacity(arms.len());
                for (pattern, value) in arms {
                    let next = self.label();
                    let pattern_kind = match pattern {
                        MatchPattern::Int(_) => Scalar::Int,
                        MatchPattern::UInt(_) => Scalar::UInt,
                        MatchPattern::Bool(_) => Scalar::Bool,
                        MatchPattern::Str(_) => Scalar::Str,
                        MatchPattern::Bytes(_) => Scalar::Bytes,
                    };
                    if dynamic_subject {
                        let tag = Self::python_kind(pattern_kind)?;
                        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]\n    cmp QWORD PTR [r10], {tag}\n    jne {next}", slot * 8).unwrap();
                    }
                    match (if dynamic_subject { pattern_kind } else { subject_kind }, pattern) {
                        (Scalar::Int, MatchPattern::Int(number)) => {
                            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]", slot * 8).unwrap();
                            if dynamic_subject { self.code.push_str("    mov r10, QWORD PTR [r10+8]\n"); }
                            writeln!(self.code, "    mov r11, {number}\n    cmp r10, r11\n    jne {next}").unwrap();
                        }
                        (Scalar::UInt, MatchPattern::UInt(number)) => {
                            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]", slot * 8).unwrap();
                            if dynamic_subject { self.code.push_str("    mov r10, QWORD PTR [r10+8]\n"); }
                            writeln!(self.code, "    mov r11, {number}\n    cmp r10, r11\n    jne {next}").unwrap();
                        }
                        (Scalar::Bool, MatchPattern::Bool(flag)) => {
                            writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]", slot * 8).unwrap();
                            if dynamic_subject { self.code.push_str("    mov r10, QWORD PTR [r10+8]\n"); }
                            writeln!(self.code, "    cmp r10, {}\n    jne {next}", u8::from(*flag)).unwrap();
                        }
                        (Scalar::Str, MatchPattern::Str(text)) => {
                            let label = self.literal(text)?;
                            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]", self.arg0(), slot * 8).unwrap();
                            if dynamic_subject { writeln!(self.code, "    mov {}, QWORD PTR [{}+8]", self.arg0(), self.arg0()).unwrap(); }
                            writeln!(self.code, "    lea {}, [rip+{label}]\n    call gak_str_eq\n    test eax, eax\n    jz {next}", self.arg1()).unwrap();
                        }
                        (Scalar::Bytes, MatchPattern::Bytes(bytes)) => {
                            let label = self.literal_bytes(bytes)?;
                            writeln!(self.code, "    mov {}, QWORD PTR [rbp-{}]", self.arg0(), slot * 8).unwrap();
                            if dynamic_subject { writeln!(self.code, "    mov {}, QWORD PTR [{}+8]", self.arg0(), self.arg0()).unwrap(); }
                            writeln!(self.code, "    lea {}, [rip+{label}]\n    call gak_str_eq\n    test eax, eax\n    jz {next}", self.arg1()).unwrap();
                        }
                        _ => return Err("match pattern has a different scalar type".into()),
                    }
                    let kind = self.expr(value, scope)?;
                    branch_ends.push((self.code.len(), kind));
                    writeln!(self.code, "    jmp {end}\n{next}:").unwrap();
                }
                let default_kind = self.expr(default, scope)?;
                let kind = if default_kind == Scalar::Result(Some(ResultValue::PythonDynamic))
                    || branch_ends.iter().any(|(_, kind)| *kind == Scalar::Result(Some(ResultValue::PythonDynamic)))
                {
                    match default_kind {
                        Scalar::Result(Some(ResultValue::PythonDynamic)) | Scalar::Result(None) => {}
                        Scalar::Result(Some(value)) => self.python_result_box(value)?,
                        _ => return Err("match branches must have the same native type".into()),
                    }
                    for &(at, branch_kind) in branch_ends.iter().rev() {
                        match branch_kind {
                            Scalar::Result(Some(ResultValue::PythonDynamic)) | Scalar::Result(None) => {}
                            Scalar::Result(Some(value)) => {
                                let generated = self.code.len();
                                self.python_result_box(value)?;
                                let boxing = self.code.split_off(generated);
                                self.code.insert_str(at, &boxing);
                            }
                            _ => return Err("match branches must have the same native type".into()),
                        }
                    }
                    Scalar::Result(Some(ResultValue::PythonDynamic))
                } else if default_kind == Scalar::PythonDynamic
                    || branch_ends.iter().any(|(_, kind)| *kind == Scalar::PythonDynamic)
                {
                    if default_kind != Scalar::PythonDynamic {
                        self.python_box(default_kind)?;
                    }
                    for &(at, branch_kind) in branch_ends.iter().rev() {
                        if branch_kind != Scalar::PythonDynamic {
                            let generated = self.code.len();
                            self.python_box(branch_kind)?;
                            let boxing = self.code.split_off(generated);
                            self.code.insert_str(at, &boxing);
                        }
                    }
                    Scalar::PythonDynamic
                } else {
                    branch_ends.iter().try_fold(default_kind, |current, (_, branch_kind)| {
                        current.merge(*branch_kind)
                            .ok_or("match branches must have the same native type")
                    })?
                };
                writeln!(self.code, "{end}:").unwrap();
                Ok(kind)
            }
            ExprKind::Call(name, args) => {
                if let Some(import) = self.python_import(name) {
                    self.python_call(
                        &import,
                        args,
                        scope,
                        Scalar::PythonDynamic,
                        PythonRequestKind::CallDynamic,
                    )
                } else {
                    self.function_call(name, args, scope)
                }
            }
            ExprKind::MethodCall(receiver, method, args) => {
                self.method_call(receiver, method, args, scope)
            }
            ExprKind::Try(inner) => {
                let kind = self.expr(inner, scope)?;
                let Scalar::Result(value) = kind else {
                    return Err("? expects Result<T>".into());
                };
                let Some(value) = value else {
                    return Err("native ? needs a typed Result<T>".into());
                };
                let success = self.label();
                writeln!(self.code, "    cmp QWORD PTR [rax], 0\n    je {success}").unwrap();
                let handler = self
                    .return_contexts
                    .iter()
                    .rev()
                    .find(|context| context.result_type.is_some())
                    .cloned();
                let depth = handler.as_ref().map_or(0, |context| context.error_depth);
                for prefix in self.error_prefixes[depth..]
                    .iter()
                    .rev()
                    .cloned()
                    .collect::<Vec<_>>()
                {
                    let label = self.literal(&prefix)?;
                    writeln!(
                        self.code,
                        "    lea r10, [rip+{label}]\n    call gak_prefix_result"
                    )
                    .unwrap();
                }
                if let Some(context) = handler {
                    self.restore_return_context(&context);
                    writeln!(self.code, "    jmp {}", context.label).unwrap();
                } else {
                    self.code.push_str("    jmp gak_uncaught_result\n");
                }
                writeln!(self.code, "{success}:\n    mov rax, QWORD PTR [rax+8]").unwrap();
                Ok(value.scalar())
            }
        }
    }

    fn binary(
        &mut self,
        left: &Expr,
        op: Op,
        right: &Expr,
        scope: &HashMap<String, Binding>,
        expected: Option<Scalar>,
    ) -> Result<Scalar, String> {
        let mut left_kind = self.expr_expected(left, scope, expected)?;
        let left_slot = self.reserve_slot()?;
        writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", left_slot * 8).unwrap();
        let right_kind = self.expr_expected(right, scope, Some(left_kind))?;
        if left_kind == Scalar::PythonDynamic && right_kind == Scalar::PythonDynamic {
            let operation = Self::python_binary_op(op)?;
            writeln!(self.code, "    mov {}, rax\n    mov {}, QWORD PTR [rbp-{}]\n    mov {}, {operation}\n    call gak_python_dynamic_binary", self.arg1(), self.arg0(), left_slot * 8, self.arg2()).unwrap();
            self.python_check();
            return Ok(Scalar::PythonDynamic);
        }
        if left_kind == Scalar::PythonDynamic && right_kind != Scalar::PythonDynamic {
            let right_slot = self.reserve_slot()?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", right_slot * 8).unwrap();
            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", left_slot * 8).unwrap();
            self.python_unbox(right_kind)?;
            writeln!(self.code, "    mov QWORD PTR [rbp-{}], rax", left_slot * 8).unwrap();
            writeln!(self.code, "    mov rax, QWORD PTR [rbp-{}]", right_slot * 8).unwrap();
            left_kind = right_kind;
        }
        writeln!(self.code, "    mov r10, QWORD PTR [rbp-{}]", left_slot * 8).unwrap();
        if left_kind != right_kind
            || matches!(left_kind, Scalar::Record(_))
            || left_kind.element().is_some()
            || left_kind == Scalar::ListEmpty
        {
            return Err("native binary operator expects matching scalar values".into());
        }
        if matches!(left_kind, Scalar::Str | Scalar::Bytes) {
            if left_kind == Scalar::Str && matches!(op, Op::Add) {
                writeln!(
                    self.code,
                    "    mov r11, QWORD PTR [r10]\n    add r11, QWORD PTR [rax]\n    jc gak_str_limit\n    cmp r11, 67108856\n    ja gak_str_limit\n    lea r8, [r11+8]\n    mov r9, QWORD PTR [rip+gak_str_bytes]\n    add r9, r8\n    jc gak_str_limit\n    cmp r9, 67108864\n    ja gak_str_limit\n    mov {}, r10\n    mov {}, rax\n    call gak_str_concat",
                    self.arg0(),
                    self.arg1()
                )
                .unwrap();
                return Ok(Scalar::Str);
            }
            if !matches!(op, Op::Eq | Op::Ne) {
                return Err(if left_kind == Scalar::Str {
                    "native str supports addition and equality comparisons only"
                } else {
                    "native bytes supports equality comparisons only"
                }
                .into());
            }
            writeln!(
                self.code,
                "    mov {}, r10\n    mov {}, rax\n    call gak_str_eq",
                self.arg0(),
                self.arg1()
            )
            .unwrap();
            if matches!(op, Op::Ne) {
                self.code.push_str("    xor eax, 1\n");
            }
            return Ok(Scalar::Bool);
        }
        match op {
            Op::BitAnd | Op::BitOr | Op::BitXor
                if matches!(left_kind, Scalar::Int | Scalar::UInt) =>
            {
                self.code.push_str(match op {
                    Op::BitAnd => "    and rax, r10\n",
                    Op::BitOr => "    or rax, r10\n",
                    Op::BitXor => "    xor rax, r10\n",
                    _ => unreachable!(),
                });
                Ok(left_kind)
            }
            Op::Shl | Op::Shr | Op::Ushr if matches!(left_kind, Scalar::Int | Scalar::UInt) => {
                self.code.push_str(
                    "    cmp rax, 63\n    ja gak_shift_range\n    mov rcx, rax\n    mov rax, r10\n",
                );
                self.code.push_str(match op {
                    Op::Shl => "    shl rax, cl\n",
                    Op::Shr if left_kind == Scalar::Int => "    sar rax, cl\n",
                    Op::Shr => "    shr rax, cl\n",
                    Op::Ushr => "    shr rax, cl\n",
                    _ => unreachable!(),
                });
                Ok(left_kind)
            }
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem if left_kind == Scalar::UInt => {
                match op {
                    Op::Add => self.code.push_str("    add rax, r10\n    jc gak_overflow\n"),
                    Op::Sub => self.code.push_str("    sub r10, rax\n    jc gak_overflow\n    mov rax, r10\n"),
                    Op::Mul => self.code.push_str("    mov r11, rax\n    mov rax, r10\n    mul r11\n    test rdx, rdx\n    jnz gak_overflow\n"),
                    Op::Div | Op::Rem => {
                        self.code.push_str("    mov r11, rax\n    test r11, r11\n    jz gak_divzero\n    mov rax, r10\n    xor edx, edx\n    div r11\n");
                        if matches!(op, Op::Rem) {
                            self.code.push_str("    mov rax, rdx\n");
                        }
                    }
                    _ => unreachable!(),
                }
                Ok(Scalar::UInt)
            }
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem if left_kind == Scalar::Int => {
                match op {
                    Op::Add => self
                        .code
                        .push_str("    add rax, r10\n    jo gak_overflow\n"),
                    Op::Sub => self
                        .code
                        .push_str("    sub r10, rax\n    jo gak_overflow\n    mov rax, r10\n"),
                    Op::Mul => self
                        .code
                        .push_str("    imul rax, r10\n    jo gak_overflow\n"),
                    Op::Div | Op::Rem => {
                        let safe = self.label();
                        writeln!(self.code, "    mov r11, rax\n    test r11, r11\n    jz gak_divzero\n    mov rax, r10\n    mov r10, 0x8000000000000000\n    cmp rax, r10\n    jne {safe}\n    cmp r11, -1\n    je gak_overflow\n{safe}:\n    cqo\n    idiv r11").unwrap();
                        if matches!(op, Op::Rem) {
                            self.code.push_str("    mov rax, rdx\n");
                        }
                    }
                    _ => unreachable!(),
                }
                Ok(Scalar::Int)
            }
            Op::Eq | Op::Ne => {
                self.code.push_str("    cmp r10, rax\n");
                self.code.push_str(if matches!(op, Op::Eq) {
                    "    sete al\n"
                } else {
                    "    setne al\n"
                });
                self.code.push_str("    movzx rax, al\n");
                Ok(Scalar::Bool)
            }
            Op::Lt | Op::Le | Op::Gt | Op::Ge if left_kind == Scalar::Int => {
                self.code.push_str("    cmp r10, rax\n");
                self.code.push_str(match op {
                    Op::Lt => "    setl al\n",
                    Op::Le => "    setle al\n",
                    Op::Gt => "    setg al\n",
                    Op::Ge => "    setge al\n",
                    _ => unreachable!(),
                });
                self.code.push_str("    movzx rax, al\n");
                Ok(Scalar::Bool)
            }
            Op::Lt | Op::Le | Op::Gt | Op::Ge if left_kind == Scalar::UInt => {
                self.code.push_str("    cmp r10, rax\n");
                self.code.push_str(match op {
                    Op::Lt => "    setb al\n",
                    Op::Le => "    setbe al\n",
                    Op::Gt => "    seta al\n",
                    Op::Ge => "    setae al\n",
                    _ => unreachable!(),
                });
                self.code.push_str("    movzx rax, al\n");
                Ok(Scalar::Bool)
            }
            _ => Err("native operator is not valid for these scalar types".into()),
        }
    }

    fn finish(self) -> Result<String, String> {
        let shadow = if self.windows { 32 } else { 0 };
        let bytes = self
            .slots
            .checked_mul(8)
            .and_then(|n| n.checked_add(shadow))
            .ok_or("native frame size overflow")?;
        let reserve = (bytes + 15) & !15;
        let mut out = String::new();
        writeln!(out, ".equ gak_frame_reserve, {reserve}").unwrap();
        out.push_str(".intel_syntax noprefix\n.section .rodata\ngak_int_fmt: .asciz \"%lld\\n\"\ngak_true: .asciz \"true\"\ngak_false: .asciz \"false\"\ngak_overflow_msg: .ascii \"integer overflow\\n\"\ngak_overflow_msg_end:\ngak_divzero_msg: .ascii \"division by zero\\n\"\ngak_divzero_msg_end:\ngak_shift_range_msg: .ascii \"shift count must be in 0..63\\n\"\ngak_shift_range_msg_end:\ngak_limit_msg: .ascii \"execution exceeds 1000000 action steps\\n\"\ngak_limit_msg_end:\ngak_range_start_msg: .ascii \"range start must not be negative\\n\"\ngak_range_start_msg_end:\ngak_range_end_msg: .ascii \"range end must not be negative\\n\"\ngak_range_end_msg_end:\ngak_range_limit_msg: .ascii \"range exceeds 100000 items\\n\"\ngak_range_limit_msg_end:\ngak_record_limit_msg: .ascii \"native struct memory exceeds 64 MiB\\n\"\ngak_record_limit_msg_end:\ngak_alloc_failure_msg: .ascii \"native allocation failed\\n\"\ngak_alloc_failure_msg_end:\ngak_list_limit_msg: .ascii \"list exceeds 100000 items or 64 MiB of native allocations\\n\"\ngak_list_limit_msg_end:\ngak_list_index_msg: .ascii \"list index out of range\\n\"\ngak_list_index_msg_end:\n");
        out.push_str("gak_range_step_msg: .ascii \"range step must not be zero\\n\"\ngak_range_step_msg_end:\n");
        out.push_str("gak_loop_limit_msg: .ascii \"loop exceeds 100000 items\\n\"\ngak_loop_limit_msg_end:\n");
        out.push_str(
            "gak_assert_failed_msg: .ascii \"assertion failed\\n\"\ngak_assert_failed_msg_end:\n",
        );
        out.push_str("gak_offset_index_msg: .ascii \"offset index out of range\\n\"\ngak_offset_index_msg_end:\ngak_region_index_msg: .ascii \"region index out of range\\n\"\ngak_region_index_msg_end:\n");
        out.push_str("gak_uint_fmt: .asciz \"%llu\\n\"\ngak_int_inner_fmt: .asciz \"%lld\"\ngak_uint_inner_fmt: .asciz \"%llu\"\ngak_result_ok_prefix: .ascii \"ok(\"\ngak_result_error_prefix: .ascii \"error(\"\ngak_result_suffix: .byte 41,10\n");
        out.push_str("gak_newline: .byte 10\ngak_call_depth_error_msg: .ascii \"call depth exceeded\\n\"\ngak_call_depth_error_msg_end:\ngak_call_stack_error_msg: .ascii \"native call stack exceeds 512 KiB\\n\"\ngak_call_stack_error_msg_end:\ngak_str_limit_msg: .ascii \"string memory exceeds 64 MiB\\n\"\ngak_str_limit_msg_end:\ngak_output_failure_msg: .ascii \"native output failed\\n\"\ngak_output_failure_msg_end:\n");
        out.push_str("gak_text_slice_range_msg: .ascii \"text slice out of range\\n\"\ngak_text_slice_range_msg_end:\n");
        out.push_str(
            "gak_text_index_msg: .ascii \"text index out of range\\n\"\ngak_text_index_msg_end:\n",
        );
        out.push_str("gak_text_search_alloc_msg: .ascii \"text search allocation failed\\n\"\ngak_text_search_alloc_msg_end:\n");
        out.push_str("gak_text_replace_pattern_msg: .ascii \"replacement pattern exceeds 1048576 bytes\\n\"\ngak_text_replace_pattern_msg_end:\n");
        out.push_str("gak_text_split_empty_msg: .ascii \"text separator must not be empty\\n\"\ngak_text_split_empty_msg_end:\ngak_text_split_pattern_msg: .ascii \"text separator exceeds 1048576 bytes\\n\"\ngak_text_split_pattern_msg_end:\ngak_text_split_limit_msg: .ascii \"text split exceeds 100000 items\\n\"\ngak_text_split_limit_msg_end:\n");
        out.push_str("gak_text_join_limit_msg: .ascii \"text join exceeds 100000 items\\n\"\ngak_text_join_limit_msg_end:\n");
        out.push_str("gak_hex_digits: .ascii \"0123456789abcdef\"\ngak_search_domain: .ascii \"galeikan.search.v1\\0\"\ngak_hex_invalid_msg: .ascii \"invalid hex data\\n\"\ngak_hex_invalid_msg_end:\ngak_hex_odd_msg: .ascii \"hex data needs an even number of digits\\n\"\ngak_hex_odd_msg_end:\ngak_hex_limit_msg: .ascii \"hex data exceeds 1048576 bytes\\n\"\ngak_hex_limit_msg_end:\ngak_bytes_limit_msg: .ascii \"LimitExceeded: bytes result exceeds 1048576 bytes\\n\"\ngak_bytes_limit_msg_end:\ngak_base64_invalid_msg: .ascii \"invalid base64 data\\n\"\ngak_base64_invalid_msg_end:\ngak_utf16_invalid_msg: .ascii \"invalid UTF-16 data\\n\"\ngak_utf16_invalid_msg_end:\ngak_latin1_unrepresentable_msg: .ascii \"character not representable in Latin-1\\n\"\ngak_latin1_unrepresentable_msg_end:\ngak_bytes_index_msg: .ascii \"byte index out of range\\n\"\ngak_bytes_index_msg_end:\n");
        out.push_str("gak_slice_start_msg: .ascii \"slice start must not be negative\\n\"\ngak_slice_start_msg_end:\ngak_slice_end_msg: .ascii \"slice end must not be negative\\n\"\ngak_slice_end_msg_end:\ngak_slice_bounds_msg: .ascii \"slice out of range\\n\"\ngak_slice_bounds_msg_end:\n");
        out.push_str(".p2align 2\ngak_sha_iv:\n");
        for value in SHA256_IV {
            writeln!(out, "    .long 0x{value:08x}").unwrap();
        }
        out.push_str("gak_sha_k:\n");
        for value in SHA256_K {
            writeln!(out, "    .long 0x{value:08x}").unwrap();
        }
        out.push_str("gak_binary_offset_negative_msg: .ascii \"offset must not be negative\\n\"\ngak_binary_offset_negative_msg_end:\ngak_binary_length_negative_msg: .ascii \"length must not be negative\\n\"\ngak_binary_length_negative_msg_end:\ngak_binary_range_overflow_msg: .ascii \"range overflow\\n\"\ngak_binary_range_overflow_msg_end:\ngak_binary_out_of_bounds_msg: .ascii \"out of bounds\\n\"\ngak_binary_out_of_bounds_msg_end:\ngak_binary_unknown_decoder_msg: .ascii \"unknown decoder\\n\"\ngak_binary_unknown_decoder_msg_end:\ngak_hexdump_limit_msg: .ascii \"hexdump length exceeds 4096 bytes\\n\"\ngak_hexdump_limit_msg_end:\ngak_observation_value_range_msg: .ascii \"Observation value does not fit i64\\n\"\ngak_observation_value_range_msg_end:\ngak_observation_limit_msg: .ascii \"native Observation memory exceeds 64 MiB\\n\"\ngak_observation_limit_msg_end:\n");
        out.push_str("gak_glibc_chunk_truncated_msg: .ascii \"glibc chunk is truncated\\n\"\ngak_glibc_chunk_truncated_msg_end:\ngak_glibc_chunk_invalid_size_msg: .ascii \"invalid glibc chunk size\\n\"\ngak_glibc_chunk_invalid_size_msg_end:\n");
        out.push_str("gak_crc32_seed_range_msg: .ascii \"crc32 previous value exceeds u32\\n\"\ngak_crc32_seed_range_msg_end:\n");
        out.push_str("gak_entropy_window_range_msg: .ascii \"entropy window must be between 1 and 4096\\n\"\ngak_entropy_window_range_msg_end:\ngak_entropy_step_range_msg: .ascii \"entropy step must be between 1 and 4096\\n\"\ngak_entropy_step_range_msg_end:\ngak_entropy_windows_limit_msg: .ascii \"too many entropy windows\\n\"\ngak_entropy_windows_limit_msg_end:\n");
        for (label, message) in [
            ("gak_bits_offset", "bit offset must not be negative"),
            ("gak_bits_count", "bit count must be between 1 and 64"),
            ("gak_bits_bounds", "bit range out of bounds"),
            ("gak_bits_order", "bit order must be lsb0 or msb0"),
            ("gak_bits_value", "bit value does not fit count"),
            (
                "gak_bits_signed_value",
                "signed bit value does not fit count",
            ),
        ] {
            writeln!(
                out,
                "{label}_msg: .ascii \"{message}\\n\"\n{label}_msg_end:"
            )
            .unwrap();
        }
        out.push_str("gak_analyze_max_msg: .ascii \"max_bytes must be between 0 and 536870912\\n\"\ngak_analyze_max_msg_end:\n");
        for (label, message) in [
            ("gak_uleb_truncated", "truncated ULEB128"),
            ("gak_uleb_overflow", "ULEB128 overflow"),
            ("gak_uleb_noncanonical", "non-canonical ULEB128"),
            ("gak_sleb_truncated", "truncated SLEB128"),
            ("gak_sleb_overflow", "SLEB128 overflow"),
            ("gak_sleb_noncanonical", "non-canonical SLEB128"),
            ("gak_audit_min_negative", "minimum must not be negative"),
            ("gak_audit_max_negative", "maximum must not be negative"),
            (
                "gak_audit_expected_negative",
                "expected value must not be negative",
            ),
            ("gak_audit_range", "maximum must be at least minimum"),
            (
                "gak_audit_rule",
                "rule id must be 1 to 128 ASCII letters, digits, '.', '_', ':', or '-'",
            ),
            (
                "gak_audit_signal_expectation",
                "signal expectation must be present or absent",
            ),
            (
                "gak_audit_pattern_limit",
                "search pattern exceeds 4096 bytes",
            ),
            ("gak_finding_limit", "native Finding memory exceeds 64 MiB"),
            (
                "gak_cstring_offset_negative",
                "string offset must not be negative",
            ),
            ("gak_cstring_max_range", "max_bytes out of range"),
            ("gak_cstring_max_limit", "max_bytes must be 1 to 4096"),
            ("gak_cstring_offset_bounds", "string offset out of bounds"),
            (
                "gak_cstring_unterminated",
                "unterminated string within max_bytes",
            ),
            ("gak_cstring_utf8", "invalid UTF-8 string"),
            ("gak_utf8_length_range", "string length out of range"),
            (
                "gak_utf8_length_limit",
                "string length must be at most 4096",
            ),
            ("gak_utf8_bounds", "string range out of bounds"),
            ("gak_wstring_max_range", "max_units out of range"),
            ("gak_wstring_max_limit", "max_units must be 1 to 4096"),
            (
                "gak_wstring_encoding",
                "string encoding must be utf16le or utf16be",
            ),
            (
                "gak_wstring_unterminated",
                "unterminated string within max_units",
            ),
            ("gak_wstring_utf16", "invalid UTF-16 string"),
        ] {
            writeln!(
                out,
                "{label}_msg: .ascii {:?}\n{label}_msg_end:",
                format!("{message}\n")
            )
            .unwrap();
        }
        out.push_str("gak_text_offset_negative_msg: .ascii \"text offset must not be negative\\n\"\ngak_text_offset_negative_msg_end:\ngak_max_chars_range_msg: .ascii \"max_chars out of range\\n\"\ngak_max_chars_range_msg_end:\ngak_max_chars_limit_msg: .ascii \"max_chars must be 1 to 4096\\n\"\ngak_max_chars_limit_msg_end:\ngak_text_encoding_msg: .ascii \"text encoding must be ascii, utf8, utf16le, or utf16be\\n\"\ngak_text_encoding_msg_end:\ngak_text_offset_bounds_msg: .ascii \"text offset out of bounds\\n\"\ngak_text_offset_bounds_msg_end:\ngak_text_not_printable_msg: .ascii \"no printable text at offset\\n\"\ngak_text_not_printable_msg_end:\n");
        out.push_str("gak_strings_minimum_range_msg: .ascii \"minimum string length out of range\\n\"\ngak_strings_minimum_range_msg_end:\ngak_strings_minimum_limit_msg: .ascii \"minimum string length must be 1 to 4096\\n\"\ngak_strings_minimum_limit_msg_end:\ngak_strings_many_msg: .ascii \"too many strings\\n\"\ngak_strings_many_msg_end:\n");
        out.push_str("gak_hunt_invalid_hex_msg: .ascii \"invalid hex pattern\\n\"\ngak_hunt_invalid_hex_msg_end:\ngak_hunt_hex_limit_msg: .ascii \"hex pattern exceeds 1048576 bytes\\n\"\ngak_hunt_hex_limit_msg_end:\ngak_hunt_odd_hex_msg: .ascii \"hex pattern needs an even number of nibbles\\n\"\ngak_hunt_odd_hex_msg_end:\ngak_hunt_mask_limit_msg: .ascii \"masked hex pattern exceeds 64 bytes\\n\"\ngak_hunt_mask_limit_msg_end:\ngak_hunt_empty_msg: .ascii \"empty search pattern\\n\"\ngak_hunt_empty_msg_end:\ngak_hunt_many_msg: .ascii \"too many matches\\n\"\ngak_hunt_many_msg_end:\n");
        out.push_str("gak_diff_limit_negative_msg: .ascii \"max_differences out of range\\n\"\ngak_diff_limit_negative_msg_end:\ngak_diff_limit_msg: .ascii \"max_differences must be at most 10000\\n\"\ngak_diff_limit_msg_end:\ngak_diff_many_msg: .ascii \"LimitExceeded: too many differences\\n\"\ngak_diff_many_msg_end:\ngak_diff_memory_msg: .ascii \"native Diff memory exceeds 64 MiB\\n\"\ngak_diff_memory_msg_end:\ngak_bit_distance_length_msg: .ascii \"bit_distance requires equal Source lengths\\n\"\ngak_bit_distance_length_msg_end:\n");
        out.push_str("gak_patch_empty_msg: .ascii \"patch data must not be empty\\n\"\ngak_patch_empty_msg_end:\ngak_patch_limit_msg: .ascii \"LimitExceeded: patch exceeds 1048576 bytes\\n\"\ngak_patch_limit_msg_end:\n");
        out.push_str("gak_splice_insert_limit_msg: .ascii \"LimitExceeded: splice insertion exceeds 1048576 bytes\\n\"\ngak_splice_insert_limit_msg_end:\ngak_splice_empty_msg: .ascii \"splice must insert or remove at least one byte\\n\"\ngak_splice_empty_msg_end:\ngak_splice_size_overflow_msg: .ascii \"splice size overflow\\n\"\ngak_splice_size_overflow_msg_end:\ngak_splice_size_limit_msg: .ascii \"LimitExceeded: Source exceeds 536870912 bytes\\n\"\ngak_splice_size_limit_msg_end:\n");
        out.push_str("gak_text_limit_prefix: .ascii \"LimitExceeded: text exceeds \"\ngak_text_limit_prefix_end:\ngak_text_limit_suffix: .ascii \" characters\"\ngak_text_limit_suffix_end:\n");
        out.push_str("gak_source_depth_msg: .ascii \"LimitExceeded: Source derivation depth exceeds 64\\n\"\ngak_source_depth_msg_end:\ngak_source_limit_msg: .ascii \"native Source memory exceeds 64 MiB\\n\"\ngak_source_limit_msg_end:\ngak_source_backing_limit_msg: .ascii \"native Source backing memory exceeds 512 MiB\\n\"\ngak_source_backing_limit_msg_end:\n");
        out.push_str("gak_repeat_negative_msg: .ascii \"repeat count must not be negative\\n\"\ngak_repeat_negative_msg_end:\ngak_repeat_count_limit_msg: .ascii \"repeat count exceeds 1048576\\n\"\ngak_repeat_count_limit_msg_end:\ngak_xor_empty_key_msg: .ascii \"xor key must not be empty\\n\"\ngak_xor_empty_key_msg_end:\ngak_bitwise_empty_key_msg: .ascii \"bitwise key must not be empty\\n\"\ngak_bitwise_empty_key_msg_end:\n");
        out.push_str("gak_rotate_count_msg: .ascii \"rotate count must be in 0..7\\n\"\ngak_rotate_count_msg_end:\n");
        out.push_str("gak_pack_negative_msg: .ascii \"pack expects a nonnegative value\\n\"\ngak_pack_negative_msg_end:\ngak_pack_encoding_msg: .ascii \"pack encoding must be u8, i8, u16le/be, i16le/be, u24le/be, i24le/be, u32le/be, i32le/be, u64le/be, i64le/be, uleb128, or sleb128\\n\"\ngak_pack_encoding_msg_end:\n");
        for format in [
            "u8", "u16le", "u16be", "u24le", "u24be", "u32le", "u32be", "i8", "i16le", "i16be", "i24le", "i24be", "i32le", "i32be",
            "i64le", "i64be", "sleb128",
        ] {
            writeln!(out, "gak_pack_range_{format}_msg: .ascii \"pack value out of range for {format}\\n\"\ngak_pack_range_{format}_msg_end:").unwrap();
        }
        out.push_str("gak_result_limit_msg: .ascii \"result memory exceeds 64 MiB\\n\"\ngak_result_limit_msg_end:\ngak_result_invalid_msg: .ascii \"result.fail needs a nonempty message of at most 4096 bytes\\n\"\ngak_result_invalid_msg_end:\ngak_result_message_success_msg: .ascii \"result.message requires a failed Result\\n\"\ngak_result_message_success_msg_end:\ngak_result_untyped_success_msg: .ascii \"untyped Result cannot contain success\\n\"\ngak_result_untyped_success_msg_end:\n");
        out.push_str("gak_cli_index_msg: .ascii \"argument index out of range\\n\"\ngak_cli_index_msg_end:\ngak_cli_invalid_msg: .ascii \"CLI argument is not an i64\\n\"\ngak_cli_invalid_msg_end:\ngak_cli_utf8_msg: .ascii \"cannot encode CLI argument as UTF-8\\n\"\ngak_cli_utf8_msg_end:\n");
        out.push_str(&self.data);
        out.push_str("gak_memory_box: .quad 6\n    .ascii \"memory\"\n.bss\n.align 8\ngak_steps: .quad 0\ngak_call_depth: .quad 0\ngak_main_rbp: .quad 0\ngak_native_call_mode: .byte 0\ngak_native_call_dispatch_active: .byte 0\n.align 8\ngak_record_bytes: .quad 0\n.globl gak_list_bytes\ngak_list_bytes: .quad 0\n.globl gak_bytes_allocated\ngak_bytes_allocated: .quad 0\ngak_source_bytes: .quad 0\n.globl gak_source_backing_bytes\ngak_source_backing_bytes: .quad 0\ngak_observation_bytes: .quad 0\ngak_finding_bytes: .quad 0\ngak_diff_bytes: .quad 0\n.globl gak_str_bytes\ngak_str_bytes: .quad 0\ngak_result_bytes: .quad 0\n.globl gak_argc\n.globl gak_argv\ngak_argc: .quad 0\ngak_argv: .quad 0\ngak_cli_cache: .quad 0\n");
        out.push_str(".text\n.globl main\nmain:\n    push rbp\n    mov rbp, rsp\n    mov QWORD PTR [rip+gak_main_rbp], rbp\n");
        out.push_str(&stack_reserve_code(
            &reserve.to_string(),
            "gak_main_stack_probe_loop",
            "gak_main_stack_probe_tail",
            "gak_main_stack_probe_done",
        ));
        out.push_str("    call gak_native_stack_guard\n    mov QWORD PTR [rbp-8], rax\n");
        if self.windows {
            out.push_str("    call GetCommandLineW\n    mov rcx, rax\n    lea rdx, [rip+gak_argc]\n    call CommandLineToArgvW\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rip+gak_argv], rax\n");
            if self.uses_file_read || self.uses_python || self.uses_process || self.uses_net {
                out.push_str(
                    "    call gak_native_init\n    test eax, eax\n    jnz gak_native_init_error\n",
                );
                out.push_str("    mov DWORD PTR [rip+gak_native_call_grants_processed], 1\n");
            }
            out.push_str(
                "    call gak_native_call_begin\n    mov BYTE PTR [rip+gak_native_call_mode], al\n",
            );
            out.push_str("    mov ecx, DWORD PTR [rip+gak_argc]\n    mov edx, 8\n    call calloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rip+gak_cli_cache], rax\n");
            out.push_str("    mov ecx, 1\n    mov edx, 0x8000\n    call _setmode\n    mov ecx, 2\n    mov edx, 0x8000\n    call _setmode\n");
        } else {
            out.push_str("    mov eax, edi\n    mov QWORD PTR [rip+gak_argc], rax\n    mov QWORD PTR [rip+gak_argv], rsi\n");
            if self.uses_file_read || self.uses_python || self.uses_process || self.uses_net {
                out.push_str(
                    "    call gak_native_init\n    test eax, eax\n    jnz gak_native_init_error\n",
                );
                out.push_str("    mov DWORD PTR [rip+gak_native_call_grants_processed], 1\n");
            }
            out.push_str(
                "    call gak_native_call_begin\n    mov BYTE PTR [rip+gak_native_call_mode], al\n",
            );
        }
        out.push_str(&self.code);
        out.push_str("    call gak_native_stack_guard\n    cmp QWORD PTR [rbp-8], rax\n    jne gak_native_stack_fail\n    xor eax, eax\n    mov rsp, rbp\n    pop rbp\n    ret\n");
        out.push_str("gak_alloc_list:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    cmp rbx, 100000\n    ja gak_list_limit\n    lea r11, [rbx+1]\n    shl r11, 3\n    mov r10, QWORD PTR [rip+gak_list_bytes]\n    add r10, r11\n    cmp r10, 67108864\n    ja gak_list_limit\n    mov QWORD PTR [rip+gak_list_bytes], r10\n");
        writeln!(out, "    mov {}, r11\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], rbx", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str("gak_alloc_source_backing:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    cmp rbx, 536870912\n    ja gak_source_backing_limit\n    lea r11, [rbx+8]\n    mov r10, QWORD PTR [rip+gak_source_backing_bytes]\n    add r10, r11\n    jc gak_source_backing_limit\n    cmp r10, 536870920\n    ja gak_source_backing_limit\n    mov QWORD PTR [rip+gak_source_backing_bytes], r10\n");
        writeln!(out, "    mov {}, r11\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], rbx", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str("gak_parse_i64:\n    mov r10, rax\n    xor r11, r11\n    xor ecx, ecx\n    movzx edx, BYTE PTR [r10]\n    cmp dl, 45\n    jne gak_parse_plus\n    mov ecx, 1\n    inc r10\n    jmp gak_parse_first\ngak_parse_plus:\n    cmp dl, 43\n    jne gak_parse_first\n    inc r10\ngak_parse_first:\n    movzx edx, BYTE PTR [r10]\n    cmp dl, 48\n    jb gak_cli_invalid\n    cmp dl, 57\n    ja gak_cli_invalid\ngak_parse_loop:\n    movzx edx, BYTE PTR [r10]\n    test dl, dl\n    jz gak_parse_done\n    cmp dl, 48\n    jb gak_cli_invalid\n    cmp dl, 57\n    ja gak_cli_invalid\n    sub edx, 48\n    imul r11, r11, 10\n    jo gak_cli_invalid\n    sub r11, rdx\n    jo gak_cli_invalid\n    inc r10\n    jmp gak_parse_loop\ngak_parse_done:\n    test ecx, ecx\n    jnz gak_parse_negative\n    neg r11\n    jo gak_cli_invalid\ngak_parse_negative:\n    mov rax, r11\n    ret\n");
        out.push_str("gak_str_eq:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        writeln!(out, "    mov rbx, {}\n    mov r10, {}\n    mov r11, QWORD PTR [rbx]\n    cmp r11, QWORD PTR [r10]\n    jne gak_str_eq_false\n    lea {}, [rbx+8]\n    lea {}, [r10+8]\n    mov {}, r11\n    call memcmp\n    test eax, eax\n    sete al\n    movzx eax, al\n    jmp gak_str_eq_done\ngak_str_eq_false:\n    xor eax, eax\ngak_str_eq_done:", self.arg0(), self.arg1(), self.arg0(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str(
            r#"gak_validate_rule:
    mov r9, rax
    mov r10, QWORD PTR [rax]
    test r10, r10
    jz gak_validate_rule_invalid
    cmp r10, 128
    ja gak_validate_rule_invalid
    xor r11d, r11d
gak_validate_rule_next:
    movzx r8d, BYTE PTR [r9+r11+8]
    cmp r8b, 48
    jb gak_validate_rule_punctuation
    cmp r8b, 57
    jbe gak_validate_rule_accepted
    cmp r8b, 65
    jb gak_validate_rule_punctuation
    cmp r8b, 90
    jbe gak_validate_rule_accepted
    cmp r8b, 97
    jb gak_validate_rule_punctuation
    cmp r8b, 122
    jbe gak_validate_rule_accepted
gak_validate_rule_punctuation:
    cmp r8b, 46
    je gak_validate_rule_accepted
    cmp r8b, 95
    je gak_validate_rule_accepted
    cmp r8b, 58
    je gak_validate_rule_accepted
    cmp r8b, 45
    jne gak_validate_rule_invalid
gak_validate_rule_accepted:
    inc r11
    cmp r11, r10
    jb gak_validate_rule_next
    mov eax, 1
    ret
gak_validate_rule_invalid:
    xor eax, eax
    ret
"#,
        );
        out.push_str("gak_box_c_string:\n    push rbx\n    push r12\n    push r13\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        writeln!(out, "    mov rbx, rax\n    mov {}, rbx\n    call strlen\n    mov r12, rax\n    lea r11, [r12+8]\n    mov r10, QWORD PTR [rip+gak_str_bytes]\n    add r10, r11\n    cmp r10, 67108864\n    ja gak_str_limit\n    mov QWORD PTR [rip+gak_str_bytes], r10\n    mov {}, r11\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov r13, rax\n    mov QWORD PTR [r13], r12\n    lea {}, [r13+8]\n    mov {}, rbx\n    mov {}, r12\n    call memcpy\n    mov rax, r13", self.arg0(), self.arg0(), self.arg0(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_write_span:\n    push rbx\n    push r12\n    push r13\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        writeln!(out, "    mov r12, rax\n    mov r13, rdx\n    xor {}, {}\n    call fflush\n    test eax, eax\n    jnz gak_output_failure\ngak_write_span_loop:\n    test r13, r13\n    jz gak_write_span_done\n    mov {}, 1\n    mov {}, r12\n    mov {}, r13\n    call {}\n    cmp eax, 0\n    jle gak_output_failure\n    movsxd rax, eax\n    add r12, rax\n    sub r13, rax\n    jmp gak_write_span_loop\ngak_write_span_done:", self.arg0(), self.arg0(), self.arg0(), self.arg1(), self.arg2(), if self.windows { "_write" } else { "write" }).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_alloc_result:\n    push rbx\n    push r12\n");
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov r11, QWORD PTR [rip+gak_result_bytes]\n    add r11, 16\n    cmp r11, 67108864\n    ja gak_result_limit\n    mov QWORD PTR [rip+gak_result_bytes], r11\n");
        writeln!(out, "    mov {}, 16\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], r12\n    mov QWORD PTR [rax+8], rbx", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_alloc_bytes:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    cmp rbx, 1048576\n    ja gak_bytes_limit\n    lea r11, [rbx+8]\n    mov r10, QWORD PTR [rip+gak_bytes_allocated]\n    add r10, r11\n    jc gak_bytes_limit\n    cmp r10, 67108864\n    ja gak_bytes_limit\n    mov QWORD PTR [rip+gak_bytes_allocated], r10\n");
        writeln!(out, "    mov {}, r11\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], rbx", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str("gak_alloc_source:\n    push rbx\n    push r12\n    push r13\n    push r14\n    push r15\n    push rsi\n");
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov r13, r10\n    mov r14, r11\n    mov r15, r8\n    cmp r13, r14\n    ja gak_binary_out_of_bounds\n    cmp r14, QWORD PTR [rbx]\n    ja gak_binary_out_of_bounds\n    cmp r15, 64\n    ja gak_source_depth\n    mov r10, QWORD PTR [rip+gak_source_bytes]\n    add r10, 112\n    jc gak_source_limit\n    cmp r10, 67108864\n    ja gak_source_limit\n    mov QWORD PTR [rip+gak_source_bytes], r10\n");
        writeln!(out, "    mov {}, 112\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov rsi, rax\n    mov QWORD PTR [rsi], rbx\n    mov QWORD PTR [rsi+8], r12\n    mov QWORD PTR [rsi+16], r13\n    mov QWORD PTR [rsi+24], r14\n    mov QWORD PTR [rsi+32], r15\n    mov QWORD PTR [rsi+48], 0\n    mov QWORD PTR [rsi+56], 0\n    mov QWORD PTR [rsi+64], r14\n    mov QWORD PTR [rsi+72], 0\n    lea r10, [rip+gak_memory_box]\n    mov QWORD PTR [rsi+80], r10\n    mov QWORD PTR [rsi+88], r10\n    mov QWORD PTR [rsi+96], 0\n    mov QWORD PTR [rsi+104], 0\n    test r12, r12\n    jz gak_source_metadata_done\n    mov QWORD PTR [rsi+48], 1\n    mov r10, r13\n    sub r10, QWORD PTR [r12+16]\n    mov QWORD PTR [rsi+56], r10\n    mov r10, r14\n    sub r10, QWORD PTR [r12+16]\n    mov QWORD PTR [rsi+64], r10\ngak_source_metadata_done:\n    mov rdx, r14\n    sub rdx, r13\n    lea rax, [rbx+r13+8]\n    call gak_sha256\n    mov QWORD PTR [rsi+40], rax\n    mov rax, rsi", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop rsi\n    pop r15\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_alloc_observation:\n    push rbx\n    push r12\n    push r13\n    push r14\n    push r15\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov r13, r10\n    mov r14, r11\n    mov r15, r8\n    mov r10, QWORD PTR [rip+gak_observation_bytes]\n    add r10, 40\n    jc gak_observation_limit\n    cmp r10, 67108864\n    ja gak_observation_limit\n    mov QWORD PTR [rip+gak_observation_bytes], r10\n");
        writeln!(out, "    mov {}, 40\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], rbx\n    mov QWORD PTR [rax+8], r12\n    mov QWORD PTR [rax+16], r13\n    mov QWORD PTR [rax+24], r14\n    mov QWORD PTR [rax+32], r15", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop r15\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_alloc_str:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    cmp rbx, 67108856\n    ja gak_str_limit\n    lea r11, [rbx+8]\n    mov r10, QWORD PTR [rip+gak_str_bytes]\n    add r10, r11\n    jc gak_str_limit\n    cmp r10, 67108864\n    ja gak_str_limit\n    mov QWORD PTR [rip+gak_str_bytes], r10\n");
        writeln!(out, "    mov {}, r11\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov QWORD PTR [rax], rbx", self.arg0()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str("gak_str_concat:\n    push rbx\n    push r12\n    push r13\n    push r14\n");
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        writeln!(out, "    mov rbx, {}\n    mov r12, {}\n    mov rax, QWORD PTR [rbx]\n    add rax, QWORD PTR [r12]\n    jc gak_str_limit\n    call gak_alloc_str\n    mov r13, rax\n    lea {}, [r13+8]\n    lea {}, [rbx+8]\n    mov {}, QWORD PTR [rbx]\n    call memcpy\n    mov r14, QWORD PTR [rbx]\n    lea {}, [r13+r14+8]\n    lea {}, [r12+8]\n    mov {}, QWORD PTR [r12]\n    call memcpy\n    mov rax, r13", self.arg0(), self.arg1(), self.arg0(), self.arg1(), self.arg2(), self.arg0(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str(
            r#"gak_hexdump:
    push rbx
    push r12
    push r13
    push r14
    push r15
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str(
            r#"    mov rbx, rax
    mov r12, rdx
    mov r13, r10
    test r12, r12
    jz gak_hexdump_empty
    lea rax, [r12+15]
    shr rax, 4
    imul rax, rax, 62
    add rax, r12
    dec rax
    jmp gak_hexdump_alloc
gak_hexdump_empty:
    xor eax, eax
gak_hexdump_alloc:
    call gak_alloc_str
    mov r14, rax
    xor r15d, r15d
    xor r10d, r10d
    lea r9, [rip+gak_hex_digits]
gak_hexdump_row:
    cmp r10, r12
    jae gak_hexdump_done
    test r10, r10
    jz gak_hexdump_row_offset
    mov al, 10
    call gak_hexdump_put
gak_hexdump_row_offset:
    lea r8, [r13+r10]
    mov ecx, 8
gak_hexdump_offset_digit:
    mov rax, r8
    shr rax, 28
    and eax, 15
    mov al, BYTE PTR [r9+rax]
    call gak_hexdump_put
    shl r8, 4
    dec ecx
    jnz gak_hexdump_offset_digit
    mov al, 32
    call gak_hexdump_put
    mov al, 32
    call gak_hexdump_put
    xor r11d, r11d
gak_hexdump_hex_column:
    cmp r11, 16
    jae gak_hexdump_hex_done
    lea r8, [r10+r11]
    cmp r8, r12
    jae gak_hexdump_blank
    movzx edx, BYTE PTR [rbx+r8]
    mov eax, edx
    shr eax, 4
    mov al, BYTE PTR [r9+rax]
    call gak_hexdump_put
    mov eax, edx
    and eax, 15
    mov al, BYTE PTR [r9+rax]
    call gak_hexdump_put
    mov al, 32
    call gak_hexdump_put
    jmp gak_hexdump_extra_space
gak_hexdump_blank:
    mov al, 32
    call gak_hexdump_put
    mov al, 32
    call gak_hexdump_put
    mov al, 32
    call gak_hexdump_put
gak_hexdump_extra_space:
    cmp r11, 7
    jne gak_hexdump_next_column
    mov al, 32
    call gak_hexdump_put
gak_hexdump_next_column:
    inc r11
    jmp gak_hexdump_hex_column
gak_hexdump_hex_done:
    mov al, 124
    call gak_hexdump_put
    xor r11d, r11d
gak_hexdump_ascii_column:
    cmp r11, 16
    jae gak_hexdump_ascii_done
    lea r8, [r10+r11]
    cmp r8, r12
    jae gak_hexdump_ascii_done
    mov al, BYTE PTR [rbx+r8]
    cmp al, 32
    jb gak_hexdump_dot
    cmp al, 126
    jbe gak_hexdump_ascii_put
gak_hexdump_dot:
    mov al, 46
gak_hexdump_ascii_put:
    call gak_hexdump_put
    inc r11
    jmp gak_hexdump_ascii_column
gak_hexdump_ascii_done:
    mov al, 124
    call gak_hexdump_put
    add r10, 16
    jmp gak_hexdump_row
gak_hexdump_done:
    mov rax, r14
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str(
            r#"    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
gak_hexdump_put:
    mov BYTE PTR [r14+r15+8], al
    inc r15
    ret
"#,
        );
        out.push_str(
            r#"gak_read_text:
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rsi
    push rdi
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str(
            r#"    mov rbx, rax
    mov r12, rdx
    mov r13, r10
    mov r14, r11
    mov r15, r8
    cmp r15, 2
    je gak_read_text_utf16
    cmp r15, 3
    je gak_read_text_utf16
    cmp r15, 4
    je gak_read_text_utf8
    mov rdi, r8
    cmp rdi, 3
    jne gak_read_text_width_ready
    mov edi, 2
gak_read_text_width_ready:
    xor esi, esi
gak_read_text_scan:
    cmp r13, r12
    jae gak_read_text_scanned
    cmp r15, 3
    jne gak_read_text_low_byte
    lea r10, [r13+1]
    cmp r10, r12
    jae gak_read_text_scanned
    cmp BYTE PTR [rbx+r13], 0
    jne gak_read_text_scanned
    mov al, BYTE PTR [rbx+r10]
    jmp gak_read_text_range
gak_read_text_low_byte:
    mov al, BYTE PTR [rbx+r13]
    cmp r15, 2
    jne gak_read_text_range
    lea r10, [r13+1]
    cmp r10, r12
    jae gak_read_text_scanned
    cmp BYTE PTR [rbx+r10], 0
    jne gak_read_text_scanned
gak_read_text_range:
    cmp al, 32
    jb gak_read_text_scanned
    cmp al, 126
    ja gak_read_text_scanned
gak_read_text_printable:
    cmp rsi, r14
    jae gak_read_text_limit
    inc rsi
    add r13, rdi
    jmp gak_read_text_scan
gak_read_text_scanned:
    test rsi, rsi
    jz gak_read_text_none
    mov r14, rsi
    mov rax, r14
    call gak_alloc_str
    mov rdi, r15
    cmp rdi, 3
    jne gak_read_text_copy_width_ready
    mov edi, 2
gak_read_text_copy_width_ready:
    mov r12, rax
    mov r10, r14
    imul r10, rdi
    sub r13, r10
    xor ecx, ecx
gak_read_text_copy:
    cmp rcx, r14
    jae gak_read_text_done
    mov al, BYTE PTR [rbx+r13]
    cmp r15, 3
    jne gak_read_text_copy_byte
    mov al, BYTE PTR [rbx+r13+1]
gak_read_text_copy_byte:
    mov BYTE PTR [r12+rcx+8], al
    add r13, rdi
    inc rcx
    jmp gak_read_text_copy
gak_read_text_done:
    mov rax, r12
    jmp gak_read_text_return
gak_read_text_utf8:
"#,
        );
        writeln!(out, "    mov {}, rbx\n    mov {}, r12\n    mov {}, r13\n    mov {}, r14\n    call gak_native_utf8_text_length\n    cmp rax, 0\n    jle gak_read_text_return\n    mov r14, rax\n    call gak_alloc_str\n    mov r12, rax\n    lea {}, [rax+8]\n    lea {}, [rbx+r13]\n    mov {}, r14\n    call memcpy\n    mov rax, r12\n    jmp gak_read_text_return", self.arg0(), self.arg1(), self.arg2(), self.arg3(), self.arg0(), self.arg1(), self.arg2()).unwrap();
        out.push_str("gak_read_text_utf16:\n    mov rbx, r9\n    mov r15, r14\n    cmp r8, 3\n    jne gak_read_text_utf16_options\n    or r15, 65536\ngak_read_text_utf16_options:\n");
        writeln!(out, "    mov {}, rbx\n    mov {}, r13\n    mov {}, r15\n    xor {}, {}\n    call gak_native_utf16_text\n    cmp rax, 0\n    jle gak_read_text_return\n    mov r14, rax\n    call gak_alloc_str\n    mov r12, rax\n    mov {}, rbx\n    mov {}, r13\n    mov {}, r15\n    lea {}, [rax+8]\n    call gak_native_utf16_text\n    mov rax, r12\n    jmp gak_read_text_return", self.arg0(), self.arg1(), self.arg2(), self.arg3(), self.arg3(), self.arg0(), self.arg1(), self.arg2(), self.arg3()).unwrap();
        out.push_str(
            r#"gak_read_text_none:
    xor eax, eax
    jmp gak_read_text_return
gak_read_text_limit:
    mov rax, -1
gak_read_text_return:
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str(
            r#"    pop rdi
    pop rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
gak_text_limit_message:
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rsi
    push rdi
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str(
            r#"    mov r12, rax
    xor r13d, r13d
    mov ecx, 10
gak_text_count_digits:
    xor edx, edx
    div rcx
    inc r13
    test rax, rax
    jnz gak_text_count_digits
    mov rax, r13
    add rax, gak_text_limit_prefix_end-gak_text_limit_prefix
    add rax, gak_text_limit_suffix_end-gak_text_limit_suffix
    call gak_alloc_str
    mov r14, rax
    lea rdi, [r14+8]
    lea rsi, [rip+gak_text_limit_prefix]
    mov ecx, gak_text_limit_prefix_end-gak_text_limit_prefix
    rep movsb
    lea rdi, [r14+8]
    add rdi, gak_text_limit_prefix_end-gak_text_limit_prefix
    add rdi, r13
    mov rax, r12
    mov ecx, 10
gak_text_write_digits:
    xor edx, edx
    div rcx
    dec rdi
    add dl, 48
    mov BYTE PTR [rdi], dl
    test rax, rax
    jnz gak_text_write_digits
    lea rdi, [r14+8]
    add rdi, gak_text_limit_prefix_end-gak_text_limit_prefix
    add rdi, r13
    lea rsi, [rip+gak_text_limit_suffix]
    mov ecx, gak_text_limit_suffix_end-gak_text_limit_suffix
    rep movsb
    mov rax, r14
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str(
            r#"    pop rdi
    pop rsi
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
"#,
        );
        out.push_str(
            r#"gak_find_strings:
    push rbx
    push r12
    push r13
    push r14
    push r15
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str(
            r#"    mov rbx, rax
    mov r12, rdx
    mov r13, r10
    mov r14, r11
    xor r15d, r15d
    call gak_strings_scan
    cmp rax, -1
    je gak_find_strings_return
    call gak_alloc_list
    mov r15, rax
    call gak_strings_scan
    mov rax, r15
gak_find_strings_return:
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str(
            r#"    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
gak_strings_scan:
    cmp r14, 1
    je gak_strings_scan_ascii
"#,
        );
        let scan_stack = if self.windows { 40 } else { 8 };
        writeln!(out, "    sub rsp, {scan_stack}\n    mov {}, rbx\n    mov {}, r12\n    mov {}, r13\n    mov {}, r15\n    cmp r14, 4\n    je gak_strings_scan_utf8\n    cmp r14, 3\n    jne gak_strings_scan_utf16\n    or {}, 65536\ngak_strings_scan_utf16:\n    call gak_native_utf16_strings_scan\n    jmp gak_strings_scan_return\ngak_strings_scan_utf8:\n    call gak_native_utf8_strings_scan\ngak_strings_scan_return:\n    add rsp, {scan_stack}\n    ret", self.arg0(), self.arg1(), self.arg2(), self.arg3(), self.arg2()).unwrap();
        out.push_str(
            r#"gak_strings_scan_ascii:
    xor r8d, r8d
    xor r9d, r9d
gak_strings_outer:
    cmp r8, r12
    jae gak_strings_done
    cmp r14, 3
    jne gak_strings_outer_low_byte
    lea rcx, [r8+1]
    cmp rcx, r12
    jae gak_strings_skip
    cmp BYTE PTR [rbx+r8], 0
    jne gak_strings_skip
    movzx edx, BYTE PTR [rbx+rcx]
    jmp gak_strings_outer_range
gak_strings_outer_low_byte:
    movzx edx, BYTE PTR [rbx+r8]
    cmp r14, 2
    jne gak_strings_outer_range
    lea rcx, [r8+1]
    cmp rcx, r12
    jae gak_strings_skip
    cmp BYTE PTR [rbx+rcx], 0
    jne gak_strings_skip
gak_strings_outer_range:
    cmp dl, 32
    jb gak_strings_skip
    cmp dl, 126
    ja gak_strings_skip
gak_strings_start:
    mov r10, r8
    xor r11d, r11d
gak_strings_inner:
    cmp r8, r12
    jae gak_strings_run_done
    cmp r14, 3
    jne gak_strings_inner_low_byte
    lea rcx, [r8+1]
    cmp rcx, r12
    jae gak_strings_run_done
    cmp BYTE PTR [rbx+r8], 0
    jne gak_strings_run_done
    movzx edx, BYTE PTR [rbx+rcx]
    jmp gak_strings_inner_range
gak_strings_inner_low_byte:
    movzx edx, BYTE PTR [rbx+r8]
    cmp r14, 2
    jne gak_strings_inner_range
    lea rcx, [r8+1]
    cmp rcx, r12
    jae gak_strings_run_done
    cmp BYTE PTR [rbx+rcx], 0
    jne gak_strings_run_done
gak_strings_inner_range:
    cmp dl, 32
    jb gak_strings_run_done
    cmp dl, 126
    ja gak_strings_run_done
gak_strings_printable:
    inc r11
    cmp r14, 3
    je gak_strings_advance_be
    add r8, r14
    jmp gak_strings_inner
gak_strings_advance_be:
    add r8, 2
    jmp gak_strings_inner
gak_strings_run_done:
    cmp r11, r13
    jb gak_strings_outer
    cmp r9, 10000
    jae gak_strings_too_many
    test r15, r15
    jz gak_strings_count_hit
    mov QWORD PTR [r15+r9*8+8], r10
gak_strings_count_hit:
    inc r9
    jmp gak_strings_outer
gak_strings_skip:
    inc r8
    jmp gak_strings_outer
gak_strings_done:
    mov rax, r9
    ret
gak_strings_too_many:
    mov rax, -1
    ret
"#,
        );
        out.push_str(
            r#"gak_bytes_at:
    test rdx, rdx
    js gak_bytes_index
    cmp rdx, QWORD PTR [rax]
    jae gak_bytes_index
    movzx eax, BYTE PTR [rax+rdx+8]
    ret
gak_to_hex:
    push rbx
    push r12
    push r13
    push r14
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str(
            r#"    mov rbx, rax
    mov r12, rdx
    cmp r12, QWORD PTR [rbx]
    ja gak_bytes_index
    cmp r12, 1048576
    ja gak_bytes_limit
    mov rax, r12
    shl rax, 1
    call gak_alloc_str
    mov r13, rax
    xor r14d, r14d
gak_to_hex_loop:
    cmp r14, r12
    jae gak_to_hex_done
    movzx eax, BYTE PTR [rbx+r14+8]
    mov r10, rax
    shr r10, 4
    lea r11, [rip+gak_hex_digits]
    mov r10b, BYTE PTR [r11+r10]
    mov BYTE PTR [r13+r14*2+8], r10b
    and eax, 15
    mov al, BYTE PTR [r11+rax]
    mov BYTE PTR [r13+r14*2+9], al
    inc r14
    jmp gak_to_hex_loop
gak_to_hex_done:
    mov rax, r13
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str(
            r#"gak_from_hex:
    push rbx
    push r12
    push r13
    push r14
    push r15
"#,
        );
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str(
            r#"    mov rbx, rax
    xor r12d, r12d
    mov r13, QWORD PTR [rbx]
    xor r14d, r14d
gak_from_hex_count:
    cmp r12, r13
    jae gak_from_hex_count_done
    movzx eax, BYTE PTR [rbx+r12+8]
    cmp al, 32
    je gak_from_hex_count_next
    cmp al, 9
    jb gak_from_hex_count_digit
    cmp al, 13
    jbe gak_from_hex_count_next
gak_from_hex_count_digit:
    cmp al, '0'
    jb gak_from_hex_fail_invalid
    cmp al, '9'
    jbe gak_from_hex_count_valid
    cmp al, 'A'
    jb gak_from_hex_fail_invalid
    cmp al, 'F'
    jbe gak_from_hex_count_valid
    cmp al, 'a'
    jb gak_from_hex_fail_invalid
    cmp al, 'f'
    ja gak_from_hex_fail_invalid
gak_from_hex_count_valid:
    inc r14
gak_from_hex_count_next:
    inc r12
    jmp gak_from_hex_count
gak_from_hex_count_done:
    test r14, 1
    jnz gak_from_hex_fail_odd
    shr r14, 1
    cmp r14, 1048576
    ja gak_from_hex_fail_limit
    mov rax, r14
    call gak_alloc_bytes
    mov r15, rax
    xor r12d, r12d
    xor r14d, r14d
    mov r10d, -1
gak_from_hex_write:
    cmp r12, r13
    jae gak_from_hex_done
    movzx eax, BYTE PTR [rbx+r12+8]
    cmp al, 32
    je gak_from_hex_next
    cmp al, 9
    jb gak_from_hex_digit
    cmp al, 13
    jbe gak_from_hex_next
gak_from_hex_digit:
    cmp al, '9'
    jbe gak_from_hex_numeric
    cmp al, 'F'
    jbe gak_from_hex_upper
    sub eax, 87
    jmp gak_from_hex_nibble
gak_from_hex_upper:
    sub eax, 55
    jmp gak_from_hex_nibble
gak_from_hex_numeric:
    sub eax, 48
gak_from_hex_nibble:
    cmp r10d, -1
    jne gak_from_hex_low
    shl eax, 4
    mov r10d, eax
    jmp gak_from_hex_next
gak_from_hex_low:
    or eax, r10d
    mov BYTE PTR [r15+r14+8], al
    inc r14
    mov r10d, -1
gak_from_hex_next:
    inc r12
    jmp gak_from_hex_write
gak_from_hex_done:
    mov rax, r15
    xor edx, edx
    jmp gak_from_hex_exit
gak_from_hex_fail_invalid:
    mov edx, 1
    jmp gak_from_hex_failed
gak_from_hex_fail_odd:
    mov edx, 2
    jmp gak_from_hex_failed
gak_from_hex_fail_limit:
    mov edx, 3
gak_from_hex_failed:
    xor eax, eax
gak_from_hex_exit:
"#,
        );
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop r15\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str(SHA256_RUNTIME);
        out.push_str(CRC32_RUNTIME);
        out.push_str(".globl gak_native_call_hash\ngak_native_call_hash:\n");
        writeln!(
            out,
            "    mov rax, {}\n    mov rdx, {}\n    jmp gak_sha256",
            self.arg0(),
            self.arg1()
        )
        .unwrap();
        out.push_str(
            "gak_bytes_extract:\n    push rbx\n    push r12\n    push r13\n    push r14\n",
        );
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov r13, r10\n    mov rax, r13\n    call gak_alloc_bytes\n    mov r14, rax\n    test r13, r13\n    jz gak_bytes_extract_done\n");
        writeln!(out, "    lea {}, [r14+8]\n    lea {}, [rbx+r12+8]\n    mov {}, r13\n    call memcpy\ngak_bytes_extract_done:\n    mov rax, r14", self.arg0(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_bytes_concat:\n    push rbx\n    push r12\n    push r13\n    push rsi\n    push rdi\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov rax, QWORD PTR [rbx]\n    add rax, QWORD PTR [r12]\n    call gak_alloc_bytes\n    mov r13, rax\n    lea rdi, [r13+8]\n    lea rsi, [rbx+8]\n    mov rcx, QWORD PTR [rbx]\n    rep movsb\n    lea rsi, [r12+8]\n    mov rcx, QWORD PTR [r12]\n    rep movsb\n    mov rax, r13\n");
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rdi\n    pop rsi\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_bytes_repeat:\n    push rbx\n    push r12\n    push r13\n    push r14\n    push rsi\n    push rdi\n");
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov rax, QWORD PTR [rbx]\n    imul rax, r12\n    call gak_alloc_bytes\n    mov r13, rax\n    lea rdi, [r13+8]\n    xor r14d, r14d\n    cmp QWORD PTR [rbx], 0\n    je gak_bytes_repeat_done\ngak_bytes_repeat_loop:\n    cmp r14, r12\n    jae gak_bytes_repeat_done\n    lea rsi, [rbx+8]\n    mov rcx, QWORD PTR [rbx]\n    rep movsb\n    inc r14\n    jmp gak_bytes_repeat_loop\ngak_bytes_repeat_done:\n    mov rax, r13\n");
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop rdi\n    pop rsi\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        for (name, operation) in [("xor", "xor"), ("bit_and", "and"), ("bit_or", "or")] {
            writeln!(out, "gak_bytes_{name}:\n    push rbx\n    push r12\n    push r13\n    push r14\n    push r15").unwrap();
            if self.windows {
                out.push_str("    sub rsp, 32\n");
            }
            writeln!(out, "    mov rbx, rax\n    mov r12, rdx\n    mov rax, QWORD PTR [rbx]\n    call gak_alloc_bytes\n    mov r13, rax\n    xor r14d, r14d\n    xor r15d, r15d\ngak_bytes_{name}_loop:\n    cmp r14, QWORD PTR [rbx]\n    jae gak_bytes_{name}_done\n    mov al, BYTE PTR [rbx+r14+8]\n    {operation} al, BYTE PTR [r12+r15+8]\n    mov BYTE PTR [r13+r14+8], al\n    inc r14\n    inc r15\n    cmp r15, QWORD PTR [r12]\n    jb gak_bytes_{name}_loop\n    xor r15d, r15d\n    jmp gak_bytes_{name}_loop\ngak_bytes_{name}_done:\n    mov rax, r13").unwrap();
            if self.windows {
                out.push_str("    add rsp, 32\n");
            }
            out.push_str("    pop r15\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        }
        out.push_str("gak_bytes_rotate:\n    push rbx\n    push r12\n    push r13\n    push r14\n    push r15\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, rdx\n    mov r15d, r10d\n    mov rax, QWORD PTR [rbx]\n    call gak_alloc_bytes\n    mov r13, rax\n    xor r14d, r14d\ngak_bytes_rotate_loop:\n    cmp r14, QWORD PTR [rbx]\n    jae gak_bytes_rotate_done\n    mov al, BYTE PTR [rbx+r14+8]\n    mov cl, r12b\n    test r15d, r15d\n    jnz gak_bytes_rotate_right\n    rol al, cl\n    jmp gak_bytes_rotate_store\ngak_bytes_rotate_right:\n    ror al, cl\ngak_bytes_rotate_store:\n    mov BYTE PTR [r13+r14+8], al\n    inc r14\n    jmp gak_bytes_rotate_loop\ngak_bytes_rotate_done:\n    mov rax, r13\n");
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop r15\n    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        out.push_str("gak_check_result_message:\n    push rbx\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n");
        }
        writeln!(out, "    mov rbx, rax\n    mov r11, QWORD PTR [rbx]\n    test r11, r11\n    jz gak_check_result_message_invalid\n    cmp r11, 4096\n    ja gak_check_result_message_invalid\n    lea {}, [rbx+8]\n    xor {}, {}\n    mov {}, r11\n    call memchr\n    test rax, rax\n    jnz gak_check_result_message_invalid\n    mov rax, rbx\n    jmp gak_check_result_message_done\ngak_check_result_message_invalid:\n    xor eax, eax\ngak_check_result_message_done:", self.arg0(), self.arg1(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 32\n");
        }
        out.push_str("    pop rbx\n    ret\n");
        out.push_str(
            "gak_prefix_result:\n    push rbx\n    push r12\n    push r13\n    push r14\n",
        );
        if self.windows {
            out.push_str("    sub rsp, 40\n");
        } else {
            out.push_str("    sub rsp, 8\n");
        }
        out.push_str("    mov rbx, rax\n    mov r12, r10\n    mov r13, QWORD PTR [rbx+8]\n    mov r11, QWORD PTR [r12]\n    add r11, QWORD PTR [r13]\n    jc gak_prefix_result_skip\n    mov r10, r11\n    add r10, 8\n    jc gak_prefix_result_skip\n    mov r9, QWORD PTR [rip+gak_str_bytes]\n    add r9, r10\n    jc gak_prefix_result_skip\n    cmp r9, 67108864\n    ja gak_prefix_result_skip\n    mov QWORD PTR [rip+gak_str_bytes], r9\n");
        writeln!(out, "    mov {}, r10\n    call malloc\n    test rax, rax\n    jz gak_alloc_failure\n    mov r14, rax\n    mov r11, QWORD PTR [r12]\n    add r11, QWORD PTR [r13]\n    mov QWORD PTR [r14], r11\n    lea {}, [r14+8]\n    lea {}, [r12+8]\n    mov {}, QWORD PTR [r12]\n    call memcpy\n    mov r10, QWORD PTR [r12]\n    lea {}, [r14+r10+8]\n    lea {}, [r13+8]\n    mov {}, QWORD PTR [r13]\n    call memcpy\n    mov rax, r14\n    mov edx, 1\n    call gak_alloc_result\n    jmp gak_prefix_result_done\ngak_prefix_result_skip:\n    mov rax, rbx\ngak_prefix_result_done:", self.arg0(), self.arg0(), self.arg1(), self.arg2(), self.arg0(), self.arg1(), self.arg2()).unwrap();
        if self.windows {
            out.push_str("    add rsp, 40\n");
        } else {
            out.push_str("    add rsp, 8\n");
        }
        out.push_str("    pop r14\n    pop r13\n    pop r12\n    pop rbx\n    ret\n");
        if self.windows {
            out.push_str(
                r#"gak_cli_utf8_arg:
    push rbx
    sub rsp, 80
    mov rbx, rax
    mov r10, QWORD PTR [rip+gak_cli_cache]
    mov rax, QWORD PTR [r10+rbx*8]
    test rax, rax
    jnz gak_cli_utf8_done
    mov r10, QWORD PTR [rip+gak_argv]
    mov r10, QWORD PTR [r10+rbx*8]
    mov QWORD PTR [rsp+64], r10
    mov ecx, 65001
    xor edx, edx
    mov r8, r10
    mov r9d, -1
    mov QWORD PTR [rsp+32], 0
    mov QWORD PTR [rsp+40], 0
    mov QWORD PTR [rsp+48], 0
    mov QWORD PTR [rsp+56], 0
    call WideCharToMultiByte
    test eax, eax
    jz gak_cli_utf8_failure
    mov QWORD PTR [rsp+72], rax
    mov ecx, eax
    call malloc
    test rax, rax
    jz gak_alloc_failure
    mov r10, QWORD PTR [rip+gak_cli_cache]
    mov QWORD PTR [r10+rbx*8], rax
    mov ecx, 65001
    xor edx, edx
    mov r8, QWORD PTR [rsp+64]
    mov r9d, -1
    mov r10, QWORD PTR [rip+gak_cli_cache]
    mov r10, QWORD PTR [r10+rbx*8]
    mov QWORD PTR [rsp+32], r10
    mov r10, QWORD PTR [rsp+72]
    mov QWORD PTR [rsp+40], r10
    mov QWORD PTR [rsp+48], 0
    mov QWORD PTR [rsp+56], 0
    call WideCharToMultiByte
    test eax, eax
    jz gak_cli_utf8_failure
    mov r10, QWORD PTR [rip+gak_cli_cache]
    mov rax, QWORD PTR [r10+rbx*8]
gak_cli_utf8_done:
    add rsp, 80
    pop rbx
    ret
"#,
            );
        }
        let hunt_runtime = include_str!("native_hunt.S")
            .replace(
                "__SHADOW_ENTER__",
                if self.windows { "    sub rsp, 32" } else { "" },
            )
            .replace(
                "__SHADOW_LEAVE__",
                if self.windows { "    add rsp, 32" } else { "" },
            )
            .replace("__MALLOC_ARG__", self.arg0())
            .replace("__FREE_ARG__", self.arg0());
        out.push_str(&hunt_runtime);
        let entropy_runtime = include_str!("native_entropy.S")
            .replace(
                "__STACK_BYTES__",
                if self.windows { "2080" } else { "2048" },
            )
            .replace("__COUNTS_OFFSET__", if self.windows { "32" } else { "0" });
        out.push_str(&entropy_runtime);
        let patch_runtime = include_str!("native_patch.S")
            .replace(
                "__SHADOW_ENTER__",
                if self.windows { "    sub rsp, 32" } else { "" },
            )
            .replace(
                "__SHADOW_LEAVE__",
                if self.windows { "    add rsp, 32" } else { "" },
            );
        out.push_str(&patch_runtime);
        if self.uses_bits {
            out.push_str(include_str!("native_bits.S"));
        }
        let splice_runtime = include_str!("native_splice.S")
            .replace(
                "__SHADOW_ENTER__",
                if self.windows { "    sub rsp, 32" } else { "" },
            )
            .replace(
                "__SHADOW_LEAVE__",
                if self.windows { "    add rsp, 32" } else { "" },
            );
        out.push_str(&splice_runtime);
        let diff_runtime = include_str!("native_diff.S")
            .replace(
                "__FRAME_ENTER__",
                if self.windows {
                    "    sub rsp, 40"
                } else {
                    "    sub rsp, 8"
                },
            )
            .replace(
                "__FRAME_LEAVE__",
                if self.windows {
                    "    add rsp, 40"
                } else {
                    "    add rsp, 8"
                },
            )
            .replace("__MALLOC_ARG__", self.arg0());
        out.push_str(&diff_runtime);
        for (label, message) in [
            ("gak_call_depth_error", "gak_call_depth_error_msg"),
            ("gak_call_stack_error", "gak_call_stack_error_msg"),
            ("gak_overflow", "gak_overflow_msg"),
            ("gak_divzero", "gak_divzero_msg"),
            ("gak_assert_failed", "gak_assert_failed_msg"),
            ("gak_shift_range", "gak_shift_range_msg"),
            ("gak_limit", "gak_limit_msg"),
            ("gak_range_start", "gak_range_start_msg"),
            ("gak_range_end", "gak_range_end_msg"),
            ("gak_range_step", "gak_range_step_msg"),
            ("gak_range_limit", "gak_range_limit_msg"),
            ("gak_loop_limit", "gak_loop_limit_msg"),
            ("gak_record_limit", "gak_record_limit_msg"),
            ("gak_alloc_failure", "gak_alloc_failure_msg"),
            ("gak_list_limit", "gak_list_limit_msg"),
            ("gak_list_index", "gak_list_index_msg"),
            ("gak_offset_index", "gak_offset_index_msg"),
            ("gak_region_index", "gak_region_index_msg"),
            ("gak_cli_index", "gak_cli_index_msg"),
            ("gak_cli_invalid", "gak_cli_invalid_msg"),
            ("gak_cli_utf8_failure", "gak_cli_utf8_msg"),
            ("gak_str_limit", "gak_str_limit_msg"),
            ("gak_text_slice_range", "gak_text_slice_range_msg"),
            ("gak_text_index", "gak_text_index_msg"),
            ("gak_text_search_alloc", "gak_text_search_alloc_msg"),
            ("gak_text_replace_pattern", "gak_text_replace_pattern_msg"),
            ("gak_text_split_empty", "gak_text_split_empty_msg"),
            ("gak_text_split_pattern", "gak_text_split_pattern_msg"),
            ("gak_text_split_limit", "gak_text_split_limit_msg"),
            ("gak_text_join_limit", "gak_text_join_limit_msg"),
            ("gak_output_failure", "gak_output_failure_msg"),
            ("gak_result_limit", "gak_result_limit_msg"),
            ("gak_hex_invalid", "gak_hex_invalid_msg"),
            ("gak_hex_odd", "gak_hex_odd_msg"),
            ("gak_hex_limit", "gak_hex_limit_msg"),
            ("gak_bytes_limit", "gak_bytes_limit_msg"),
            ("gak_base64_invalid", "gak_base64_invalid_msg"),
            ("gak_utf16_invalid", "gak_utf16_invalid_msg"),
            ("gak_latin1_unrepresentable", "gak_latin1_unrepresentable_msg"),
            ("gak_bytes_index", "gak_bytes_index_msg"),
            ("gak_slice_start", "gak_slice_start_msg"),
            ("gak_slice_end", "gak_slice_end_msg"),
            ("gak_slice_bounds", "gak_slice_bounds_msg"),
            (
                "gak_binary_offset_negative",
                "gak_binary_offset_negative_msg",
            ),
            (
                "gak_binary_length_negative",
                "gak_binary_length_negative_msg",
            ),
            ("gak_binary_range_overflow", "gak_binary_range_overflow_msg"),
            ("gak_binary_out_of_bounds", "gak_binary_out_of_bounds_msg"),
            ("gak_glibc_chunk_truncated", "gak_glibc_chunk_truncated_msg"),
            ("gak_glibc_chunk_invalid_size", "gak_glibc_chunk_invalid_size_msg"),
            ("gak_crc32_seed_range", "gak_crc32_seed_range_msg"),
            ("gak_entropy_window_range", "gak_entropy_window_range_msg"),
            ("gak_entropy_step_range", "gak_entropy_step_range_msg"),
            ("gak_entropy_windows_limit", "gak_entropy_windows_limit_msg"),
            ("gak_bits_offset", "gak_bits_offset_msg"),
            ("gak_bits_count", "gak_bits_count_msg"),
            ("gak_bits_bounds", "gak_bits_bounds_msg"),
            ("gak_bits_order", "gak_bits_order_msg"),
            ("gak_bits_value", "gak_bits_value_msg"),
            ("gak_bits_signed_value", "gak_bits_signed_value_msg"),
            ("gak_analyze_max", "gak_analyze_max_msg"),
            (
                "gak_binary_unknown_decoder",
                "gak_binary_unknown_decoder_msg",
            ),
            ("gak_uleb_truncated", "gak_uleb_truncated_msg"),
            ("gak_uleb_overflow", "gak_uleb_overflow_msg"),
            ("gak_uleb_noncanonical", "gak_uleb_noncanonical_msg"),
            ("gak_sleb_truncated", "gak_sleb_truncated_msg"),
            ("gak_sleb_overflow", "gak_sleb_overflow_msg"),
            ("gak_sleb_noncanonical", "gak_sleb_noncanonical_msg"),
            ("gak_hexdump_limit", "gak_hexdump_limit_msg"),
            ("gak_text_offset_negative", "gak_text_offset_negative_msg"),
            ("gak_max_chars_range", "gak_max_chars_range_msg"),
            ("gak_max_chars_limit", "gak_max_chars_limit_msg"),
            ("gak_text_encoding", "gak_text_encoding_msg"),
            ("gak_text_offset_bounds", "gak_text_offset_bounds_msg"),
            ("gak_text_not_printable", "gak_text_not_printable_msg"),
            (
                "gak_cstring_offset_negative",
                "gak_cstring_offset_negative_msg",
            ),
            ("gak_cstring_max_range", "gak_cstring_max_range_msg"),
            ("gak_cstring_max_limit", "gak_cstring_max_limit_msg"),
            ("gak_cstring_offset_bounds", "gak_cstring_offset_bounds_msg"),
            ("gak_cstring_unterminated", "gak_cstring_unterminated_msg"),
            ("gak_cstring_utf8", "gak_cstring_utf8_msg"),
            ("gak_utf8_length_range", "gak_utf8_length_range_msg"),
            ("gak_utf8_length_limit", "gak_utf8_length_limit_msg"),
            ("gak_utf8_bounds", "gak_utf8_bounds_msg"),
            ("gak_wstring_max_range", "gak_wstring_max_range_msg"),
            ("gak_wstring_max_limit", "gak_wstring_max_limit_msg"),
            ("gak_wstring_encoding", "gak_wstring_encoding_msg"),
            ("gak_wstring_unterminated", "gak_wstring_unterminated_msg"),
            ("gak_wstring_utf16", "gak_wstring_utf16_msg"),
            ("gak_strings_minimum_range", "gak_strings_minimum_range_msg"),
            ("gak_strings_minimum_limit", "gak_strings_minimum_limit_msg"),
            ("gak_strings_many", "gak_strings_many_msg"),
            ("gak_hunt_invalid_hex", "gak_hunt_invalid_hex_msg"),
            ("gak_hunt_hex_limit", "gak_hunt_hex_limit_msg"),
            ("gak_hunt_odd_hex", "gak_hunt_odd_hex_msg"),
            ("gak_hunt_mask_limit", "gak_hunt_mask_limit_msg"),
            ("gak_hunt_empty", "gak_hunt_empty_msg"),
            ("gak_hunt_many", "gak_hunt_many_msg"),
            ("gak_diff_limit_negative", "gak_diff_limit_negative_msg"),
            ("gak_diff_limit", "gak_diff_limit_msg"),
            ("gak_diff_many", "gak_diff_many_msg"),
            ("gak_bit_distance_length", "gak_bit_distance_length_msg"),
            ("gak_diff_memory", "gak_diff_memory_msg"),
            ("gak_patch_empty", "gak_patch_empty_msg"),
            ("gak_patch_limit", "gak_patch_limit_msg"),
            ("gak_splice_insert_limit", "gak_splice_insert_limit_msg"),
            ("gak_splice_empty", "gak_splice_empty_msg"),
            ("gak_splice_size_overflow", "gak_splice_size_overflow_msg"),
            ("gak_splice_size_limit", "gak_splice_size_limit_msg"),
            (
                "gak_observation_value_range",
                "gak_observation_value_range_msg",
            ),
            ("gak_observation_limit", "gak_observation_limit_msg"),
            ("gak_audit_min_negative", "gak_audit_min_negative_msg"),
            ("gak_audit_max_negative", "gak_audit_max_negative_msg"),
            (
                "gak_audit_expected_negative",
                "gak_audit_expected_negative_msg",
            ),
            ("gak_audit_range", "gak_audit_range_msg"),
            ("gak_audit_rule", "gak_audit_rule_msg"),
            (
                "gak_audit_signal_expectation",
                "gak_audit_signal_expectation_msg",
            ),
            ("gak_audit_pattern_limit", "gak_audit_pattern_limit_msg"),
            ("gak_finding_limit", "gak_finding_limit_msg"),
            ("gak_source_depth", "gak_source_depth_msg"),
            ("gak_source_limit", "gak_source_limit_msg"),
            ("gak_source_backing_limit", "gak_source_backing_limit_msg"),
            ("gak_repeat_negative", "gak_repeat_negative_msg"),
            ("gak_repeat_count_limit", "gak_repeat_count_limit_msg"),
            ("gak_xor_empty_key", "gak_xor_empty_key_msg"),
            ("gak_bitwise_empty_key", "gak_bitwise_empty_key_msg"),
            ("gak_rotate_count", "gak_rotate_count_msg"),
            ("gak_pack_negative", "gak_pack_negative_msg"),
            ("gak_pack_encoding", "gak_pack_encoding_msg"),
            ("gak_pack_range_u8", "gak_pack_range_u8_msg"),
            ("gak_pack_range_u16le", "gak_pack_range_u16le_msg"),
            ("gak_pack_range_u16be", "gak_pack_range_u16be_msg"),
            ("gak_pack_range_u24le", "gak_pack_range_u24le_msg"),
            ("gak_pack_range_u24be", "gak_pack_range_u24be_msg"),
            ("gak_pack_range_u32le", "gak_pack_range_u32le_msg"),
            ("gak_pack_range_u32be", "gak_pack_range_u32be_msg"),
            ("gak_pack_range_i8", "gak_pack_range_i8_msg"),
            ("gak_pack_range_i16le", "gak_pack_range_i16le_msg"),
            ("gak_pack_range_i16be", "gak_pack_range_i16be_msg"),
            ("gak_pack_range_i24le", "gak_pack_range_i24le_msg"),
            ("gak_pack_range_i24be", "gak_pack_range_i24be_msg"),
            ("gak_pack_range_i32le", "gak_pack_range_i32le_msg"),
            ("gak_pack_range_i32be", "gak_pack_range_i32be_msg"),
            ("gak_pack_range_i64le", "gak_pack_range_i64le_msg"),
            ("gak_pack_range_i64be", "gak_pack_range_i64be_msg"),
            ("gak_pack_range_sleb128", "gak_pack_range_sleb128_msg"),
            ("gak_result_invalid", "gak_result_invalid_msg"),
            (
                "gak_result_message_success",
                "gak_result_message_success_msg",
            ),
            (
                "gak_result_untyped_success",
                "gak_result_untyped_success_msg",
            ),
        ] {
            writeln!(out, "{label}:\n    lea rax, [rip+{message}]\n    mov r11, {message}_end-{message}\n    jmp gak_error").unwrap();
        }
        if self.uses_file_read || self.uses_python || self.uses_process || self.uses_net {
            out.push_str("gak_native_init_error:\n    mov rax, QWORD PTR [rip+gak_file_error]\n    mov edx, 1\n    call gak_alloc_result\n    jmp gak_uncaught_result\n");
        }
        out.push_str("gak_analyze_error_dynamic:\n    mov edx, 1\n    call gak_alloc_result\n    jmp gak_uncaught_result\n");
        if self.uses_python {
            out.push_str("gak_python_return_type_uncaught:\n    jmp gak_python_error_dynamic\ngak_python_error_dynamic:\n    mov edx, 1\n    call gak_alloc_result\n    jmp gak_uncaught_result\n");
        }
        out.push_str("gak_text_limit_dynamic:\n    mov edx, 1\n    call gak_alloc_result\n    jmp gak_uncaught_result\ngak_uncaught_result:\n    mov rax, QWORD PTR [rax+8]\n    mov r11, QWORD PTR [rax]\n    lea rax, [rax+8]\n    mov rbp, QWORD PTR [rip+gak_main_rbp]\n    mov rsp, rbp\n    cmp BYTE PTR [rip+gak_native_call_dispatch_active], 0\n    je gak_uncaught_result_print\n    cmp DWORD PTR [rip+gak_native_call_serve_mode], 0\n    jne gak_native_call_recover\ngak_uncaught_result_print:\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n    mov ecx, 2\n    mov rdx, rax\n    mov r8, r11\n    call _write\n    mov ecx, 2\n    lea rdx, [rip+gak_newline]\n    mov r8d, 1\n    call _write\n");
        } else {
            out.push_str("    mov edi, 2\n    mov rsi, rax\n    mov rdx, r11\n    call write\n    mov edi, 2\n    lea rsi, [rip+gak_newline]\n    mov edx, 1\n    call write\n");
        }
        out.push_str("    mov eax, 1\n    mov rsp, rbp\n    pop rbp\n    ret\n");
        out.push_str("gak_error:\n    mov rbp, QWORD PTR [rip+gak_main_rbp]\n    mov rsp, rbp\n    cmp BYTE PTR [rip+gak_native_call_dispatch_active], 0\n    je gak_error_print\n    cmp DWORD PTR [rip+gak_native_call_serve_mode], 0\n    jne gak_native_call_recover\ngak_error_print:\n");
        if self.windows {
            out.push_str("    sub rsp, 32\n    mov ecx, 2\n    mov rdx, rax\n    mov r8, r11\n    call _write\n");
        } else {
            out.push_str("    mov edi, 2\n    mov rsi, rax\n    mov rdx, r11\n    call write\n");
        }
        out.push_str("    mov eax, 1\n    mov rsp, rbp\n    pop rbp\n    ret\n");
        writeln!(out, "gak_native_call_recover:\n    mov QWORD PTR [rip+gak_call_depth], 0\n    sub rsp, {reserve}\n    mov {}, rax\n    mov {}, r11\n    call gak_native_call_error\n    call gak_native_call_next\n    test eax, eax\n    jnz gak_native_call_dispatch\n    xor eax, eax\n    mov rsp, rbp\n    pop rbp\n    ret", self.arg0(), self.arg1()).unwrap();
        if !self.windows {
            out.push_str(".section .note.GNU-stack,\"\",@progbits\n");
        }
        Ok(out)
    }
}

#[cfg(test)]
mod source_validation_tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn native_hardening_rejects_fifo_without_waiting_for_writer() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "galeikan-native-hardening-fifo-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let fifo = directory.join("output.native");
        let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let error = verify_native_hardening(&fifo).unwrap_err();
        assert!(error.contains("not a regular file"), "{error}");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn native_hardening_rejects_a_modified_output_header() {
        if Command::new("gcc").arg("--version").output().is_err() {
            return;
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "galeikan-native-hardening-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let source = directory.join("main.gak");
        fs::write(&source, "print 1\n").unwrap();
        let output = compile(&source, false).unwrap();
        verify_native_hardening(&output).unwrap();
        let mut bytes = fs::read(&output).unwrap();
        if cfg!(windows) {
            let report = formats::probe(&bytes).unwrap();
            let flags = report.field("dll_characteristics").unwrap();
            bytes[flags.offset] &= !0x40;
        } else {
            bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
        }
        fs::write(&output, &bytes).unwrap();
        let error = verify_native_hardening(&output).unwrap_err();
        assert!(error.contains(if cfg!(windows) {
            "pe.dynamic_base"
        } else {
            "elf.et_dyn"
        }), "{error}");
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn runtime_error_rewriting_only_changes_exact_branch_targets() {
        let source = "    jne gak_divzero\n    lea rax, [rip+gak_divzero_msg]\n    jmp gak_divzero\n    jmp gak_divzero_extra\n    jmp gak_analyze_error_dynamic\n";
        let mut number = 0;
        let (rewritten, catches) = rewrite_runtime_error_branches(source, || {
            number += 1;
            format!("case_{number}")
        });
        assert_eq!(
            rewritten,
            "    jne case_1\n    lea rax, [rip+gak_divzero_msg]\n    jmp case_1\n    jmp gak_divzero_extra\n    jmp case_2\n"
        );
        assert_eq!(
            catches,
            [
                ("case_1".into(), Some("division by zero")),
                ("case_2".into(), None)
            ]
        );
    }

    #[test]
    fn native_collection_rejects_sources_changed_after_validation() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "galeikan-native-source-validation-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        let root = directory.join("main.gak");
        let child = directory.join("child.gak");
        fs::write(&root, "import child\nprint child.value\n").unwrap();
        fs::write(&child, "let value: i64 = 1\n").unwrap();
        let hashes = runtime::checked_source_hashes(&root).unwrap();
        let path = root.canonicalize().unwrap();
        let project = project::resolve(&path).unwrap();

        fs::write(&child, "let value: i64 = 2\n").unwrap();
        let error = collect_module(
            path.clone(),
            &project,
            &hashes,
            &mut HashSet::new(),
            &mut HashMap::new(),
            &mut Vec::new(),
        )
        .err()
        .unwrap();
        assert!(error.contains("source changed after validation"), "{error}");

        fs::write(&child, "let value: i64 = 1\n").unwrap();
        fs::write(&root, "import child\nprint child.value + 1\n").unwrap();
        let error = collect_module(
            path,
            &project,
            &hashes,
            &mut HashSet::new(),
            &mut HashMap::new(),
            &mut Vec::new(),
        )
        .err()
        .unwrap();
        assert!(error.contains("source changed after validation"), "{error}");
        fs::remove_dir_all(directory).unwrap();
    }
}
