use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct MemoryChild {
    child: Child,
    address: i64,
}

impl MemoryChild {
    fn spawn() -> Option<Self> {
        let source = r#"import ctypes, sys
data = ctypes.create_string_buffer(b'GAK\x00')
if sys.platform.startswith('linux'):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
print(ctypes.addressof(data), flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_scan() -> Option<Self> {
        let source = r#"import ctypes, sys
data = ctypes.create_string_buffer(1048576 + 32)
ctypes.memmove(ctypes.addressof(data) + 1048576 - 2, b'GAK!', 4)
if sys.platform.startswith('linux'):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
print(ctypes.addressof(data), flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    #[cfg(target_os = "linux")]
    fn spawn_named_anon() -> Option<Self> {
        let source = r#"import ctypes, sys
libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t]
libc.mmap.restype = ctypes.c_void_p
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
address = libc.mmap(None, 4096, 3, 0x22, -1, 0)
name = ctypes.create_string_buffer(b'galeikan-test')
named = address and address != ctypes.c_void_p(-1).value and libc.prctl(0x53564d41, 0, address, 4096, ctypes.addressof(name)) == 0
print(address if named else 0, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_pointer_refs() -> Option<Self> {
        let source = r#"import ctypes, sys
data = ctypes.create_string_buffer(1048576 + 32)
address = ctypes.addressof(data)
pointer = address.to_bytes(8, 'little')
ctypes.memmove(address + 1048576 - 4, pointer, 8)
ctypes.memmove(address + 1048576 + 16, pointer, 8)
ctypes.memmove(address + 1048576 + 24, b'\xff' * 8, 8)
if sys.platform.startswith('linux'):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
print(address, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_pointer_chain() -> Option<Self> {
        let source = r#"import ctypes, sys
data = ctypes.create_string_buffer(64)
address = ctypes.addressof(data)
ctypes.memmove(address, (address + 16).to_bytes(8, 'little'), 8)
ctypes.memmove(address + 16, (address + 32).to_bytes(8, 'little'), 8)
ctypes.memmove(address + 24, (address + 48).to_bytes(8, 'little'), 8)
ctypes.memmove(address + 32, (address + 16).to_bytes(8, 'little'), 8)
if sys.platform.startswith('linux'):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
print(address, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_pointer_chain_u32() -> Option<Self> {
        let source = r#"import ctypes, sys
size = 4096
if sys.platform.startswith('win'):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
    kernel.VirtualAlloc.restype = ctypes.c_void_p
    address = 0
    for candidate in range(0x10000000, 0x80000000, 0x10000000):
        address = kernel.VirtualAlloc(ctypes.c_void_p(candidate), size, 0x3000, 0x04) or 0
        if address:
            break
else:
    libc = ctypes.CDLL(None)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t]
    libc.mmap.restype = ctypes.c_void_p
    address = libc.mmap(None, size, 3, 0x62, -1, 0)
    if address == ctypes.c_void_p(-1).value or address > 0xffffffff:
        address = 0
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
if address:
    ctypes.memmove(address, (address + 16).to_bytes(4, 'little'), 4)
    ctypes.memmove(address + 16, (address + 32).to_bytes(4, 'little'), 4)
    ctypes.memmove(address + 24, (address + 48).to_bytes(4, 'little'), 4)
    ctypes.memmove(address + 32, (address + 16).to_bytes(4, 'little'), 4)
print(address, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_scattered_pointer_refs() -> Option<Self> {
        let source = r#"import ctypes, sys
page = 4096
if sys.platform.startswith('win'):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
    kernel.VirtualAlloc.restype = ctypes.c_void_p
    kernel.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    reserved = kernel.VirtualAlloc(None, page * 5, 0x3000, 0x01)
    assert reserved
    address = reserved + page
    old = ctypes.c_ulong()
    assert kernel.VirtualProtect(ctypes.c_void_p(address), page, 0x04, ctypes.byref(old))
    assert kernel.VirtualProtect(ctypes.c_void_p(address + page * 2), page, 0x04, ctypes.byref(old))
else:
    libc = ctypes.CDLL(None)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t]
    libc.mmap.restype = ctypes.c_void_p
    libc.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    reserved = libc.mmap(None, page * 5, 0, 0x22, -1, 0)
    assert reserved != ctypes.c_void_p(-1).value
    address = reserved + page
    assert libc.mprotect(ctypes.c_void_p(address), page, 3) == 0
    assert libc.mprotect(ctypes.c_void_p(address + page * 2), page, 3) == 0
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
value = (0x0123456789abcdef).to_bytes(8, 'little')
ctypes.memmove(address + 8, value, 8)
for index in range(20):
    ctypes.memmove(address + 64 + index * 16, value, 8)
ctypes.memmove(address + page * 2 + 32, value, 8)
print(address, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_wx() -> Option<Self> {
        let source = r#"import ctypes, sys
if sys.platform.startswith('win'):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong, ctypes.c_ulong]
    kernel.VirtualAlloc.restype = ctypes.c_void_p
    address = kernel.VirtualAlloc(None, 4096, 0x3000, 0x40)
else:
    libc = ctypes.CDLL(None)
    libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t]
    libc.mmap.restype = ctypes.c_void_p
    address = libc.mmap(None, 4096, 7, 0x22, -1, 0)
    if address == ctypes.c_void_p(-1).value:
        address = None
print(address or 0, flush=True)
sys.stdin.read(1)
"#;
        Self::spawn_source(source)
    }

    fn spawn_source(source: &str) -> Option<Self> {
        let python = if cfg!(windows) { "python" } else { "python3" };
        if Command::new(python).arg("--version").output().is_err() {
            return None;
        }
        let mut child = Command::new(python)
            .args(["-u", "-c", source])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        BufReader::new(child.stdout.as_mut().unwrap())
            .read_line(&mut line)
            .unwrap();
        let address = line
            .trim()
            .parse()
            .expect("helper did not print an address");
        Some(Self { child, address })
    }
}

impl Drop for MemoryChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn native_process_metadata_is_reclaimed_after_temporary_maps_and_failed_paths() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-process-metadata-{}-{id}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let offsets = format!("[{}]", std::iter::once("-9223372036854775808")
        .chain(std::iter::repeat_n("0", 31)).collect::<Vec<_>>().join(", "));
    let script = root.join("metadata.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn invalid(maps: Regions, address: u64, offsets: List<i64>) -> Result<List<u64>> = process.pointer_path_u32(maps, address, offsets)\nlet maps = process.regions(process.self_pid())\nlet address = process.start_u64(process.at(maps, 0))\nlet offsets: List<i64> = {offsets}\nvar count = 0\nvar valid = true\nvar sampled = 0\nwhile count < 250000 {{\n    if not is_error(invalid(maps, address, offsets)) {{\n        valid = false\n        break\n    }}\n    count = count + 1\n}}\nprint valid\nprint count\nwhile sampled < 200 {{\n    let paths: List<str> = process.modules(process.self_pid())\n    sampled = sampled + 1\n}}\nprint sampled\n"
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable).args(["--allow-process", "self"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.stdout, b"true\n250000\n200\n");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_pointer_reads_reclaim_temporary_metadata() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-pointer-metadata-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-metadata.gak");
    fs::write(
        &script,
        "requires { process.inspect }\nimport std.process\nlet region = process.at(process.heap_candidates(process.self_pid()), 0)\nvar count = 0\nwhile count < 400000 {\n    count = count + 1 + i64(process.read_pointer_u64(region, 0) % 1u64)\n}\nprint count\n",
    )
    .unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert_eq!(output.stdout, b"400000\n");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pointer_refs_u32_read_cross_chunk_memory_in_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_scan() else {
        return;
    };
    let pid = helper.child.id();
    let address = helper.address;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pointer-u32-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-u32.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn too_wide(region: Region) -> Result<Offsets> = process.pointer_refs_u32(region, 4294967296u64, 0, 4)\nfn too_wide_regions(maps: Regions) -> Result<List<u64>> = process.pointer_refs_regions_u32(maps, 4294967296u64, 4, 4)\nfn bad_read(region: Region) -> Result<u64> = process.read_pointer_u32(region, -1)\nlet maps = process.heap_candidates({pid})\nlet region = process.locate_u64(maps, {address}u64)\nlet offset = process.offset_u64(region, {address}u64)\nlet marker = 0x214b4147u64\nlet hits = process.pointer_refs_u32(region, marker, offset, 1048608)\nprint len(hits) == 1\nprint hits[0] - offset == 1048574\nprint process.read_pointer_u32(region, offset + 1048574) == marker\nprint len(process.pointer_refs_u32(region, marker, offset, 0)) == 0\nprint is_error(too_wide(region))\nprint is_error(too_wide_regions(maps))\nprint is_error(bad_read(region))\n"
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for (file, function) in [
        ("refs-u32.gaks", "fn check(region: Region) -> Offsets = process.pointer_refs_u32(region, 1u64, 0, 4)"),
        ("refs-regions-u32.gaks", "fn check(maps: Regions) -> List<u64> = process.pointer_refs_regions_u32(maps, 1u64, 4, 4)"),
        ("read-u32.gaks", "fn check(region: Region) -> u64 = process.read_pointer_u32(region, 0)"),
    ] {
        let undeclared = root.join(file);
        fs::write(&undeclared, format!("import std.process\n{function}\n")).unwrap();
        let checked = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
        assert!(!checked.status.success(), "{file}");
        assert!(String::from_utf8_lossy(&checked.stderr).contains("process.inspect was not declared"), "{file}");
    }
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pointer_refs_across_regions_match_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_scattered_pointer_refs() else {
        return;
    };
    let pid = helper.child.id();
    let address = helper.address;
    let target = 0x0123456789abcdef_u64;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pointer-regions-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-regions.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn bad(maps: Regions, target: u64, per_region: i64, total: i64) -> Result<List<u64>> = process.pointer_refs_regions_u64(maps, target, per_region, total)\nlet maps = process.heap_candidates({pid})\nlet hits = process.pointer_refs_regions_u64(maps, {target}u64, 4096, 16777216)\nlet hits32 = process.pointer_refs_regions_u32(maps, 0x89abcdefu64, 4096, 16777216)\nvar first = false\nvar second = false\nvar first32 = false\nvar second32 = false\nfor hit in hits {{\n    if hit == {address}u64 + 8u64 {{\n        first = true\n    }}\n    if hit == {address}u64 + 8224u64 {{\n        second = true\n    }}\n}}\nfor hit in hits32 {{\n    if hit == {address}u64 + 8u64 {{\n        first32 = true\n    }}\n    if hit == {address}u64 + 8224u64 {{\n        second32 = true\n    }}\n}}\nprint first\nprint second\nprint first32\nprint second32\nprint len(process.pointer_refs_regions_u64(maps, {target}u64, 0, 16777216)) == 0\nprint len(process.pointer_refs_regions_u64(maps, {target}u64, 4096, 0)) == 0\nprint is_error(bad(maps, {target}u64, -1, 4096))\nprint is_error(bad(maps, {target}u64, 4096, 16777217))\n"
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn refs(maps: Regions) -> List<u64> = process.pointer_refs_regions_u64(maps, 1u64, 8, 8)\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pattern_search_across_regions_matches_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_scattered_pointer_refs() else {
        return;
    };
    let pid = helper.child.id();
    let address = helper.address;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pattern-regions-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pattern-regions.gaks");
    fs::write(&script, format!(r#"requires {{ process.inspect }}
import std.process
from std.result import is_error
fn invalid_pattern(maps: Regions) -> Result<List<u64>> = process.hunt_regions(maps, hex"", 4096, 0)
fn invalid_limit(maps: Regions) -> Result<List<u64>> = process.hunt_regions(maps, hex"ef", 4096, 16777217)
let maps = process.heap_candidates({pid})
let hits = process.hunt_regions(maps, hex"ef cd ab 89 67 45 23 01", 4096, 16777216)
let masked = process.hunt_regions(maps, "hex:ef cd ?? 89 67 45 23 01", 4096, 16777216)
var first = false
var second = false
for hit in hits {{
    if hit == {address}u64 + 8u64 {{
        first = true
    }}
    if hit == {address}u64 + 8224u64 {{
        second = true
    }}
}}
print first
print second
print len(hits) >= 22
print len(masked) >= 2
print len(process.hunt_regions(maps, hex"ef", 0, 16777216)) == 0
print len(process.hunt_regions(maps, hex"ef", 4096, 0)) == 0
print is_error(invalid_pattern(maps))
print is_error(invalid_limit(maps))
"#)).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn hunt(maps: Regions) -> List<u64> = process.hunt_regions(maps, hex\"ef\", 8, 8)\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn repeated_sparse_region_searches_do_not_exhaust_native_metadata() {
    let pid = std::process::id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-sparse-region-search-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("sparse-region-search.gaks");
    fs::write(
        &script,
        "requires { process.inspect }\nimport std.process\nlet maps = process.images(process.self_pid())\nvar count = 0\nvar all_empty = true\nwhile count < 900 {\n    let hits = process.hunt_regions(maps, hex\"01 02 03 04 05 06 07 08\", 1, 1)\n    if len(hits) != 0 {\n        all_empty = false\n    }\n    count = count + 1\n}\nprint count\nprint all_empty\n",
    )
    .unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", "self"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"900\ntrue\n", "{engine}");
    }
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable).args(["--allow-process", "self"]).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"900\ntrue\n");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pointer_chain_u32_matches_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_pointer_chain_u32() else {
        return;
    };
    if helper.address == 0 {
        return;
    }
    let pid = helper.child.id();
    let address = helper.address;
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pointer-chain-u32-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-chain-u32.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn bad_depth(maps: Regions) -> Result<List<u64>> = process.pointer_chain_u32(maps, {address}u64, 33)\nfn bad_cycle(maps: Regions) -> Result<List<u64>> = process.pointer_chain_u32(maps, {address}u64, 3)\nfn bad_path(maps: Regions) -> Result<List<u64>> = process.pointer_path_u32(maps, {address}u64, [0, -1000000000000000])\nlet maps = process.heap_candidates({pid})\nlet chain = process.pointer_chain_u32(maps, {address}u64, 2)\nlet path = process.pointer_path_u32(maps, {address}u64, [0, 8])\nprint len(chain) == 3\nprint chain[0] == {address}u64\nprint chain[1] == {address}u64 + 16u64\nprint chain[2] == {address}u64 + 32u64\nprint len(process.pointer_chain_u32(maps, {address}u64, 0)) == 1\nprint path[1] == {address}u64 + 16u64\nprint path[2] == {address}u64 + 48u64\nprint process.pointer_path_u32(maps, {address}u64 + 32u64, [-8])[1] == {address}u64 + 48u64\nprint is_error(bad_depth(maps))\nprint is_error(bad_cycle(maps))\nprint is_error(bad_path(maps))\n"
    )).unwrap();
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn chain(maps: Regions) -> List<u64> = process.pointer_chain_u32(maps, 1u64, 1)\n").unwrap();
    let checked = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("process.inspect was not declared"));
    let undeclared_path = root.join("undeclared-path.gaks");
    fs::write(&undeclared_path, "import std.process\nfn path(maps: Regions) -> List<u64> = process.pointer_path_u32(maps, 1u64, [0])\n").unwrap();
    let checked = Command::new(galeikan).arg("check").arg(&undeclared_path).output().unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("process.inspect was not declared"));
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pointer_chain_is_bounded_and_matches_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_pointer_chain() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pointer-chain-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-chain.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn bad(maps: Regions, address: u64, depth: i64) -> Result<List<u64>> = process.pointer_chain_u64(maps, address, depth)\nfn bad_path(maps: Regions, address: u64, offsets: List<i64>) -> Result<List<u64>> = process.pointer_path_u64(maps, address, offsets)\nlet maps = process.heap_candidates({pid})\nlet chain: List<u64> = process.pointer_chain_u64(maps, {}u64, 2)\nlet path = process.pointer_path_u64(maps, chain[0], [0, 8])\nprint len(chain) == 3\nprint chain[0] == {}u64\nprint chain[1] == {}u64\nprint chain[2] == {}u64\nprint len(process.pointer_chain_u64(maps, {}u64, 0)) == 1\nprint is_error(bad(maps, {}u64, 3))\nprint is_error(bad(maps, {}u64, 1))\nprint is_error(bad(maps, {}u64, -1))\nprint is_error(bad(maps, {}u64, 33))\nprint len(path) == 3\nprint path[1] == {}u64\nprint path[2] == {}u64\nprint len(process.pointer_path_u64(maps, {}u64, [])) == 1\nprint process.pointer_path_u64(maps, {}u64, [-8])[1] == {}u64\nprint is_error(bad_path(maps, {}u64, [0, 0, 0]))\nprint is_error(bad_path(maps, {}u64, [0, -1000000000000000]))\n",
        helper.address, helper.address, helper.address + 16, helper.address + 32,
        helper.address, helper.address, helper.address + 40, helper.address,
        helper.address, helper.address + 16, helper.address + 48, helper.address,
        helper.address + 32, helper.address + 48, helper.address, helper.address
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn chain(maps: Regions) -> List<u64> = process.pointer_chain_u64(maps, 1u64, 1)\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let undeclared_path = root.join("undeclared-path.gaks");
    fs::write(&undeclared_path, "import std.process\nfn path(maps: Regions) -> List<u64> = process.pointer_path_u64(maps, 1u64, [0])\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared_path).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn pointer_refs_find_live_cross_chunk_values_in_all_execution_modes() {
    let Some(helper) = MemoryChild::spawn_pointer_refs() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-pointer-refs-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("pointer-refs.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn bad(region: Region, target: u64, offset: i64) -> Result<Offsets> = process.pointer_refs_u64(region, target, offset, -1)\nfn bad_read(region: Region) -> Result<u64> = process.read_pointer_u64(region, -1)\nlet maps = process.heap_candidates({pid})\nlet region = process.locate_u64(maps, {}u64)\nlet offset = process.offset_u64(region, {}u64)\nlet hits = process.pointer_refs_u64(region, {}u64, offset, 1048608)\nprint len(hits) == 2\nprint hits[0] - offset == 1048572\nprint hits[1] - offset == 1048592\nprint len(process.pointer_refs_u64(region, {}u64, offset, 0)) == 0\nprint is_error(bad(region, {}u64, offset))\nprint process.read_pointer_u64(region, offset + 1048572) == {}u64\nprint process.read_pointer_u64(region, offset + 1048592) == {}u64\nprint process.read_pointer_u64(region, offset + 1048600) == 18446744073709551615u64\nprint is_error(bad_read(region))\n",
        helper.address, helper.address, helper.address, helper.address, helper.address,
        helper.address, helper.address
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn find(region: Region) -> Offsets = process.pointer_refs_u64(region, 1u64, 0, 8)\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let undeclared_read = root.join("undeclared-read.gaks");
    fs::write(&undeclared_read, "import std.process\nfn read(region: Region) -> u64 = process.read_pointer_u64(region, 0)\n").unwrap();
    let check = Command::new(galeikan).arg("check").arg(&undeclared_read).output().unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("process.inspect was not declared"));
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_region_search_matches_all_engines() {
    let Some(helper) = MemoryChild::spawn_scan() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-region-search-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("region-search.gaks");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn bad_length(region: Region, offset: i64) -> Result<Offsets> = process.hunt_region(region, hex\"47 41 4b 21\", offset, -1)\nfn too_large(region: Region, offset: i64) -> Result<Offsets> = process.hunt_region(region, hex\"47 41 4b 21\", offset, 16777217)\nfn empty_pattern(region: Region, offset: i64) -> Result<Offsets> = process.hunt_region(region, hex\"\", offset, 4)\nfn too_many(region: Region, offset: i64) -> Result<Offsets> = process.hunt_region(region, hex\"00\", offset, 10001)\nfn bad_hex(region: Region, offset: i64) -> Result<Offsets> = process.hunt_region(region, \"hex:4\", offset, 4)\nlet maps = process.regions({pid})\nlet region = process.locate(maps, {})\nlet offset = process.offset(region, {})\nlet hits = process.hunt_region(region, hex\"47 41 4b 21\", offset, 1048608)\nprint process.kind(region)\nprint len(hits)\nprint hits[0] - offset\nprint process.hunt_region(region, \"hex:47 41 ?? 21\", offset, 1048608)[0] - offset\nprint process.hunt_region(region, \"hex:47 41 4? 21\", offset, 1048608)[0] - offset\nprint process.hunt_region(region, \"GAK!\", offset, 1048608)[0] - offset\nprint is_error(bad_length(region, offset))\nprint is_error(too_large(region, offset))\nprint is_error(empty_pattern(region, offset))\nprint is_error(too_many(region, offset))\nprint is_error(bad_hex(region, offset))\nprint len(process.hunt_region(region, hex\"47 41 4b 21\", offset, 0))\n",
            helper.address, helper.address
        ),
    )
    .unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = format!("{}\n1\n1048574\n1048574\n1048574\n1048574\ntrue\ntrue\ntrue\ntrue\ntrue\n0\n", if cfg!(windows) { "private" } else { "anonymous" });
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout.as_slice(), expected.as_bytes(), "{engine}");
    }
    let built = Command::new(galeikan)
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout.as_slice(), expected.as_bytes());
    if Command::new("gcc").arg("--version").output().is_ok() {
        let compiled = Command::new(galeikan)
            .arg("compile")
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout.as_slice(), expected.as_bytes());
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_children_are_typed_sorted_and_permissioned_in_all_engines() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let parent = std::process::id();
    let child = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-children-test-{parent}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("children.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nfrom std.list import count\n\
             let children: List<i64> = process.children({parent})\n\
             var found = false\nvar sorted = true\nvar previous = 0\n\
             for child in children {{\n    if child == {child} {{\n        found = true\n    }}\n    if child <= previous {{\n        sorted = false\n    }}\n    previous = child\n}}\n\
             print found\nprint sorted\nprint count(process.children({child})) == 0\n"
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let compiled = Command::new(binary)
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args([
                "--engine",
                engine,
                "--allow-process",
                &parent.to_string(),
                "--allow-process",
                &child.to_string(),
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"true\ntrue\ntrue\n");
    }
    let native = Command::new(&executable)
        .args([
            "--allow-process",
            &parent.to_string(),
            "--allow-process",
            &child.to_string(),
        ])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"true\ntrue\ntrue\n");
    for denied in [
        Command::new(binary)
            .arg("run")
            .arg(&script)
            .output()
            .unwrap(),
        Command::new(&executable).output().unwrap(),
    ] {
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_thread_ids_are_typed_permissioned_and_available_in_native_code() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-thread-ids-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("threads.gak");
    fs::write(
        &script,
        "requires { process.inspect }\nimport std.process\nfrom std.list import count\n\
         let ids: List<i64> = process.thread_ids(process.self_pid())\n\
         var sorted = true\nvar previous = 0\n\
         for id in ids {\n    if id <= previous {\n        sorted = false\n    }\n    previous = id\n}\n\
         print count(ids) > 0\nprint sorted\nprint process.executable(process.self_pid()) != \"\"\nprint process.parent_pid(process.self_pid()) == __PARENT__\n"
            .replace("__PARENT__", &std::process::id().to_string()),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let compiled = Command::new(binary)
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", "self"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"true\ntrue\ntrue\ntrue\n");
    }
    let native = Command::new(&executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"true\ntrue\ntrue\ntrue\n");
    for denied in [
        Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap(),
        Command::new(&executable).output().unwrap(),
    ] {
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_process_snapshot_matches_vm_and_requires_pid_grant() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-native-process-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("snapshot.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nimport std.binary\nimport std.bytes\nlet source: Source = process.snapshot({pid}, {}, 4)\nlet unsigned: Source = process.snapshot_u64({pid}, {}u64, 4)\nprint bytes.to_hex(binary.extract(source, 0, 4))\nprint bytes.to_hex(binary.extract(unsigned, 0, 4))\nprint source\n",
            helper.address, helper.address
        ),
    )
    .unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    let denied_self = Command::new(&executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(!denied_self.status.success());
    assert!(String::from_utf8_lossy(&denied_self.stderr).contains("process access not allowed"));
    let native = Command::new(&executable)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"47414b00\n47414b00\n"));
    let invalid_grant = Command::new(&executable)
        .args(["--allow-process", "0"])
        .output()
        .unwrap();
    assert!(!invalid_grant.status.success());
    assert!(String::from_utf8_lossy(&invalid_grant.stderr).contains("invalid process grant"));
    let undeclared = root.join("undeclared.gak");
    fs::write(
        &undeclared,
        "import std.process\nlet source: Source = process.snapshot(1, 1, 4)\nprint source\n",
    )
    .unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&undeclared)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("process.inspect"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_process_snapshot_errors_are_catchable() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-native-process-error-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("error.gak");
    fs::write(&script, "requires { process.inspect }\nimport std.process\nfrom std.result import is_error\nfn checked() -> Result<Source> {\n    let source: Source = process.snapshot(process.self_pid(), 1, 4)\n    return source\n}\nprint is_error(checked())\n").unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"true\n");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_process_snapshot_rejects_negative_inputs_like_vm() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-native-process-negative-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("negative.gak");
    fs::write(
        &script,
        "requires { process.inspect }\nimport std.process\nfrom std.result import message\nfn bad_address() -> Result<Source> = process.snapshot(process.self_pid(), -1, 1)\nfn bad_length() -> Result<Source> = process.snapshot(process.self_pid(), 1, -1)\nfn bad_region_offset() -> Result<Source> {\n    let region: Region = process.at(process.images(process.self_pid()), 0)\n    return process.snapshot_region(region, -1, 1)\n}\nfn bad_region_length() -> Result<Source> {\n    let region: Region = process.at(process.images(process.self_pid()), 0)\n    return process.snapshot_region(region, 0, -1)\n}\nfn bad_at_address() -> Result<Source> {\n    let regions: Regions = process.regions(process.self_pid())\n    return process.snapshot_at(regions, -1, 1)\n}\nprint message(bad_address())\nprint message(bad_length())\nprint message(bad_region_offset())\nprint message(bad_region_length())\nprint message(bad_at_address())\n",
    )
    .unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-process", "self"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"process address out of range\nprocess length out of range\nregion offset out of range\nregion length out of range\nprocess address out of range\n");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn heap_candidates_match_across_execution_modes() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-heap-candidates-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("heap-candidates.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nlet maps = process.heap_candidates({pid})\nlet region = process.locate_u64(maps, {}u64)\nprint process.count(maps) > 0\nprint process.start_u64(region) <= {}u64\nprint process.end_u64(region) > {}u64\nprint process.size_u64(region) == process.end_u64(region) - process.start_u64(region)\nprint process.mapped_bytes(maps) >= process.size_u64(region)\nprint process.access(region) == \"rw-\"\nprint process.image_backed(region) == false\nprint process.kind(region) == \"private\" or process.kind(region) == \"heap\" or process.kind(region) == \"anonymous\"\n",
        helper.address, helper.address, helper.address
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_region_comparison_tracks_live_memory_in_all_engines() {
    let source = r#"import ctypes, sys
data = ctypes.create_string_buffer(b'GAK\x00')
if sys.platform.startswith('linux'):
    libc = ctypes.CDLL(None)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
address = ctypes.addressof(data)
print(address, flush=True)
sys.stdin.read(1)
ctypes.memmove(address + 1, b'X', 1)
print('changed', flush=True)
sys.stdin.read(1)
"#;
    let Some(mut helper) = MemoryChild::spawn_source(source) else { return; };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-region-compare-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    fs::write(root.join("helper.py"), "def seven():\n    return 7\n").unwrap();
    let script = root.join("compare.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect, python.exec }}\nimport py.helper\nimport std.binary\nimport std.bytes\nimport std.process\nimport std.result\nfrom std.result import is_error\nfn original() -> Result<Source> = result.ok(binary.snapshot(bytes.from_hex(\"47414b00\")))\nfn bad_range(region: Region, baseline: Source) -> Result<Diff> = process.compare_region(region, baseline, process.size(region), 4)\nfn bad_limit(region: Region, baseline: Source, offset: i64) -> Result<Diff> = process.compare_region(region, baseline, offset, 10001)\nlet maps = process.regions({pid})\nlet region = process.locate_u64(maps, {}u64)\nlet baseline = result.recover(if true {{ original() }} else {{ result.ok(helper.seven()) }}, binary.snapshot(bytes.from_hex(\"00000000\")))\nlet offset = process.offset_u64(region, {}u64)\nlet diff = process.compare_region(region, baseline, offset, 4)\nprint is_error(bad_range(region, baseline))\nprint is_error(bad_limit(region, baseline, offset))\nprint binary.diff_count(diff)\nif binary.diff_count(diff) > 0 {{\n    print binary.diff_offsets(diff)[0]\n}} else {{\n    print -1\n}}\n",
        helper.address, helper.address,
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = root.join("undeclared.gaks");
    fs::write(&undeclared, "import std.process\nfn delta(region: Region, baseline: Source) -> Diff = process.compare_region(region, baseline, 0, 1)\n").unwrap();
    let checked = Command::new(galeikan).arg("check").arg(&undeclared).output().unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("process.inspect"));
    let built_bundle = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "{}", String::from_utf8_lossy(&built_bundle.stderr));
    let executable = if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        Some(PathBuf::from(String::from_utf8(built.stdout).unwrap().trim()))
    } else { None };
    let run = |engine: &str| {
        let python = if cfg!(windows) { "python" } else { "python3" };
        if engine == "native" {
            Command::new(executable.as_ref().unwrap()).args(["--allow-process", &pid.to_string(), "--allow-python", python])
                .output().unwrap()
        } else if engine == "bundle" {
            Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
                .args(["--allow-process", &pid.to_string(), "--allow-python", python])
                .output().unwrap()
        } else {
            Command::new(galeikan).arg("run").arg(&script)
                .args(["--engine", engine, "--allow-process", &pid.to_string(), "--allow-python", python])
                .output().unwrap()
        }
    };
    for engine in ["ast", "vm", "bundle", "native"] {
        if engine == "native" && executable.is_none() { continue; }
        let output = run(engine);
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"true\ntrue\n0\n-1\n", "{engine}");
    }
    helper.child.stdin.as_mut().unwrap().write_all(b"x").unwrap();
    let mut acknowledgement = String::new();
    BufReader::new(helper.child.stdout.as_mut().unwrap()).read_line(&mut acknowledgement).unwrap();
    assert_eq!(acknowledgement.trim(), "changed");
    for engine in ["ast", "vm", "bundle", "native"] {
        if engine == "native" && executable.is_none() { continue; }
        let output = run(engine);
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"true\ntrue\n1\n1\n", "{engine}");
    }
    let wrong = root.join("wrong-baseline.gaks");
    fs::write(&wrong, format!(
        "requires {{ process.inspect, python.exec }}\nimport py.helper\nimport std.process\nlet maps = process.regions({pid})\nlet region = process.locate_u64(maps, {}u64)\nlet baseline = helper.seven()\nprint process.compare_region(region, baseline, 0, 4)\n",
        helper.address,
    )).unwrap();
    let python = if cfg!(windows) { "python" } else { "python3" };
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&wrong)
            .args(["--engine", engine, "--allow-process", &pid.to_string(), "--allow-python", python])
            .output().unwrap();
        assert!(!output.status.success(), "{engine} accepted integer baseline");
    }
    if executable.is_some() {
        let built = Command::new(galeikan).arg("compile").arg(&wrong).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let wrong_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(wrong_executable)
            .args(["--allow-process", &pid.to_string(), "--allow-python", python])
            .output().unwrap();
        assert!(!output.status.success(), "native accepted integer baseline");
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn named_private_anonymous_mapping_is_a_heap_candidate_in_all_engines() {
    let Some(helper) = MemoryChild::spawn_named_anon() else {
        return;
    };
    if helper.address == 0 {
        return;
    }
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-named-anon-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("named-anon.gaks");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nlet all = process.regions({pid})\nlet region = process.locate_u64(all, {}u64)\nlet heaps = process.heap_candidates({pid})\nlet candidate = process.locate_u64(heaps, {}u64)\nprint process.kind(region)\nprint process.kind(candidate)\nprint process.sharing(candidate)\nprint process.label(candidate)\n",
            helper.address, helper.address
        ),
    )
    .unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"anonymous\nanonymous\nprivate\n[anon:galeikan-test]\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable)
            .args(["--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn shared_anonymous_mapping_is_not_a_heap_candidate_in_all_engines() {
    let source = r#"import ctypes, sys
libc = ctypes.CDLL(None)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_size_t]
libc.mmap.restype = ctypes.c_void_p
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
assert libc.prctl(0x59616d61, ctypes.c_ulong(-1).value, 0, 0, 0) == 0
address = libc.mmap(None, 4096, 3, 0x21, -1, 0)
print(address if address != ctypes.c_void_p(-1).value else 0, flush=True)
sys.stdin.read(1)
"#;
    let Some(helper) = MemoryChild::spawn_source(source) else {
        return;
    };
    if helper.address == 0 {
        return;
    }
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-shared-anon-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("shared-anon.gaks");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nfrom std.result import is_error\nfn heap_lookup(maps: Regions) -> Result<Region> = process.locate_u64(maps, {}u64)\nlet region = process.locate_u64(process.regions({pid}), {}u64)\nprint process.sharing(region)\nprint is_error(heap_lookup(process.heap_candidates({pid})))\n",
            helper.address, helper.address
        ),
    )
    .unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"shared\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable)
            .args(["--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn readable_executable_and_wx_regions_match_across_execution_modes() {
    let Some(helper) = MemoryChild::spawn_wx() else {
        return;
    };
    assert_ne!(helper.address, 0, "RWX test mapping could not be allocated");
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-wx-regions-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("wx_regions.gaks");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.text import starts_with\nlet all: Regions = process.regions({pid})\nlet readable: Regions = process.readable_regions({pid})\nlet executable: Regions = process.executable_regions({pid})\nlet non_image: Regions = process.non_image_executable_regions({pid})\nlet writable: Regions = process.writable_regions({pid})\nlet wx: Regions = process.wx_regions({pid})\nlet region: Region = process.locate_u64(wx, {}u64)\nlet non_image_region: Region = process.locate_u64(non_image, {}u64)\nlet readable_region: Region = process.locate_u64(readable, {}u64)\nvar all_readable = true\nfor item in readable {{\n    if not starts_with(process.access(item), \"r\") {{\n        all_readable = false\n    }}\n}}\nprint process.count(readable) > 0\nprint process.count(all) >= process.count(readable)\nprint all_readable\nprint process.access(readable_region) == \"rwx\"\nprint process.count(executable) > 0\nprint process.count(non_image) > 0\nprint process.count(non_image) <= process.count(executable)\nprint not process.image_backed(non_image_region)\nprint process.access(non_image_region) == \"rwx\"\nprint process.count(wx) > 0\nprint process.count(all) >= process.count(executable)\nprint process.count(writable) >= process.count(wx)\nprint process.access(region) == \"rwx\"\nprint process.start_u64(region) <= {}u64\nprint process.end_u64(region) > {}u64\n",
        helper.address, helper.address, helper.address, helper.address, helper.address
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"true\n".repeat(15);
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-process", &pid.to_string()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
        let native = Command::new(executable)
            .args(["--allow-process", &pid.to_string()]).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn process_region_labels_replace_invalid_utf8_in_all_engines() {
    let source = r#"import mmap, os, sys
fd = os.memfd_create(b'gak-\xff-\xe2\x82-\xed\xa0\x80-\xc0\x80-\xc3\xa9')
os.ftruncate(fd, 4096)
mapped = mmap.mmap(fd, 4096, flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ)
print(1, flush=True)
sys.stdin.read(1)
"#;
    let Some(helper) = MemoryChild::spawn_source(source) else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("galeikan-region-utf8-{pid}-{id}"));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("region-utf8.gak");
    fs::write(&script, format!(
        "requires {{ process.inspect }}\nimport std.process\nfrom std.text import contains\nvar found = false\nfor region in process.regions({pid}) {{\n    if contains(process.label(region), \"gak-�\") {{\n        print process.label(region)\n        found = true\n    }}\n}}\nprint found\n"
    )).unwrap();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut outputs = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        outputs.push(output.stdout);
    }
    if Command::new("gcc").arg("--version").output().is_ok() {
        let built = Command::new(galeikan).arg("compile").arg(&script).output().unwrap();
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).args(["--allow-process", &pid.to_string()])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        outputs.push(native.stdout);
    }
    let expected = std::str::from_utf8(&outputs[0]).unwrap();
    assert!(expected.contains("gak-�"), "{expected}");
    assert!(expected.contains("é"), "{expected}");
    assert!(expected.ends_with("true\n"), "{expected}");
    for output in &outputs[1..] {
        assert_eq!(output, &outputs[0]);
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_process_regions_locate_live_memory_and_match_vm() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-native-regions-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("regions.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nimport std.binary\nimport std.bytes\nimport std.text\nlet regions: Regions = process.regions({pid})\nlet images: Regions = process.images({pid})\nlet writable: Regions = process.writable_regions({pid})\nlet region: Region = process.locate_u64(regions, {}u64)\nlet offset: i64 = process.offset_u64(region, {}u64)\nlet reference: str = process.reference(region, {}u64)\nprint process.count(regions) > 0\nprint process.count(images) > 0\nprint process.count(writable) > 0\nprint text.contains(process.access(process.at(writable, 0)), \"w\")\nprint process.pid(region) == {pid}\nprint process.start_u64(region) <= {}u64\nprint process.end_u64(region) > {}u64\nprint process.size(region) > 0\nprint process.access(region)\nprint process.image_backed(region)\nprint process.start_u64(process.at(regions, 0)) <= process.end_u64(process.at(regions, 0))\nprint process.address_u64(region, offset) == {}u64\nprint process.resolve(region, reference) == {}u64\nprint reference\nprint region\nprint regions\nfor item in images {{\n    print process.image_backed(item)\n    break\n}}\nprint bytes.to_hex(binary.extract(process.snapshot_region(region, offset, 4), 0, 4))\nprint bytes.to_hex(binary.extract(process.snapshot_at_u64(regions, {}u64, 4), 0, 4))\nprint bytes.to_hex(binary.extract(process.snapshot_ref(region, reference, 4), 0, 4))\nprint process.snapshot_ref(region, reference, 4)\n",
            helper.address, helper.address, helper.address, helper.address, helper.address, helper.address, helper.address, helper.address
        ),
    )
    .unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    let native = Command::new(&executable)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn native_process_region_boundary_error_is_catchable() {
    if Command::new("gcc").arg("--version").output().is_err() {
        return;
    }
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-native-region-boundary-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("boundary.gak");
    fs::write(&script, "requires { process.inspect }\nimport std.process\nfrom std.result import is_error\nfn checked() -> Result<Source> {\n    let regions: Regions = process.regions(process.self_pid())\n    let region: Region = process.at(regions, 0)\n    return process.snapshot_region(region, process.size(region), 1)\n}\nprint is_error(checked())\n").unwrap();
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"true\n");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_u64_addresses_can_locate_and_snapshot_memory() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-process-u64-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("unsigned.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nimport std.binary\nimport std.bytes\nlet regions = process.regions({pid})\nlet address: u64 = {}u64\nlet region = process.locate_u64(regions, address)\nlet reference = process.reference(region, address)\nlet source = process.snapshot_u64({pid}, address, 4)\nlet source_at = process.snapshot_at_u64(regions, process.resolve(region, reference), 4)\nprint process.start_u64(region) <= address\nprint process.end_u64(region) > address\nprint process.address_u64(region, process.offset_u64(region, address)) == address\nprint process.resolve(region, reference) == address\nprint bytes.to_hex(binary.extract(source, 0, 4))\nprint bytes.to_hex(binary.extract(source_at, 0, 4))\n",
            helper.address
        ),
    )
    .unwrap();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            "true\ntrue\ntrue\ntrue\n47414b00\n47414b00\n"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_snapshot_needs_module_root_and_pid_grants_in_ast_vm_bundle() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("galeikan-process-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let module = root.join("collector.gak");
    let script = root.join("main.gak");
    fs::write(
        &module,
        "import std.process\nfn capture(pid: i64, address: i64) -> Source = process.snapshot(pid, address, 4)\n",
    )
    .unwrap();
    let main_source = format!(
        "requires {{ process.inspect }}\nimport collector\nfrom std.binary import deep, size\nlet source = collector.capture({pid}, {})\nimpact deep(source, 0, \"u16le\")\nprint size(source)\n",
        helper.address
    );
    fs::write(&script, &main_source).unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let check = Command::new(binary)
        .arg("check")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("was not declared with requires in"));

    fs::write(
        &module,
        "requires { process.inspect }\nimport std.process\nfn capture(pid: i64, address: i64) -> Source = process.snapshot(pid, address, 4)\n",
    )
    .unwrap();
    let no_grant = root.join("no-grant.gak");
    fs::write(&no_grant, "import collector\nprint 1\n").unwrap();
    let check = Command::new(binary)
        .arg("check")
        .arg(&no_grant)
        .output()
        .unwrap();
    assert!(!check.status.success());
    assert!(String::from_utf8_lossy(&check.stderr).contains("root script does not grant it"));

    let denied = Command::new(binary)
        .arg("run")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("decoder: u16le, value: 16711"), "{stdout}");
        assert!(stdout.contains(&format!("process {pid} @")), "{stdout}");
        assert!(stdout.ends_with("4\n"), "{stdout}");
    }
    let built = Command::new(binary)
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let bundle: PathBuf = script.with_extension("gakb");
    fs::remove_file(&script).unwrap();
    fs::remove_file(&module).unwrap();
    let output = Command::new(binary)
        .arg("exec")
        .arg(&bundle)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("value: 16711"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn regions_find_and_snapshot_a_live_allocation_in_ast_vm_bundle() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("galeikan-region-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("regions.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\nimport std.process\nimport std.binary\n\
             let regions: Regions = process.regions({pid})\n\
             let region: Region = process.locate(regions, {})\n\
             print process.access(region)\n\
             print process.address(region, process.offset(region, {})) == {}\n\
             impact binary.deep(process.snapshot_at(regions, {}, 4), 0, \"u16le\")\n",
            helper.address, helper.address, helper.address, helper.address
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let denied = Command::new(binary)
        .arg("run")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("value: 16711"), "{stdout}");
        assert!(stdout.contains("region"), "{stdout}");
        assert!(stdout.contains("true"), "{stdout}");
    }
    let invalid = root.join("invalid.gaks");
    fs::write(
        &invalid,
        format!(
            "requires {{ process.inspect }}\nfrom std.process import regions, locate, address, size\nlet region = locate(regions({pid}), {})\nprint address(region, size(region))\n",
            helper.address
        ),
    )
    .unwrap();
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&invalid)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("offset is outside process region"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let demo = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("process_regions.gak");
    let output = Command::new(binary)
        .arg("run")
        .arg(&demo)
        .args(["--allow-process", &pid.to_string(), "--"])
        .args([pid.to_string(), helper.address.to_string(), "4".into()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("decoder: u8, value: 71"));
    let built = Command::new(binary)
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let bundle = script.with_extension("gakb");
    fs::remove_file(&script).unwrap();
    let output = Command::new(binary)
        .arg("exec")
        .arg(&bundle)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("value: 16711"));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn executable_images_are_permissioned_and_available_in_ast_vm_bundle() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("galeikan-image-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("images.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\n\
             from std.process import images, count, at, image_backed, access, label\n\
             let mappings: Regions = images({pid})\n\
             let first: Region = at(mappings, 0)\n\
             print count(mappings)\n\
             print image_backed(first)\n\
             print access(first)\n\
             print label(first)\n"
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let denied = Command::new(binary)
        .arg("run")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));

    let mut baseline = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
        let lines = stdout.lines().collect::<Vec<_>>();
        assert_eq!(lines.len(), 4, "{stdout}");
        assert!(lines[0].parse::<usize>().unwrap() > 0);
        assert_eq!(lines[1], "true");
        assert!(lines[2].ends_with('x'));
        assert!(!lines[3].is_empty());
        if let Some(expected) = &baseline {
            assert_eq!(expected, &stdout);
        } else {
            baseline = Some(stdout);
        }
    }

    let built = Command::new(binary)
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let bundle = script.with_extension("gakb");
    fs::remove_file(&script).unwrap();
    let output = Command::new(binary)
        .arg("exec")
        .arg(&bundle)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n"),
        baseline.unwrap()
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn process_modules_deduplicate_executable_image_paths_in_ast_vm_bundle() {
    let Some(helper) = MemoryChild::spawn() else {
        return;
    };
    let pid = helper.child.id();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "galeikan-module-path-test-{}-{id}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();
    let script = root.join("modules.gak");
    fs::write(
        &script,
        format!(
            "requires {{ process.inspect }}\n\
             from std.process import modules\n\
             from std.list import count\n\
             let paths: List<str> = modules({pid})\n\
             print count(paths)\n\
             for path in paths {{\n\
                 print path\n\
             }}\n"
        ),
    )
    .unwrap();
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let denied = Command::new(binary)
        .arg("run")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("process access not allowed"));

    let check_paths = |output: &std::process::Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout).replace("\r\n", "\n");
        let lines = stdout.lines().collect::<Vec<_>>();
        let count = lines[0].parse::<usize>().unwrap();
        assert!(count > 0, "{stdout}");
        assert_eq!(count, lines.len() - 1, "{stdout}");
        let mut seen = std::collections::HashSet::new();
        for path in &lines[1..] {
            assert!(!path.is_empty() && *path != "image", "{stdout}");
            let key = if cfg!(windows) {
                path.to_lowercase()
            } else {
                (*path).to_owned()
            };
            assert!(seen.insert(key), "duplicate module path: {stdout}");
        }
    };
    let mut vm_stdout = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        check_paths(&output);
        if engine == "vm" {
            vm_stdout = output.stdout;
        }
    }
    if Command::new("gcc").arg("--version").output().is_ok() {
        let compiled = Command::new(binary)
            .arg("compile")
            .arg(&script)
            .output()
            .unwrap();
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native_denied = Command::new(&executable).output().unwrap();
        assert!(!native_denied.status.success());
        assert!(
            String::from_utf8_lossy(&native_denied.stderr).contains("process access not allowed")
        );
        let native = Command::new(&executable)
            .args(["--allow-process", &pid.to_string()])
            .output()
            .unwrap();
        check_paths(&native);
        assert_eq!(native.stdout, vm_stdout);
    }
    let built = Command::new(binary)
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let bundle = script.with_extension("gakb");
    fs::remove_file(&script).unwrap();
    let output = Command::new(binary)
        .arg("exec")
        .arg(&bundle)
        .args(["--allow-process", &pid.to_string()])
        .output()
        .unwrap();
    check_paths(&output);
    fs::remove_dir_all(root).unwrap();
}
