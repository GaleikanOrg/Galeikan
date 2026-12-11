use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);

#[test]
fn standalone_language_examples_match_ast_vm_bundle_and_native() {
    if !gcc_available() { return; }
    for (name, source) in [
        ("hello.gak", include_str!("../examples/hello.gak")),
        ("logic.gak", include_str!("../examples/logic.gak")),
        ("integer_boundaries.gak", include_str!("../examples/integer_boundaries.gak")),
        ("native_scalar.gak", include_str!("../examples/native_scalar.gak")),
        ("native_range.gak", include_str!("../examples/native_range.gak")),
        ("decision_chain.gak", include_str!("../examples/decision_chain.gak")),
        ("conditional_actions.gak", include_str!("../examples/conditional_actions.gak")),
        ("early_return.gak", include_str!("../examples/early_return.gak")),
        ("exhaustive_return.gak", include_str!("../examples/exhaustive_return.gak")),
        ("bytes.gak", include_str!("../examples/bytes.gak")),
        ("strings.gak", include_str!("../examples/strings.gak")),
        ("hex_view.gak", include_str!("../examples/hex_view.gak")),
        ("while_scan.gak", include_str!("../examples/while_scan.gak")),
        ("result_probe.gak", include_str!("../examples/result_probe.gak")),
        ("packed_fields.gak", include_str!("../examples/packed_fields.gak")),
        ("entropy.gak", include_str!("../examples/entropy.gak")),
        ("disassemble.gak", include_str!("../examples/disassemble.gak")),
        ("byte_total.gak", include_str!("../examples/byte_total.gak")),
        ("binary_diff.gak", include_str!("../examples/binary_diff.gak")),
        ("instruction_effects.gak", include_str!("../examples/instruction_effects.gak")),
        ("instruction_operands.gak", include_str!("../examples/instruction_operands.gak")),
        ("ret_gadget_starts.gak", include_str!("../examples/ret_gadget_starts.gak")),
        ("cfg_predecessors.gak", include_str!("../examples/cfg_predecessors.gak")),
        ("masked_hunt.gak", include_str!("../examples/masked_hunt.gak")),
        ("bit_distance.gak", include_str!("../examples/bit_distance.gak")),
        ("patch.gak", include_str!("../examples/patch.gak")),
    ] {
        let sandbox = Sandbox::new();
        let script = sandbox.write(name, source);
        let built = sandbox.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(&executable).output().unwrap();
        assert!(native.status.success(), "{name}/native: {}", String::from_utf8_lossy(&native.stderr));
        for engine in ["ast", "vm"] {
            let interpreted = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
            assert!(interpreted.status.success(), "{name}/{engine}: {}", String::from_utf8_lossy(&interpreted.stderr));
            assert_eq!(native.stdout, interpreted.stdout, "{name}/{engine} output differs from native");
        }
        let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("build").arg(&script).output().unwrap();
        assert!(built_bundle.status.success(), "{name}/build: {}", String::from_utf8_lossy(&built_bundle.stderr));
        let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("exec").arg(script.with_extension("gakb")).output().unwrap();
        assert!(bundle.status.success(), "{name}/exec: {}", String::from_utf8_lossy(&bundle.stderr));
        assert_eq!(native.stdout, bundle.stdout, "{name}/bundle output differs from native");
    }
}

#[test]
fn local_module_examples_match_ast_vm_bundle_and_native() {
    if !gcc_available() {
        return;
    }
    for (entry, helper, entry_source, helper_source) in [
        (
            "list_workflow.gak",
            "list_workflow_helper.gak",
            include_str!("../examples/list_workflow.gak"),
            include_str!("../examples/list_workflow_helper.gak"),
        ),
        (
            "native_modules/main.gak",
            "native_modules/helpers.gak",
            include_str!("../examples/native_modules/main.gak"),
            include_str!("../examples/native_modules/helpers.gak"),
        ),
        (
            "module_values/main.gak",
            "module_values/settings.gak",
            include_str!("../examples/module_values/main.gak"),
            include_str!("../examples/module_values/settings.gak"),
        ),
    ] {
        let sandbox = Sandbox::new();
        let script = sandbox.write(entry, entry_source);
        sandbox.write(helper, helper_source);
        let mut reference = None;
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine])
                .output()
                .unwrap();
            assert!(output.status.success(), "{entry}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            if let Some(expected) = &reference {
                assert_eq!(&output.stdout, expected, "{entry}/{engine}");
            } else {
                reference = Some(output.stdout);
            }
        }
        let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("build")
            .arg(&script)
            .output()
            .unwrap();
        assert!(built_bundle.status.success(), "{entry}/build: {}", String::from_utf8_lossy(&built_bundle.stderr));
        let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("exec")
            .arg(script.with_extension("gakb"))
            .output()
            .unwrap();
        assert!(bundle.status.success(), "{entry}/exec: {}", String::from_utf8_lossy(&bundle.stderr));
        assert_eq!(bundle.stdout, reference.as_ref().unwrap().as_slice(), "{entry}/bundle");
        let built_native = sandbox.compile(&script);
        assert!(built_native.status.success(), "{entry}/compile: {}", String::from_utf8_lossy(&built_native.stderr));
        let executable = PathBuf::from(String::from_utf8(built_native.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{entry}/native: {}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, reference.as_ref().unwrap().as_slice(), "{entry}/native");
    }
}

#[test]
fn case_effect_file_examples_link_natively() {
    if !gcc_available() { return; }
    for (name, source) in [
        ("audit_hunt", include_str!("../examples/audit_hunt.gak")),
        ("hardening_audit", include_str!("../examples/hardening_audit.gak")),
        ("section_wx", include_str!("../examples/section_wx.gak")),
        ("relro_audit", include_str!("../examples/relro_audit.gak")),
    ] {
        let s = Sandbox::new();
        let script = s.write(&format!("{name}.gak"), source);
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
    }
}

#[test]
fn case_effect_programs_run_natively_without_silent_case_export() {
    if !gcc_available() { return; }
    for (name, source) in [
        ("case_report", include_str!("../examples/case_report.gak")),
        ("case_lineage", include_str!("../examples/case_lineage.gak")),
        ("splice", include_str!("../examples/splice.gak")),
        ("lab_mutations", include_str!("../examples/lab_mutations.gak")),
    ] {
        let s = Sandbox::new();
        let script = s.write(&format!("{name}.gak"), source);
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(&executable).output().unwrap();
        assert!(native.status.success(), "{name}: {}", String::from_utf8_lossy(&native.stderr));
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
            assert!(output.status.success(), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(native.stdout, output.stdout, "{name}/{engine}");
        }
        let case_path = s.0.join("native-case.json");
        let rejected = Command::new(&executable).arg("--case").arg(&case_path).output().unwrap();
        assert!(!rejected.status.success(), "{name} silently accepted --case");
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("native case export is not yet supported"),
            "{name}: {}", String::from_utf8_lossy(&rejected.stderr));
        assert!(!case_path.exists(), "{name} created an incomplete case");
        let literal = Command::new(&executable).args(["--", "--case"]).output().unwrap();
        assert!(literal.status.success(), "{name}: --case after -- was rejected");
    }
    let s = Sandbox::new();
    let script = s.write("plain.gak", "print 1\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let rejected = Command::new(&executable).args(["--case", "plain-case.json"]).output().unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("native case export is not yet supported"));
    let literal = Command::new(&executable).args(["--", "--case"]).output().unwrap();
    assert!(literal.status.success(), "--case after -- was rejected");
}

#[test]
fn ar_archives_extract_members_for_iced_disassembly_across_engines() {
    if !gcc_available() { return; }
    fn append_member(archive: &mut Vec<u8>, name: &[u8], data: &[u8]) {
        assert!(name.len() <= 16);
        let mut header = [b' '; 60];
        header[..name.len()].copy_from_slice(name);
        let size = data.len().to_string();
        header[48..48 + size.len()].copy_from_slice(size.as_bytes());
        header[58..60].copy_from_slice(b"`\n");
        archive.extend_from_slice(&header);
        archive.extend_from_slice(data);
        if data.len() & 1 != 0 { archive.push(b'\n'); }
    }
    let mut archive = b"!<arch>\n".to_vec();
    append_member(&mut archive, b"//", b"very_long_object_member.o/\n");
    append_member(&mut archive, b"/0", &[0x90, 0xc3]);
    let bsd_name = b"bsd_long_member.o";
    let mut bsd_data = bsd_name.to_vec();
    bsd_data.extend_from_slice(&[0x90, 0xc3]);
    append_member(&mut archive, format!("#1/{}", bsd_name.len()).as_bytes(), &bsd_data);
    append_member(&mut archive, b"short.o/", &[0xcc]);
    let s = Sandbox::new();
    let sample = s.0.join("sample.a");
    fs::write(&sample, archive).unwrap();
    let script = s.write("archive.gak", "requires { file.read }\nimport std.asm\nimport std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet archive = binary.analyze(cli.arg(0), 4096)\nlet code = formats.archive_data(archive, 0)\nlet decoded = asm.linear_source(code, 0, 0x1000u64, 64, 2)\nprint formats.archive_count(archive)\nprint formats.archive_name(archive, 0)\nprint formats.archive_size(archive, 0)\nprint bytes.to_hex(binary.extract(code, 0, 2))\nprint asm.mnemonic(asm.at(decoded, 0))\nprint asm.mnemonic(asm.at(decoded, 1))\nprint formats.archive_name(archive, 1)\nprint formats.archive_size(archive, 1)\nprint formats.archive_name(archive, 2)\nprint formats.archive_size(archive, 2)\nprint formats.archive_offset_u64(archive, 2) > 8u64\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let expected = b"3\nvery_long_object_member.o\n2\n90c3\nnop\nret\nbsd_long_member.o\n2\nshort.o\n1\ntrue\n";
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&sample).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&sample).output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let mut oversized = fs::read(&sample).unwrap();
    oversized[56..66].copy_from_slice(b"9999999999");
    for (file, contents, message) in [
        ("thin.a", b"!<thin>\n".as_slice(), "thin archives with external members are unsupported"),
        ("truncated.a", b"!<arch>\nshort".as_slice(), "truncated archive member header"),
        ("oversized.a", oversized.as_slice(), "archive member extends beyond captured Source"),
    ] {
        let invalid = s.0.join(file);
        fs::write(&invalid, contents).unwrap();
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&invalid).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&invalid).output().unwrap()
            };
            assert!(!output.status.success(), "{file}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(message),
                "{file}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
    let index_script = s.write("archive-index.gak", "requires { file.read }\nimport std.binary\nimport std.cli\nimport std.formats\nlet archive = binary.analyze(cli.arg(0), 4096)\nlet index = cli.int(1)\nprint formats.archive_name(archive, index)\n");
    let built = s.compile(&index_script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let index_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for index in ["-1", "3"] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&index_executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&index_script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            };
            assert!(!output.status.success(), "{index}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("archive member index out of range"),
                "{index}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
    let lookup_script = s.write("archive-lookup.gak", "requires { file.read }\nimport std.binary\nimport std.cli\nimport std.formats\nlet archive = binary.analyze(cli.arg(0), 4096)\nlet index = formats.archive_index(archive, cli.arg(1))\nprint index\nprint formats.archive_name(archive, index)\n");
    let built = s.compile(&lookup_script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let lookup_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (name, expected) in [
        ("very_long_object_member.o", "0\nvery_long_object_member.o\n"),
        ("bsd_long_member.o", "1\nbsd_long_member.o\n"),
        ("short.o", "2\nshort.o\n"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&lookup_executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&sample).arg(name).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&lookup_script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&sample).arg(name).output().unwrap()
            };
            assert!(output.status.success(), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected.as_bytes(), "{name}/{engine}");
        }
    }
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&lookup_executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&sample).arg("missing.o").output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&lookup_script)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&sample).arg("missing.o").output().unwrap()
        };
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("archive member not found"),
            "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

#[test]
fn ethernet_ipv4_tcp_udp_views_match_across_engines() {
    if !gcc_available() { return; }
    fn hex(bytes: &[u8]) -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() }
    let s = Sandbox::new();
    let tcp_script = s.write("tcp-frame.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet frame = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet network = formats.ethernet_payload(frame)\nlet segment = formats.ipv4_payload(network)\nlet data = formats.tcp_payload(segment)\nprint formats.ethernet_type_u64(frame)\nprint formats.ipv4_source(network)\nprint formats.ipv4_destination(network)\nprint formats.ipv4_protocol(network)\nprint formats.ipv4_fragment_offset(network)\nprint formats.ipv4_more_fragments(network)\nprint formats.tcp_source_port(segment)\nprint formats.tcp_destination_port(segment)\nprint formats.tcp_flags_u64(segment)\nprint bytes.to_hex(binary.extract(data, 0, 3))\n");
    let udp_script = s.write("udp-frame.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet frame = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet network = formats.ethernet_payload(frame)\nlet datagram = formats.ipv4_payload(network)\nlet data = formats.udp_payload(datagram)\nprint formats.ethernet_type_u64(frame)\nprint formats.ipv4_source(network)\nprint formats.ipv4_destination(network)\nprint formats.ipv4_protocol(network)\nprint formats.udp_source_port(datagram)\nprint formats.udp_destination_port(datagram)\nprint bytes.to_hex(binary.extract(data, 0, 4))\n");
    let compile = |script: &Path| {
        let built = s.compile(script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        PathBuf::from(String::from_utf8(built.stdout).unwrap().trim())
    };
    let tcp_executable = compile(&tcp_script);
    let udp_executable = compile(&udp_script);
    let mut tcp = vec![0_u8; 18 + 43];
    tcp[12..18].copy_from_slice(&[0x81, 0x00, 0, 1, 0x08, 0x00]);
    tcp[18] = 0x45;
    tcp[20..22].copy_from_slice(&43_u16.to_be_bytes());
    tcp[26] = 64;
    tcp[27] = 6;
    tcp[30..34].copy_from_slice(&[192, 0, 2, 1]);
    tcp[34..38].copy_from_slice(&[198, 51, 100, 2]);
    tcp[38..40].copy_from_slice(&12345_u16.to_be_bytes());
    tcp[40..42].copy_from_slice(&443_u16.to_be_bytes());
    tcp[50] = 0x50;
    tcp[51] = 0x18;
    tcp[58..61].copy_from_slice(b"GAK");
    let mut udp = vec![0_u8; 14 + 32 + 4];
    udp[12..14].copy_from_slice(&[0x08, 0x00]);
    udp[14] = 0x45;
    udp[16..18].copy_from_slice(&32_u16.to_be_bytes());
    udp[22] = 64;
    udp[23] = 17;
    udp[26..30].copy_from_slice(&[203, 0, 113, 7]);
    udp[30..34].copy_from_slice(&[192, 0, 2, 8]);
    udp[34..36].copy_from_slice(&53_u16.to_be_bytes());
    udp[36..38].copy_from_slice(&53000_u16.to_be_bytes());
    udp[38..40].copy_from_slice(&12_u16.to_be_bytes());
    udp[42..46].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    for (script, executable, bytes, expected) in [
        (&tcp_script, &tcp_executable, &tcp, "2048\n192.0.2.1\n198.51.100.2\n6\n0\nfalse\n12345\n443\n24\n47414b\n"),
        (&udp_script, &udp_executable, &udp, "2048\n203.0.113.7\n192.0.2.8\n17\n53\n53000\ndeadbeef\n"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(bytes);
            let output = if engine == "native" {
                Command::new(executable).arg(&encoded).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(script)
                    .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
            };
            assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
        }
    }
    let walkthrough = s.write("packet_walk.gak", include_str!("../examples/packet_walk.gak"));
    let walkthrough_executable = compile(&walkthrough);
    let mut capture = vec![0_u8; 24];
    capture[..4].copy_from_slice(b"\xd4\xc3\xb2\xa1");
    capture[4..8].copy_from_slice(&[2, 0, 4, 0]);
    capture[16..20].copy_from_slice(&64_u32.to_le_bytes());
    capture[20..24].copy_from_slice(&1_u32.to_le_bytes());
    for value in [1_u32, 0, tcp.len() as u32, tcp.len() as u32] {
        capture.extend_from_slice(&value.to_le_bytes());
    }
    capture.extend_from_slice(&tcp);
    let capture_path = s.0.join("walk.pcap");
    fs::write(&capture_path, capture).unwrap();
    let expected = b"2048\n192.0.2.1\n198.51.100.2\n6\n0\nfalse\n12345\n443\n24\n3\n";
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&walkthrough_executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&capture_path).arg("0").output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&walkthrough)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&capture_path).arg("0").output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    for (script, executable, bytes, error) in [
        (&tcp_script, &tcp_executable, tcp[..13].to_vec(), "truncated Ethernet header"),
        (&tcp_script, &tcp_executable, { let mut v = tcp.clone(); v[20..22].copy_from_slice(&44_u16.to_be_bytes()); v }, "IPv4 total length outside captured Source"),
        (&tcp_script, &tcp_executable, { let mut v = tcp.clone(); v[50] = 0x40; v }, "invalid TCP header length"),
        (&udp_script, &udp_executable, { let mut v = udp.clone(); v[38..40].copy_from_slice(&13_u16.to_be_bytes()); v }, "UDP length outside captured Source"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(&bytes);
            let output = if engine == "native" {
                Command::new(executable).arg(&encoded).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(script)
                    .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
            };
            assert!(!output.status.success(), "{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(error),
                "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn ipv6_extension_views_match_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("ipv6-frame.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet frame = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet network = formats.ethernet_payload(frame)\nlet datagram = formats.ipv6_payload(network)\nlet data = formats.udp_payload(datagram)\nprint formats.ethernet_type_u64(frame)\nprint formats.ipv6_source(network)\nprint formats.ipv6_destination(network)\nprint formats.ipv6_next_header(network)\nprint formats.ipv6_hop_limit(network)\nprint formats.ipv6_fragment_offset(network)\nprint formats.ipv6_more_fragments(network)\nprint formats.udp_source_port(datagram)\nprint formats.udp_destination_port(datagram)\nprint bytes.to_hex(binary.extract(data, 0, 4))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut frame = vec![0_u8; 14 + 40 + 8 + 8 + 12];
    frame[12..14].copy_from_slice(&[0x86, 0xdd]);
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&28_u16.to_be_bytes());
    frame[20] = 0;
    frame[21] = 64;
    frame[22..38].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    frame[38..54].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    frame[54] = 44;
    frame[62] = 17;
    frame[70..72].copy_from_slice(&53_u16.to_be_bytes());
    frame[72..74].copy_from_slice(&53000_u16.to_be_bytes());
    frame[74..76].copy_from_slice(&12_u16.to_be_bytes());
    frame[78..82].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let expected = b"34525\n2001:0db8:0000:0000:0000:0000:0000:0001\n2001:0db8:0000:0000:0000:0000:0000:0002\n17\n64\n0\nfalse\n53\n53000\ndeadbeef\n";
    for engine in ["ast", "vm", "native"] {
        let encoded = hex(&frame);
        let output = if engine == "native" {
            Command::new(&executable).arg(&encoded).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    for (invalid, reason) in [
        ({ let mut v = frame.clone(); v[18..20].copy_from_slice(&29_u16.to_be_bytes()); v }, "IPv6 payload length outside captured Source"),
        ({ let mut v = frame.clone(); v[55] = 7; v }, "IPv6 extension length outside declared payload"),
        ({ let mut v = frame.clone(); v[54] = 51; v[55] = 0; v }, "IPv6 extension length outside declared payload"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(&invalid);
            let output = if engine == "native" {
                Command::new(&executable).arg(&encoded).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
            };
            assert!(!output.status.success(), "{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(reason), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn glibc_chunk_metadata_and_body_match_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("glibc-chunk.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet source = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet offset = cli.int(1)\nlet bits = cli.int(2)\nlet body = formats.glibc_chunk_body(source, offset, bits)\nprint formats.glibc_chunk_prev_size_u64(source, offset, bits)\nprint formats.glibc_chunk_size_u64(source, offset, bits)\nprint formats.glibc_chunk_flags_u64(source, offset, bits)\nprint bytes.to_hex(binary.extract(body, 0, binary.size(body)))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut chunk64 = vec![0_u8; 8 + 32];
    chunk64[8..16].copy_from_slice(&16_u64.to_le_bytes());
    chunk64[16..24].copy_from_slice(&36_u64.to_le_bytes());
    chunk64[24..40].copy_from_slice(b"0123456789abcdef");
    let mut chunk32 = vec![0_u8; 4 + 16];
    chunk32[4..8].copy_from_slice(&8_u32.to_le_bytes());
    chunk32[8..12].copy_from_slice(&16_u32.to_le_bytes());
    chunk32[12..20].copy_from_slice(b"abcdefgh");
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    for (bytes, offset, bits, expected) in [
        (&chunk64, "8", "64", "16\n32\n4\n30313233343536373839616263646566\n"),
        (&chunk32, "4", "32", "8\n16\n0\n6162636465666768\n"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(bytes);
            let output = if engine == "native" {
                Command::new(&executable).args([&encoded, offset, bits]).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--", &encoded, offset, bits]).output().unwrap()
            };
            assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
        }
    }
    for (bytes, offset, bits, error) in [
        (chunk64[..23].to_vec(), "8", "64", "truncated glibc chunk header"),
        ({ let mut v = chunk64.clone(); v[16..24].copy_from_slice(&8_u64.to_le_bytes()); v }, "8", "64", "invalid glibc chunk size"),
        (chunk64[..30].to_vec(), "8", "64", "glibc chunk body outside captured Source"),
        (chunk64.clone(), "-1", "64", "glibc chunk offset out of range"),
        (chunk64.clone(), "8", "16", "glibc chunk bitness must be 32 or 64"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(&bytes);
            let output = if engine == "native" {
                Command::new(&executable).args([&encoded, offset, bits]).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--", &encoded, offset, bits]).output().unwrap()
            };
            assert!(!output.status.success(), "{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(error), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn glibc_next_chunk_boundary_tag_matches_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("glibc-next.gak", "import std.binary\nimport std.cli\nimport std.formats\nlet source = binary.snapshot(binary.from_hex(cli.arg(0)))\nprint formats.glibc_chunk_next_prev_inuse(source, 0, cli.int(1))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    for bits in [32, 64] {
        let size = if bits == 32 { 16_usize } else { 32_usize };
        let word = if bits == 32 { 4_usize } else { 8_usize };
        for next_inuse in [false, true] {
            let mut bytes = vec![0_u8; size * 2];
            for index in 0..word {
                bytes[word + index] = (size >> (index * 8)) as u8;
                bytes[size + word + index] = ((size | next_inuse as usize) >> (index * 8)) as u8;
            }
            let encoded = hex(&bytes);
            let expected: &[u8] = if next_inuse { b"true\n" } else { b"false\n" };
            for engine in ["ast", "vm", "native"] {
                let output = if engine == "native" {
                    Command::new(&executable).args([&encoded, &bits.to_string()]).output().unwrap()
                } else {
                    Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                        .args(["--engine", engine, "--", &encoded, &bits.to_string()]).output().unwrap()
                };
                assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
                assert_eq!(output.stdout, expected, "{engine}, {bits}");
            }
            let missing_next = hex(&bytes[..size]);
            for engine in ["ast", "vm", "native"] {
                let output = if engine == "native" {
                    Command::new(&executable).args([&missing_next, &bits.to_string()]).output().unwrap()
                } else {
                    Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                        .args(["--engine", engine, "--", &missing_next, &bits.to_string()]).output().unwrap()
                };
                assert!(!output.status.success(), "{engine}, {bits}");
                assert!(String::from_utf8_lossy(&output.stderr).contains("truncated glibc chunk header"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            }
            let mut malformed_next = bytes.clone();
            malformed_next[size + word..size + 2 * word].fill(0);
            let malformed_next = hex(&malformed_next);
            for engine in ["ast", "vm", "native"] {
                let output = if engine == "native" {
                    Command::new(&executable).args([&malformed_next, &bits.to_string()]).output().unwrap()
                } else {
                    Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                        .args(["--engine", engine, "--", &malformed_next, &bits.to_string()]).output().unwrap()
                };
                assert!(!output.status.success(), "{engine}, {bits}");
                assert!(String::from_utf8_lossy(&output.stderr).contains("invalid glibc chunk size"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            }
            let mut mmap_chunk = bytes.clone();
            mmap_chunk[word] |= 2;
            let mmap_chunk = hex(&mmap_chunk);
            for engine in ["ast", "vm", "native"] {
                let output = if engine == "native" {
                    Command::new(&executable).args([&mmap_chunk, &bits.to_string()]).output().unwrap()
                } else {
                    Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                        .args(["--engine", engine, "--", &mmap_chunk, &bits.to_string()]).output().unwrap()
                };
                assert!(!output.status.success(), "{engine}, {bits}");
                assert!(String::from_utf8_lossy(&output.stderr).contains("mmap glibc chunk has no adjacent chunk"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            }
        }
    }
}

#[test]
fn dns_packet_views_match_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("dns-packet.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet packet = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet data = formats.dns_answer_data(packet, 0)\nprint formats.dns_id_u64(packet)\nprint formats.dns_flags_u64(packet)\nprint formats.dns_question_count(packet)\nprint formats.dns_answer_count(packet)\nprint formats.dns_question_name(packet, 0)\nprint formats.dns_question_type_u64(packet, 0)\nprint formats.dns_question_class_u64(packet, 0)\nprint formats.dns_answer_name(packet, 0)\nprint formats.dns_answer_type_u64(packet, 0)\nprint formats.dns_answer_class_u64(packet, 0)\nprint formats.dns_answer_ttl_u64(packet, 0)\nprint bytes.to_hex(binary.extract(data, 0, binary.size(data)))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut packet = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    packet.extend_from_slice(b"\x07example\x03com\0");
    packet.extend_from_slice(&[0, 1, 0, 1]);
    packet.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 14]);
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let expected = b"4660\n33152\n1\n1\nexample.com\n1\n1\nexample.com\n1\n1\n60\n5db8d80e\n";
    for engine in ["ast", "vm", "native"] {
        let encoded = hex(&packet);
        let output = if engine == "native" {
            Command::new(&executable).arg(&encoded).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    for (invalid, reason) in [
        (packet[..packet.len() - 1].to_vec(), "DNS resource data outside captured Source"),
        ({ let mut v = packet.clone(); v[30] = 0x1d; v }, "invalid DNS compression pointer"),
        ({ let mut v = packet.clone(); v[12] = 0x40; v }, "invalid DNS label length"),
        ({ let mut v = packet.clone(); v[4..6].copy_from_slice(&4097_u16.to_be_bytes()); v }, "DNS exceeds 4096 records"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let encoded = hex(&invalid);
            let output = if engine == "native" {
                Command::new(&executable).arg(&encoded).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
            };
            assert!(!output.status.success(), "{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(reason), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn tls_client_hello_views_match_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("tls-hello.gak", "import std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet hello = binary.snapshot(binary.from_hex(cli.arg(0)))\nlet ext = formats.tls_hello_extension_data(hello, 2)\nprint formats.tls_hello_record_version_u64(hello)\nprint formats.tls_hello_legacy_version_u64(hello)\nprint formats.tls_hello_cipher_count(hello)\nprint formats.tls_hello_cipher_u64(hello, 0)\nprint formats.tls_hello_cipher_u64(hello, 1)\nprint formats.tls_hello_extension_count(hello)\nprint formats.tls_hello_extension_type_u64(hello, 0)\nprint formats.tls_hello_extension_type_u64(hello, 1)\nprint formats.tls_hello_extension_type_u64(hello, 2)\nprint formats.tls_hello_server_name(hello)\nprint formats.tls_hello_alpn_count(hello)\nprint formats.tls_hello_alpn(hello, 0)\nprint formats.tls_hello_alpn(hello, 1)\nprint bytes.to_hex(binary.extract(ext, 0, binary.size(ext)))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&[0, 0, 4, 0x13, 1, 0x13, 2, 1, 0]);
    let mut extensions = Vec::new();
    let host = b"example.com";
    let mut sni = vec![0, (host.len() + 3) as u8, 0, 0, host.len() as u8];
    sni.extend_from_slice(host);
    extensions.extend_from_slice(&[0, 0]);
    extensions.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    extensions.extend_from_slice(&sni);
    let alpn = b"\x00\x0c\x02h2\x08http/1.1";
    extensions.extend_from_slice(&[0, 16]);
    extensions.extend_from_slice(&(alpn.len() as u16).to_be_bytes());
    extensions.extend_from_slice(alpn);
    extensions.extend_from_slice(&[0, 43, 0, 3, 2, 3, 4]);
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    let extensions_start = body.len();
    body.extend_from_slice(&extensions);
    let handshake_size = body.len();
    let record_size = handshake_size + 4;
    let mut packet = vec![22, 3, 1, (record_size >> 8) as u8, record_size as u8,
        1, (handshake_size >> 16) as u8, (handshake_size >> 8) as u8, handshake_size as u8];
    packet.extend_from_slice(&body);
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let run = |engine: &str, bytes: &[u8]| {
        let encoded = hex(bytes);
        if engine == "native" {
            Command::new(&executable).arg(&encoded).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--"]).arg(&encoded).output().unwrap()
        }
    };
    let expected = b"769\n771\n2\n4865\n4866\n3\n0\n16\n43\nexample.com\n2\nh2\nhttp/1.1\n020304\n";
    for engine in ["ast", "vm", "native"] {
        let output = run(engine, &packet);
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let start = 9 + extensions_start;
    let mut opaque_alpn = packet.clone();
    let alpn_first = start + 4 + sni.len() + 4 + 2 + 1;
    opaque_alpn[alpn_first..alpn_first + 2].copy_from_slice(&[0xff, 0]);
    let opaque_expected = String::from_utf8_lossy(expected).replace("h2\n", "\\xff\\x00\n");
    for engine in ["ast", "vm", "native"] {
        let output = run(engine, &opaque_alpn);
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, opaque_expected.as_bytes(), "{engine}");
    }
    for (invalid, reason) in [
        (packet[..packet.len() - 1].to_vec(), "TLS record length outside captured Source"),
        ({ let mut v = packet.clone(); v[3..5].copy_from_slice(&16385_u16.to_be_bytes()); v }, "TLS record length outside captured Source"),
        ({ let mut v = packet.clone(); v[5] = 2; v }, "TLS handshake is not ClientHello"),
        ({ let mut v = packet.clone(); v[start + 2..start + 4].copy_from_slice(&999_u16.to_be_bytes()); v }, "TLS extension data outside ClientHello"),
        ({ let mut v = packet.clone(); v[start + 4..start + 6].copy_from_slice(&999_u16.to_be_bytes()); v }, "invalid TLS server_name list length"),
        ({ let mut v = packet.clone(); v[start + 4 + sni.len() + 4 + 2] = 0; v }, "invalid TLS ALPN name"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let output = run(engine, &invalid);
            assert!(!output.status.success(), "{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(reason),
                "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn pcapng_sections_and_packet_blocks_match_across_engines() {
    if !gcc_available() { return; }
    fn block(out: &mut Vec<u8>, kind: u32, body: &[u8], big: bool) {
        let length = (body.len() + 12) as u32;
        assert_eq!(length & 3, 0);
        out.extend_from_slice(&if big { kind.to_be_bytes() } else { kind.to_le_bytes() });
        out.extend_from_slice(&if big { length.to_be_bytes() } else { length.to_le_bytes() });
        out.extend_from_slice(body);
        out.extend_from_slice(&if big { length.to_be_bytes() } else { length.to_le_bytes() });
    }
    fn put16(out: &mut Vec<u8>, value: u16, big: bool) {
        out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
    }
    fn put32(out: &mut Vec<u8>, value: u32, big: bool) {
        out.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
    }
    let mut capture = Vec::new();
    for (big, link_type, packet_bytes, timestamp) in [
        (false, 1_u16, vec![1, 2, 3], 0x1_0000_0002_u64),
        (true, 101_u16, vec![0xde, 0xad, 0xbe, 0xef], 7_u64),
    ] {
        let mut section = Vec::from(if big { b"\x1a\x2b\x3c\x4d".as_slice() }
                                    else { b"\x4d\x3c\x2b\x1a".as_slice() });
        put16(&mut section, 1, big);
        put16(&mut section, 0, big);
        section.extend_from_slice(&[0xff; 8]);
        block(&mut capture, 0x0a0d0d0a, &section, big);
        let mut interface = Vec::new();
        put16(&mut interface, link_type, big);
        put16(&mut interface, 0, big);
        put32(&mut interface, 64, big);
        if big {
            put16(&mut interface, 9, big);
            put16(&mut interface, 1, big);
            interface.extend_from_slice(&[9, 0, 0, 0]);
            put16(&mut interface, 14, big);
            put16(&mut interface, 8, big);
            interface.extend_from_slice(&2_i64.to_be_bytes());
            put16(&mut interface, 0, big);
            put16(&mut interface, 0, big);
        }
        block(&mut capture, 1, &interface, big);
        let mut packet = Vec::new();
        put32(&mut packet, 0, big);
        put32(&mut packet, (timestamp >> 32) as u32, big);
        put32(&mut packet, timestamp as u32, big);
        put32(&mut packet, packet_bytes.len() as u32, big);
        put32(&mut packet, if big { 4 } else { 5 }, big);
        packet.extend_from_slice(&packet_bytes);
        packet.resize((packet.len() + 3) & !3, 0);
        block(&mut capture, 6, &packet, big);
        if !big {
            let mut simple = Vec::new();
            put32(&mut simple, 2, big);
            simple.extend_from_slice(&[0x90, 0xc3, 0, 0]);
            block(&mut capture, 3, &simple, big);
            block(&mut capture, 0x80000001, &[0, 0, 0, 0], big);
        }
    }
    let s = Sandbox::new();
    let sample = s.0.join("mixed.pcapng");
    fs::write(&sample, &capture).unwrap();
    let script = s.write("pcapng.gak", "requires { file.read }\nimport std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet capture = binary.analyze(cli.arg(0), 4096)\nlet index = cli.int(1)\nlet data = formats.pcapng_data(capture, index)\nprint formats.pcapng_count(capture)\nprint formats.pcapng_link_type_u64(capture, index)\nprint formats.pcapng_section_u64(capture, index)\nprint formats.pcapng_interface_u64(capture, index)\nprint formats.pcapng_captured_size(capture, index)\nprint formats.pcapng_original_size(capture, index)\nprint bytes.to_hex(binary.extract(data, 0, formats.pcapng_captured_size(capture, index)))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (index, expected) in [
        ("0", "3\n1\n0\n0\n3\n5\n010203\n"),
        ("1", "3\n1\n0\n0\n2\n2\n90c3\n"),
        ("2", "3\n101\n1\n0\n4\n4\ndeadbeef\n"),
    ] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            };
            assert!(output.status.success(), "{index}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected.as_bytes(), "{index}/{engine}");
        }
    }
    let timestamp_script = s.write("pcapng-time.gak", "requires { file.read }\nimport std.binary\nimport std.cli\nimport std.formats\nlet capture = binary.analyze(cli.arg(0), 4096)\nprint formats.pcapng_timestamp_ticks_u64(capture, cli.int(1))\n");
    let built = s.compile(&timestamp_script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let timestamp_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (index, expected) in [("0", Some("4294967298\n")), ("1", None), ("2", Some("7\n"))] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&timestamp_executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&timestamp_script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            };
            match expected {
                Some(text) => { assert!(output.status.success(), "{index}/{engine}: {}", String::from_utf8_lossy(&output.stderr)); assert_eq!(output.stdout, text.as_bytes()); }
                None => { assert!(!output.status.success(), "{index}/{engine}"); assert!(String::from_utf8_lossy(&output.stderr).contains("PCAPNG packet has no timestamp")); }
            }
        }
    }
    let ns_script = s.write("pcapng-ns.gak", "requires { file.read }\nimport std.binary\nimport std.cli\nimport std.formats\nlet capture = binary.analyze(cli.arg(0), 4096)\nprint formats.pcapng_timestamp_ns_u64(capture, cli.int(1))\n");
    let built = s.compile(&ns_script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let ns_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let binary_resolution = s.0.join("binary-resolution.pcapng");
    let mut binary_bytes = capture.clone();
    binary_bytes[168] = 0x8a;
    fs::write(&binary_resolution, binary_bytes).unwrap();
    let negative_offset = s.0.join("negative-offset.pcapng");
    let mut negative_bytes = capture.clone();
    negative_bytes[176..184].copy_from_slice(&(-3_i64).to_be_bytes());
    fs::write(&negative_offset, negative_bytes).unwrap();
    for (path, index, expected) in [
        (&sample, "0", Ok("4294967298000\n")),
        (&sample, "1", Err("PCAPNG packet has no timestamp")),
        (&sample, "2", Ok("2000000007\n")),
        (&binary_resolution, "2", Ok("2006835937\n")),
        (&negative_offset, "2", Err("PCAPNG timestamp outside u64 nanoseconds")),
    ] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&ns_executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(path).arg(index).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&ns_script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(path).arg(index).output().unwrap()
            };
            match expected {
                Ok(text) => { assert!(output.status.success(), "{index}/{engine}: {}", String::from_utf8_lossy(&output.stderr)); assert_eq!(output.stdout, text.as_bytes(), "{index}/{engine}"); }
                Err(message) => { assert!(!output.status.success(), "{index}/{engine}"); assert!(String::from_utf8_lossy(&output.stderr).contains(message), "{index}/{engine}: {}", String::from_utf8_lossy(&output.stderr)); }
            }
        }
    }
    for (file, bytes, error) in [
        ("short.pcapng", capture[..10].to_vec(), "truncated PCAPNG block header"),
        ("magic.pcapng", { let mut v = capture.clone(); v[8..12].fill(0); v }, "invalid PCAPNG byte-order magic"),
        ("length.pcapng", { let mut v = capture.clone(); v[4..8].fill(0); v }, "invalid PCAPNG block length"),
        ("trailer.pcapng", { let mut v = capture.clone(); v[24..28].fill(0); v }, "PCAPNG block length trailer mismatch"),
        ("version.pcapng", { let mut v = capture.clone(); v[12..14].copy_from_slice(&2_u16.to_le_bytes()); v }, "unsupported PCAPNG version"),
        ("interface.pcapng", { let mut v = capture.clone(); v[56..60].copy_from_slice(&1_u32.to_le_bytes()); v }, "PCAPNG packet references unknown interface"),
        ("simple.pcapng", { let mut v = capture.clone(); v[92..96].copy_from_slice(&5_u32.to_le_bytes()); v }, "PCAPNG packet extends beyond block"),
        ("resolution.pcapng", { let mut v = capture.clone(); v[166..168].copy_from_slice(&2_u16.to_be_bytes()); v }, "invalid PCAPNG timestamp resolution option"),
    ] {
        let invalid = s.0.join(file);
        fs::write(&invalid, bytes).unwrap();
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&invalid).arg("0").output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&invalid).arg("0").output().unwrap()
            };
            assert!(!output.status.success(), "{file}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(error),
                "{file}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
    }
}

#[test]
fn pcap_packet_views_match_across_engines_and_reject_malformed_captures() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("pcap.gak", "requires { file.read }\nimport std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nlet capture = binary.analyze(cli.arg(0), 4096)\nlet index = cli.int(1)\nlet data = formats.pcap_data(capture, index)\nprint formats.pcap_count(capture)\nprint formats.pcap_link_type_u64(capture)\nprint formats.pcap_timestamp_ns_u64(capture, index)\nprint formats.pcap_captured_size(capture, index)\nprint formats.pcap_original_size(capture, index)\nprint bytes.to_hex(binary.extract(data, 0, 3))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (label, big, nano, expected_time) in [
        ("little-us", false, false, 1_000_023_000_u64),
        ("big-us", true, false, 1_000_023_000_u64),
        ("little-ns", false, true, 1_000_000_023_u64),
        ("big-ns", true, true, 1_000_000_023_u64),
    ] {
        let mut capture = Vec::new();
        capture.extend_from_slice(match (big, nano) {
            (true, false) => b"\xa1\xb2\xc3\xd4",
            (true, true) => b"\xa1\xb2\x3c\x4d",
            (false, false) => b"\xd4\xc3\xb2\xa1",
            (false, true) => b"\x4d\x3c\xb2\xa1",
        });
        let mut put16 = |value: u16| capture.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
        put16(2);
        put16(4);
        let mut put32 = |value: u32| capture.extend_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
        for value in [0, 0, 64, 1, 1, 23, 3, 5] { put32(value); }
        capture.extend_from_slice(&[1, 2, 3]);
        let path = s.0.join(format!("{label}.pcap"));
        fs::write(&path, &capture).unwrap();
        let expected = format!("1\n1\n{expected_time}\n3\n5\n010203\n");
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&path).arg("0").output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&path).arg("0").output().unwrap()
            };
            assert!(output.status.success(), "{label}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected.as_bytes(), "{label}/{engine}");
        }
        if label == "little-us" {
            for (file, data, error) in [
                ("truncated.pcap", capture[..42].to_vec(), "PCAP packet extends beyond captured Source"),
                ("timestamp.pcap", { let mut v = capture.clone(); v[28..32].copy_from_slice(&1_000_000_u32.to_le_bytes()); v }, "invalid PCAP packet timestamp"),
                ("snaplen.pcap", { let mut v = capture.clone(); v[16..20].copy_from_slice(&2_u32.to_le_bytes()); v }, "PCAP packet exceeds snapshot length"),
            ] {
                let invalid = s.0.join(file);
                fs::write(&invalid, data).unwrap();
                for engine in ["ast", "vm", "native"] {
                    let output = if engine == "native" {
                        Command::new(&executable).arg("--allow-read").arg(&s.0)
                            .arg("--").arg(&invalid).arg("0").output().unwrap()
                    } else {
                        Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                            .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                            .arg("--").arg(&invalid).arg("0").output().unwrap()
                    };
                    assert!(!output.status.success(), "{file}/{engine}");
                    assert!(String::from_utf8_lossy(&output.stderr).contains(error),
                        "{file}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
                }
            }
        }
    }
}

#[test]
fn elf_load_segments_match_across_engines_and_reject_bad_indices() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let mut elf = vec![0_u8; 0x200];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]);
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(&3_u16.to_le_bytes());
    elf[64..68].copy_from_slice(&4_u32.to_le_bytes());
    for (at, offset, address, file_size, memory_size, flags) in [
        (120, 0x100_u64, 0x401000_u64, 16_u64, 32_u64, 5_u32),
        (176, 0x180_u64, 0x402000_u64, 8_u64, 16_u64, 6_u32),
    ] {
        elf[at..at + 4].copy_from_slice(&1_u32.to_le_bytes());
        elf[at + 4..at + 8].copy_from_slice(&flags.to_le_bytes());
        elf[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
        elf[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
        elf[at + 32..at + 40].copy_from_slice(&file_size.to_le_bytes());
        elf[at + 40..at + 48].copy_from_slice(&memory_size.to_le_bytes());
    }
    elf[0x100..0x104].copy_from_slice(b"GAK\0");
    elf[0x180..0x184].copy_from_slice(b"DATA");
    let sample = s.0.join("load.elf");
    fs::write(&sample, elf).unwrap();
    let script = s.write("load.gak", "requires { file.read }\nimport std.binary\nimport std.bytes\nimport std.cli\nimport std.formats\nimport std.result\nfn missing(report: Format) -> Result<i64> = formats.load_index_at_address(report, 0x403000u64)\nlet report = formats.probe(binary.analyze(cli.arg(0), 4096))\nlet index = cli.int(1)\nprint formats.load_count(report)\nprint formats.load_index_at_address(report, formats.load_address_u64(report, index))\nprint formats.load_index_at_address(report, formats.load_address_u64(report, index) + formats.load_file_size_u64(report, index))\nprint result.message(missing(report))\nprint formats.load_offset_u64(report, index)\nprint formats.load_file_size_u64(report, index)\nprint formats.load_address_u64(report, index)\nprint formats.load_memory_size_u64(report, index)\nprint formats.load_flags_u64(report, index)\nprint binary.size(formats.load_data(report, index))\nprint bytes.to_hex(binary.extract(formats.load_data(report, index), 0, 4))\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (index, expected) in [
        ("0", b"2\n0\n0\nno ELF load segment covers address\n256\n16\n4198400\n32\n5\n16\n47414b00\n".as_slice()),
        ("1", b"2\n1\n1\nno ELF load segment covers address\n384\n8\n4202496\n16\n6\n8\n44415441\n".as_slice()),
    ] {
        for engine in ["ast", "vm", "native"] {
            let output = if engine == "native" {
                Command::new(&executable).arg("--allow-read").arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            } else {
                Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                    .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                    .arg("--").arg(&sample).arg(index).output().unwrap()
            };
            assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(output.stdout, expected, "{engine} index {index}");
        }
    }
    let mut elf32 = vec![0_u8; 0x200];
    elf32[0..4].copy_from_slice(b"\x7fELF");
    elf32[4..7].copy_from_slice(&[1, 2, 1]);
    elf32[20..24].copy_from_slice(&1_u32.to_be_bytes());
    elf32[24..28].copy_from_slice(&0x0804_8000_u32.to_be_bytes());
    elf32[28..32].copy_from_slice(&52_u32.to_be_bytes());
    elf32[40..42].copy_from_slice(&52_u16.to_be_bytes());
    elf32[42..44].copy_from_slice(&32_u16.to_be_bytes());
    elf32[44..46].copy_from_slice(&1_u16.to_be_bytes());
    elf32[52..56].copy_from_slice(&1_u32.to_be_bytes());
    elf32[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
    elf32[60..64].copy_from_slice(&0x0804_8000_u32.to_be_bytes());
    elf32[68..72].copy_from_slice(&4_u32.to_be_bytes());
    elf32[72..76].copy_from_slice(&8_u32.to_be_bytes());
    elf32[76..80].copy_from_slice(&5_u32.to_be_bytes());
    elf32[0x100..0x104].copy_from_slice(b"GAK\0");
    let big_endian = s.0.join("big-endian.elf");
    fs::write(&big_endian, elf32).unwrap();
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&big_endian).arg("0").output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&big_endian).arg("0").output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"1\n0\n0\nno ELF load segment covers address\n256\n4\n134512640\n8\n5\n4\n47414b00\n", "{engine}");
    }
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&sample).arg("2").output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&sample).arg("2").output().unwrap()
        };
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("ELF load segment index out of range"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let truncated = s.0.join("truncated-load.elf");
    let original = fs::read(&sample).unwrap();
    fs::write(&truncated, &original[..0x108]).unwrap();
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&executable).arg("--allow-read").arg(&s.0)
                .arg("--").arg(&truncated).arg("0").output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan")).arg("run").arg(&script)
                .args(["--engine", engine, "--allow-read"]).arg(&s.0)
                .arg("--").arg(&truncated).arg("0").output().unwrap()
        };
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("ELF load segment data outside captured Source"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
}

#[test]
fn native_check_reports_codegen_support_without_writing_an_executable() {
    let sandbox = Sandbox::new();
    let script = sandbox.write("checked.gak", "print 42\n");
    let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["check", script.to_str().unwrap(), "--native"])
        .output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout.is_empty());
    assert!(!script.with_extension(if cfg!(windows) { "gak.exe" } else { "gak.native" }).exists());

    let supported = sandbox.write("case-declaration.gak", "requires { case.write }\nprint 2\n");
    let general = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["check", supported.to_str().unwrap()])
        .output().unwrap();
    assert!(general.status.success(), "{}", String::from_utf8_lossy(&general.stderr));
    let native = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["check", supported.to_str().unwrap(), "--native"])
        .output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert!(!supported.with_extension(if cfg!(windows) { "gak.exe" } else { "gak.native" }).exists());
}

#[test]
fn native_function_reachable_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "function-walk.gaks",
        "import std.binary\nimport std.asm\nlet source = binary.snapshot(binary.from_hex(\"e8 02 00 00 00 90 c3 90 c3\"))\nlet local = asm.function_reachable(source, 0, 0x1000u64, 64, 5)\nlet all = asm.reachable(source, 0, 0x1000u64, 64, 5)\nprint asm.count(local)\nprint asm.count(all)\nprint asm.address_u64(asm.at(local, 1))\nprint asm.mnemonic(asm.at(local, 2))\nprint asm.block_successors(local, 0)[0]\nprint asm.block_unresolved(local, 0)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    assert_eq!(vm.stdout, b"3\n5\n4101\nret\n4101\nfalse\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn ret_gadget_candidates_match_ast_vm_and_native_with_bounds() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write(
        "ret-gadget-candidates.gak",
        "from std.binary import from_hex, snapshot, view\nfrom std.asm import ret_gadget_starts\nfrom std.bytes import repeat\nfrom std.result import message\nfn attempt(source: Source, bits: i64, count: i64) -> Result<Offsets> = ret_gadget_starts(source, bits, count)\nlet code = snapshot(from_hex(\"58 5f c3 eb fe c3\"))\nprint ret_gadget_starts(code, 64, 3)\nprint ret_gadget_starts(code, 64, 1)\nprint ret_gadget_starts(view(code, 1, 5), 64, 2)\nprint ret_gadget_starts(snapshot(from_hex(\"c2 08\")), 64, 2)\nprint message(attempt(code, 8, 2))\nprint message(attempt(code, 64, 0))\nprint message(attempt(snapshot(repeat(from_hex(\"c3\"), 10001)), 64, 1))\n",
    );
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(prior) = &expected { assert_eq!(&output.stdout, prior); }
        expected = Some(output.stdout);
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.unwrap());
    assert_eq!(native.stdout, b"[0, 1, 2, 5]\n[2, 5]\n[0, 1, 4]\n[]\nx86 bitness must be 16, 32, or 64\ngadget instruction count must be between 1 and 8\ntoo many ret gadget candidates\n");
}

#[test]
fn linear_source_decodes_candidate_at_selected_offset_across_engines() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write(
        "linear-source.gak",
        "from std.binary import from_hex, snapshot, view\nfrom std.asm import ret_gadget_starts, linear_source, count, at, offset, address_u64, mnemonic, bytes\nfrom std.bytes import to_hex\nlet source = snapshot(from_hex(\"58 5f c3 eb fe c3\"))\nlet starts = ret_gadget_starts(source, 64, 3)\nlet lines = linear_source(source, starts[0], 0x4000u64, 64, 3)\nlet selected = view(source, 1, 5)\nlet local = linear_source(selected, 0, 0x4001u64, 64, 2)\nprint count(lines)\nprint offset(at(lines, 0))\nprint address_u64(at(lines, 0))\nprint mnemonic(at(lines, 1))\nprint mnemonic(at(lines, 2))\nprint to_hex(bytes(at(lines, 1)))\nprint offset(at(local, 1))\nprint address_u64(at(local, 1))\n",
    );
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(prior) = &expected { assert_eq!(&output.stdout, prior); }
        expected = Some(output.stdout);
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.unwrap());
    assert_eq!(native.stdout, b"3\n0\n16384\npop\nret\n5f\n1\n16386\n");
}

#[test]
fn file_write_saves_patched_source_and_bytes_with_explicit_grant() {
    let s = Sandbox::new();
    let script = s.write(
        "save-patch.gak",
        "requires { file.write }\nimport std.file\nimport std.binary\nimport std.bytes\nimport std.cli\nlet source = binary.snapshot(bytes.from_hex(\"414243\"))\nlet patched = binary.patch(source, 1, bytes.from_hex(\"ff\"))\nprint file.write(cli.arg(0), patched)\nprint file.write(cli.arg(1), binary.extract(patched, 0, 1))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let denied = Command::new(galeikan)
        .arg("run").arg(&script)
        .args(["--", "denied.bin", "denied-byte.bin"])
        .output().unwrap();
    assert!(!denied.status.success());
    assert!(!s.0.join("denied.bin").exists());

    for engine in ["ast", "vm"] {
        let source_name = format!("{engine}-patched.bin");
        let byte_name = format!("{engine}-byte.bin");
        let output = Command::new(galeikan)
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-write"]).arg(&s.0)
            .args(["--", &source_name, &byte_name])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"3\n1\n");
        assert_eq!(fs::read(s.0.join(source_name)).unwrap(), b"A\xffC");
        assert_eq!(fs::read(s.0.join(byte_name)).unwrap(), b"A");
    }

    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb"))
        .arg("--allow-write").arg(&s.0)
        .args(["--", "bundle-patched.bin", "bundle-byte.bin"])
        .output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(fs::read(s.0.join("bundle-patched.bin")).unwrap(), b"A\xffC");

    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(&executable)
            .arg("--allow-write").arg(&s.0)
            .args(["--", "native-patched.bin", "native-byte.bin"])
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, b"3\n1\n");
        assert_eq!(fs::read(s.0.join("native-patched.bin")).unwrap(), b"A\xffC");
        assert_eq!(fs::read(s.0.join("native-byte.bin")).unwrap(), b"A");
        let overwrite = Command::new(&executable)
            .arg("--allow-write").arg(&s.0)
            .args(["--", "native-patched.bin", "native-byte.bin"])
            .output().unwrap();
        assert!(!overwrite.status.success());
        assert_eq!(fs::read(s.0.join("native-patched.bin")).unwrap(), b"A\xffC");
    }
}

#[test]
fn file_write_text_preserves_utf8_and_never_overwrites() {
    let s = Sandbox::new();
    let script = s.write(
        "write-text.gak",
        "requires { file.write }\nimport std.cli\nimport std.file\nprint file.write_text(cli.arg(0), \"Galeikan \\u{1f9ea}\\n\")\n",
    );
    let expected = "Galeikan 🧪\n".as_bytes();
    assert_eq!(expected.len(), 14);
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let denied = Command::new(galeikan).arg("run").arg(&script)
        .args(["--", "denied.txt"]).output().unwrap();
    assert!(!denied.status.success());
    assert!(!s.0.join("denied.txt").exists());
    for engine in ["ast", "vm"] {
        let name = format!("{engine}.txt");
        let run = || Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-write"]).arg(&s.0)
            .arg("--").arg(&name).output().unwrap();
        let first = run();
        assert!(first.status.success(), "{engine}: {}", String::from_utf8_lossy(&first.stderr));
        assert_eq!(first.stdout, b"14\n");
        assert_eq!(fs::read(s.0.join(&name)).unwrap(), expected);
        assert!(!run().status.success(), "{engine} overwrote an existing file");
        assert_eq!(fs::read(s.0.join(&name)).unwrap(), expected);
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb"))
        .arg("--allow-write").arg(&s.0)
        .args(["--", "bundle.txt"]).output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(bundled.stdout, b"14\n");
    assert_eq!(fs::read(s.0.join("bundle.txt")).unwrap(), expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let run = || Command::new(&executable).arg("--allow-write").arg(&s.0)
            .args(["--", "native.txt"]).output().unwrap();
        let first = run();
        assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
        assert_eq!(first.stdout, b"14\n");
        assert_eq!(fs::read(s.0.join("native.txt")).unwrap(), expected);
        assert!(!run().status.success(), "native program overwrote an existing file");
        assert_eq!(fs::read(s.0.join("native.txt")).unwrap(), expected);
    }
    let missing_effect = s.write("missing-effect.gak",
        "import std.file\nprint file.write_text(\"x.txt\", \"x\")\n");
    let checked = Command::new(galeikan).arg("check").arg(&missing_effect).output().unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("file.write"));
    let wrong_type = s.write("wrong-text-type.gak",
        "requires { file.write }\nimport std.file\nimport std.bytes\nprint file.write_text(\"x.txt\", bytes.from_hex(\"41\"))\n");
    for native in [false, true] {
        let mut command = Command::new(galeikan);
        command.arg("check").arg(&wrong_type);
        if native { command.arg("--native"); }
        let checked = command.output().unwrap();
        assert!(!checked.status.success());
        assert!(String::from_utf8_lossy(&checked.stderr).contains("str"));
    }
}

#[test]
fn file_write_accepts_python_paths_and_payloads_across_modes() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def name(value):\n    return value\ndef payload():\n    return b'\\x00\\xff'\ndef text():\n    return 'Gä'\n",
    );
    let script = s.write(
        "python-write.gak",
        "requires { python.exec, file.write }\nimport py.helper\nimport std.file\nimport std.cli\nimport std.binary\nimport std.result\nfn patched() -> Result<Source> = result.ok(binary.patch(binary.snapshot(binary.from_hex(\"41\")), 0, binary.from_hex(\"42\")))\nlet path = helper.name(cli.arg(0))\nlet output = result.recover(if true { patched() } else { result.ok(helper.payload()) }, binary.snapshot(binary.from_hex(\"43\")))\nprint file.write(path, helper.payload())\nprint file.write_text(helper.name(cli.arg(1)), helper.text())\nprint file.write(cli.arg(2), output)\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let built_bundle = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "{}", String::from_utf8_lossy(&built_bundle.stderr));
    let built_native = s.compile(&script);
    assert!(built_native.status.success(), "{}", String::from_utf8_lossy(&built_native.stderr));
    let executable = PathBuf::from(String::from_utf8(built_native.stdout).unwrap().trim());
    for mode in ["ast", "vm", "bundle", "native"] {
        let binary_name = format!("{mode}.bin");
        let text_name = format!("{mode}.txt");
        let patched_name = format!("{mode}-patched.bin");
        let mut command = if mode == "native" {
            Command::new(&executable)
        } else {
            let mut command = Command::new(galeikan);
            if mode == "bundle" {
                command.arg("exec").arg(script.with_extension("gakb"));
            } else {
                command.arg("run").arg(&script).args(["--engine", mode]);
            }
            command
        };
        let output = command
            .args(["--allow-python", python_command(), "--allow-write"])
            .arg(&s.0)
            .args(["--", &binary_name, &text_name, &patched_name])
            .output()
            .unwrap();
        assert!(output.status.success(), "{mode}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"2\n3\n1\n", "{mode}");
        assert_eq!(fs::read(s.0.join(&binary_name)).unwrap(), b"\x00\xff", "{mode}");
        assert_eq!(fs::read(s.0.join(&text_name)).unwrap(), "Gä".as_bytes(), "{mode}");
        assert_eq!(fs::read(s.0.join(&patched_name)).unwrap(), b"B", "{mode}");
    }
}

#[test]
fn file_write_rejects_wrong_python_types_without_creating_output() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "bad_path = 7\nbad_bytes = 'text'\nbad_text = b'bytes'\npayload = b'good'\n",
    );
    for (name, action) in [
        ("path", "file.write(helper.bad_path, helper.payload)"),
        ("bytes", "file.write(\"bad.bin\", helper.bad_bytes)"),
        ("text", "file.write_text(\"bad.txt\", helper.bad_text)"),
    ] {
        let script = s.write(
            &format!("python-write-{name}.gak"),
            &format!("requires {{ python.exec, file.write }}\nimport py.helper\nimport std.file\nprint {action}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command(), "--allow-write"])
                .arg(&s.0)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
        }
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command(), "--allow-write"])
            .arg(&s.0)
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(!s.0.join("bad.bin").exists(), "{name} created bad.bin");
        assert!(!s.0.join("bad.txt").exists(), "{name} created bad.txt");
    }
}

#[cfg(windows)]
#[test]
fn windows_accepts_full_dword_process_grants_in_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "process-grant.gak",
        "import std.process\nprint process.self_pid() > 0\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", "4294967295"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"true\n");
    }
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let output = Command::new(executable)
            .args(["--allow-process", "4294967295"])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"true\n");
    }
}

#[test]
fn process_snapshots_accept_python_offsets_and_lengths_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("snapshot_values.py", "offset = 0\nlength = 1\ndef identity(value):\n    return value\n");
    let script = s.write(
        "dynamic-snapshot.gak",
        "requires { python.exec, process.inspect }\nimport py.snapshot_values\nimport std.process\nfrom std.binary import size\nlet regions = process.readable_regions(process.self_pid())\nlet region = process.at(regions, 0)\nlet address = process.start_u64(region)\nlet reference = process.reference(region, address)\nprint size(process.snapshot_region(region, snapshot_values.offset, snapshot_values.length))\nprint size(process.snapshot_ref(region, snapshot_values.identity(reference), snapshot_values.length))\nprint size(process.snapshot_at_u64(regions, snapshot_values.identity(address), snapshot_values.length))\nprint size(process.snapshot_u64(process.self_pid(), address, snapshot_values.length))\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-process", "self"])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"1\n1\n1\n1\n", "{engine}");
        reference = Some(output.stdout);
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());
}

#[test]
fn process_region_delta_accepts_a_snapshot_across_engines() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "region-delta.gak",
        "requires { process.inspect }\nimport std.process\nlet maps = process.regions(process.self_pid())\nlet images = process.images(process.self_pid())\nprint process.count(process.added_regions(maps, maps))\nprint process.count(process.removed_regions(maps, maps))\nprint process.count(process.changed_regions(maps, maps))\nprint process.count(process.added_regions(images, maps)) > 0\nprint process.count(process.removed_regions(maps, images)) > 0\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, b"0\n0\n0\ntrue\ntrue\n");
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", "self"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, native.stdout, "{engine}");
    }
}

#[test]
fn process_references_accept_python_values_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "memory_values.py",
        "zero = 0\nname = 'entry'\nsteps = []\ndef identity(value):\n    return value\n",
    );
    let script = s.write(
        "dynamic-memory.gak",
        "requires { python.exec, process.inspect }\nimport py.memory_values\nimport std.process\nlet regions = process.readable_regions(memory_values.identity(process.self_pid()))\nlet region = process.at(regions, memory_values.zero)\nlet base = process.start_u64(region)\nlet key = process.reference(region, memory_values.identity(base))\nlet named = process.named_ref(region, memory_values.name, memory_values.identity(base))\nlet first = process.read_pointer_u64(region, memory_values.zero)\nprint process.resolve(region, memory_values.identity(key)) == base\nprint process.resolve_named_ref(region, memory_values.name, memory_values.identity(named)) == base\nprint process.advance_ref(region, memory_values.identity(key), memory_values.zero) == key\nprint process.advance_named_ref(region, memory_values.name, memory_values.identity(named), memory_values.zero) == named\nprint process.address_u64(region, memory_values.zero) == base\nprint process.offset_u64(region, memory_values.identity(base)) == 0\nprint process.start_u64(process.locate_u64(regions, memory_values.identity(base))) == base\nprint process.pointer_chain_u64(regions, memory_values.identity(base), memory_values.zero)[0] == base\nprint process.pointer_path_u64(regions, memory_values.identity(base), memory_values.steps)[0] == base\nprint first == first\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-process", "self"])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected, "bundle");
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn process_searches_accept_python_patterns_and_limits_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "search_values.py",
        "zero = 0\nlimit = 8\ndef identity(value):\n    return value\ndef hex_pattern(value):\n    return 'hex:' + value\n",
    );
    let script = s.write(
        "dynamic-process-search.gak",
        "requires { python.exec, process.inspect }\nimport py.search_values\nimport std.process\nfrom std.binary import extract\nfrom std.bytes import to_hex\nlet regions = process.readable_regions(process.self_pid())\nlet region = regions[0]\nlet data = extract(process.snapshot_region(region, 0, 8), 0, 8)\nlet target = process.read_pointer_u64(region, 0)\nlet bytes_hits = process.hunt_region(region, search_values.identity(data), search_values.zero, search_values.limit)\nlet text_hits = process.hunt_region(region, search_values.hex_pattern(to_hex(data)), search_values.zero, search_values.limit)\nlet region_hits = process.hunt_regions(regions[:1], search_values.identity(data), search_values.limit, search_values.limit)\nlet refs = process.pointer_refs_u64(region, search_values.identity(target), search_values.zero, search_values.limit)\nlet region_refs = process.pointer_refs_regions_u64(regions[:1], search_values.identity(target), search_values.limit, search_values.limit)\nprint len(bytes_hits) == 1\nprint bytes_hits[0] == 0\nprint len(text_hits) == 1\nprint text_hits[0] == 0\nprint len(region_hits) == 1\nprint region_hits[0] == process.start_u64(region)\nprint len(refs) == 1\nprint refs[0] == 0\nprint len(region_refs) == 1\nprint region_refs[0] == process.start_u64(region)\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-process", "self"])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected, "bundle");
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn process_search_rejects_non_pattern_python_values() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("bad_search.py", "pattern = 7\n");
    let script = s.write(
        "bad-process-search.gak",
        "requires { python.exec, process.inspect }\nimport py.bad_search\nimport std.process\nlet region = process.readable_regions(process.self_pid())[0]\nprint process.hunt_region(region, bad_search.pattern, 0, 8)\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-process", "self"])
            .output().unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("process.hunt_region pattern must be bytes or str"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(!native.status.success(), "native");
    assert!(String::from_utf8_lossy(&native.stderr).contains("process.hunt_region pattern must be bytes or str"), "native: {}", String::from_utf8_lossy(&native.stderr));
}

#[test]
fn process_references_reject_wrong_python_types_before_use() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("bad_reference.py", "name = 7\n");
    let script = s.write(
        "bad-reference.gak",
        "requires { python.exec, process.inspect }\nimport py.bad_reference\nimport std.process\nlet region = process.readable_regions(process.self_pid())[0]\nprint process.named_ref(region, bad_reference.name, process.start_u64(region))\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-process", "self"])
            .output().unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("string expected"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-process", "self"])
        .output().unwrap();
    assert!(!native.status.success(), "native");
    assert!(String::from_utf8_lossy(&native.stderr).contains("Python result does not match the declared Galeikan type"), "native: {}", String::from_utf8_lossy(&native.stderr));
}

#[test]
fn process_references_advance_within_region_across_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "process-reference.gak",
        "requires { process.inspect }\nimport std.process\nfrom std.result import is_error, message\nlet regions = process.images(process.self_pid())\nlet region = regions[0]\nlet first = process.reference(region, process.address_u64(region, 0))\nlet next = process.advance_ref(region, first, 1)\nfn before_start() -> Result<str> = process.advance_ref(region, first, -1)\nfn past_end() -> Result<str> = process.advance_ref(region, first, 9223372036854775807)\nfn foreign() -> Result<str> = process.advance_ref(region, \"wrong\", 1)\nfn missing_region(values: Regions) -> Result<Region> = values[len(values)]\nfn negative_region(values: Regions) -> Result<Region> = values[-1]\nfn bad_region_slice(values: Regions) -> Result<Regions> = values[:len(values) + 1]\nprint len(regions) == process.count(regions)\nprint process.label(region) == process.label(process.at(regions, 0))\nprint process.label(regions[:1][0]) == process.label(region)\nprint len(regions[1:]) + 1 == len(regions)\nprint process.resolve(region, next) == process.address_u64(region, 1)\nprint process.advance_ref(region, next, -1) == first\nprint process.advance_ref(region, first + \"00000000000000000\", 0) == first\nprint is_error(before_start())\nprint is_error(past_end())\nprint is_error(foreign())\nprint is_error(missing_region(regions))\nprint is_error(negative_region(regions))\nprint is_error(bad_region_slice(regions))\nprint message(missing_region(regions))\nprint message(bad_region_slice(regions))\n",
    );
    let expected =
        b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nregion index out of range\nslice out of range\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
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
        assert_eq!(output.stdout, expected, "{engine}");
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
        .args(["--allow-process", "self"])
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-process", "self"])
            .output()
            .unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn process_named_references_match_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "process-named-reference.gak",
        "requires { process.inspect }\nimport std.process\nfrom std.result import is_error\nlet region = process.images(process.self_pid())[0]\nlet base = process.address_u64(region, 0)\nlet named = process.named_ref(region, \"entry_point\", base)\nlet next = process.advance_named_ref(region, \"entry_point\", named, 1)\nfn wrong_name() -> Result<u64> = process.resolve_named_ref(region, \"other\", named)\nfn invalid_name() -> Result<str> = process.named_ref(region, \"9bad\", base)\nfn before_start() -> Result<str> = process.advance_named_ref(region, \"entry_point\", named, -1)\nprint process.resolve_named_ref(region, \"entry_point\", named) == base\nprint process.resolve_named_ref(region, \"entry_point\", next) == process.address_u64(region, 1)\nprint next == process.named_ref(region, \"entry_point\", process.address_u64(region, 1))\nprint is_error(wrong_name())\nprint is_error(invalid_name())\nprint is_error(before_start())\n",
    );
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-process", "self"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-process", "self"])
            .output()
            .unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn checked_integer_conversions_match_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "integer-conversions.gak",
        "from std.result import is_error\nfn negative() -> Result<u64> = u64(-1)\nfn overflow() -> Result<i64> = i64(9223372036854775808u64)\nfn negate_min() -> Result<i64> = -(-9223372036854775808)\nlet minimum: i64 = -9223372036854775808\nprint u64(42)\nprint i64(42u64)\nprint u64(18446744073709551615u64)\nprint i64(-7)\nprint is_error(negative())\nprint is_error(overflow())\nprint minimum\nprint minimum + 1\nprint match minimum { -9223372036854775808 => true, _ => false }\nprint is_error(negate_min())\n",
    );
    let expected = b"42\n42\n18446744073709551615\n-7\ntrue\ntrue\n-9223372036854775808\n-9223372036854775807\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
    let wrong_type = s.write("integer-conversion-type.gak", "print u64(\"42\")\n");
    let checked = Command::new(galeikan)
        .arg("check")
        .arg(wrong_type)
        .output()
        .unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("u64 expects i64 or u64"));
}

#[cfg(target_os = "linux")]
#[test]
fn raw_syscall_accepts_python_number_and_argument_list_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "syscall_values.py",
        "number = 39\nempty = []\ndef one(value):\n    return [value]\n",
    );
    let script = s.write(
        "dynamic-syscall.gak",
        "requires { syscall.raw, python.exec }\nimport py.syscall_values\nfrom std.syscall import call\nfrom std.process import self_pid\nprint call(syscall_values.number, syscall_values.empty) == self_pid()\nprint call(121, syscall_values.one(u64(self_pid()))) == call(121, [u64(self_pid())])\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-syscall"])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"true\ntrue\n", "{engine}");
    }
    let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command(), "--allow-syscall"])
        .output().unwrap();
    assert!(bundle.status.success(), "bundle: {}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, b"true\ntrue\n", "bundle");
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-syscall"])
        .output().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, b"true\ntrue\n");
}

#[cfg(target_os = "linux")]
#[test]
fn raw_syscall_rejects_non_numeric_python_arguments() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("bad_syscall.py", "arguments = ['not a number']\n");
    let script = s.write(
        "bad-syscall.gak",
        "requires { syscall.raw, python.exec }\nimport py.bad_syscall\nfrom std.syscall import call\nprint call(39, bad_syscall.arguments)\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-syscall"])
            .output().unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("syscall.call arguments must be i64 or u64"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-syscall"])
        .output().unwrap();
    assert!(!native.status.success(), "native");
    assert!(String::from_utf8_lossy(&native.stderr).contains("syscall.call arguments must be List<i64> or List<u64>"), "native: {}", String::from_utf8_lossy(&native.stderr));
}

#[cfg(target_os = "linux")]
#[test]
fn raw_syscall_requires_effect_and_grant_across_engines() {
    let s = Sandbox::new();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let undeclared = s.write(
        "syscall-undeclared.gak",
        "print std.syscall.call(39, [])\n",
    );
    let checked = Command::new(galeikan)
        .arg("check")
        .arg(&undeclared)
        .output()
        .unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("syscall.raw"));

    let script = s.write(
        "syscall.gaks",
        "requires { syscall.raw }\nfrom std.syscall import call\nfrom std.process import self_pid\nprint call(39, [])\nprint call(121, [u64(self_pid())])\nprint call(121, [0])\nprint call(17, [-1, 0, 0, 0])\nprint call(999999, [])\nprint std.syscall.call(39, [])\n",
    );
    let check_output = |output: Output| {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let lines: Vec<i64> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .map(|line| line.parse::<i64>().unwrap())
            .collect();
        assert_eq!(lines.len(), 6);
        assert!(lines[0] > 0);
        assert!(lines[1] > 0);
        assert!(lines[2] > 0);
        assert!(lines[3] < 0);
        assert!(lines[4] < 0);
        assert!(lines[5] > 0);
    };
    for engine in ["ast", "vm"] {
        let denied = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-syscall"));
        check_output(
            Command::new(galeikan)
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-syscall"])
                .output()
                .unwrap(),
        );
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
    let bundle = script.with_extension("gakb");
    let denied = Command::new(galeikan)
        .arg("exec")
        .arg(&bundle)
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-syscall"));
    check_output(
        Command::new(galeikan)
            .arg("exec")
            .arg(bundle)
            .arg("--allow-syscall")
            .output()
            .unwrap(),
    );
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let denied = Command::new(&executable).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-syscall"));
        check_output(
            Command::new(&executable)
                .arg("--allow-syscall")
                .output()
                .unwrap(),
        );
    }
}

#[cfg(target_os = "windows")]
#[test]
fn linux_syscall_numbers_are_rejected_on_windows() {
    let s = Sandbox::new();
    let script = s.write(
        "linux-syscall.gak",
        "requires { syscall.raw }\nprint std.syscall.call(39, [])\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let run = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-syscall"])
            .output()
            .unwrap();
        assert!(!run.status.success());
        assert!(String::from_utf8_lossy(&run.stderr).contains("requires Linux x86-64"));
    }
    let compiled = s.compile(&script);
    assert!(!compiled.status.success());
    assert!(String::from_utf8_lossy(&compiled.stderr).contains("requires Linux x86-64"));
}

#[test]
fn byte_search_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "byte-search.gaks",
        "from std.bytes import from_hex, find, contains\nlet data = from_hex(\"00 61 61 61 61 62 00 ff\")\nprint find(data, from_hex(\"00\"))\nprint find(data, from_hex(\"61 61 62\"))\nprint find(data, from_hex(\"62 00 ff\"))\nprint find(data, from_hex(\"61 62 61\"))\nprint find(data, from_hex(\"\"))\nprint contains(data, from_hex(\"00 ff\"))\nprint contains(data, from_hex(\"ff 00\"))\n",
    );
    let expected = b"0\n3\n5\n-1\n0\ntrue\nfalse\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn remainder_operator_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "remainder.gak",
        "fn rem(n: i64, d: i64) -> i64 = n % d\nprint rem(-17, 5)\nprint 17 % -5\nprint -17 % -5\nprint 17u64 % 5u64\nprint 18446744073709551615u64 % 10u64\nprint 2 + 9 % 4 * 3\nprint (2 + 9) % 4\n",
    );
    let expected = b"-2\n2\n-2\n2\n5\n5\n3\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn remainder_operator_rejects_zero_and_signed_overflow_across_engines() {
    let s = Sandbox::new();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for (name, expression, message) in [
        ("zero", "5 % 0", "division by zero"),
        ("unsigned-zero", "5u64 % 0u64", "division by zero"),
        (
            "overflow",
            "(-9223372036854775807 - 1) % -1",
            "integer overflow",
        ),
    ] {
        let script = s.write(&format!("{name}.gak"), &format!("print {expression}\n"));
        for engine in ["ast", "vm"] {
            let output = Command::new(galeikan)
                .arg("run")
                .arg(&script)
                .args(["--engine", engine])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name} {engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(message));
        }
        if gcc_available() {
            let compiled = s.compile(&script);
            assert!(
                compiled.status.success(),
                "{}",
                String::from_utf8_lossy(&compiled.stderr)
            );
            let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
            let native = Command::new(executable).output().unwrap();
            assert!(!native.status.success(), "{name}");
            assert!(String::from_utf8_lossy(&native.stderr).contains(message));
        }
    }
}

#[test]
fn escaped_string_literals_match_all_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "escaped-strings.gak",
        r#"from std.text import length, byte_length
print "\u{1F600}"
print "\x41\0B"
print "\u{e9}" == "é"
print "\xE9" == "é"
print byte_length("\xE9")
print length("\u{1F600}")
print byte_length("\u{1F600}")
"#,
    );
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let expected = "😀\nA\0B\ntrue\ntrue\n2\n1\n4\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
    let executed = Command::new(binary)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(executed.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn malformed_string_escapes_have_source_locations() {
    let s = Sandbox::new();
    for (name, literal, message) in [
        ("short-hex", r#""\x4""#, "expected two hex digits after \\x"),
        (
            "invalid-hex",
            r#""\x4G""#,
            "expected two hex digits after \\x",
        ),
        ("empty-unicode", r#""\u{}""#, "expected 1-6 hex digits"),
        ("surrogate", r#""\u{d800}""#, "invalid Unicode scalar value"),
        (
            "too-large",
            r#""\u{110000}""#,
            "invalid Unicode scalar value",
        ),
        (
            "too-long",
            r#""\u{0000000}""#,
            "Unicode escape exceeds six hex digits",
        ),
        ("missing-brace", r#""\u1234""#, "expected '{' after \\u"),
    ] {
        let script = s.write(&format!("{name}.gak"), &format!("print {literal}\n"));
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("check")
            .arg(script)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{name}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("1:8:"), "{name}: {error}");
        assert!(error.contains(message), "{name}: {error}");
    }
}

#[test]
fn native_format_print_matches_ast_vm_and_bundle() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut elf = [0_u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&1_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x400000_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    fs::write(s.0.join("header.elf"), elf).unwrap();
    let script = s.write(
        "format-print.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe\nlet report: Format = probe(analyze(\"header.elf\", 64))\nimpact report\nprint report\n",
    );
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(bytes) = &expected {
            assert_eq!(&output.stdout, bytes, "{engine}");
        } else {
            expected = Some(output.stdout);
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
    let bundle = Command::new(binary)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let expected = expected.unwrap();
    assert_eq!(bundle.stdout, expected);
    assert_eq!(native.stdout, expected);
    assert!(String::from_utf8_lossy(&expected).ends_with(
        "ELF64 little-endian machine=0x003e entry_va=0x400000 sections=0 header=[0..64)\n"
    ));

    let mut pe = vec![0_u8; 0x110];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&112_u16.to_le_bytes());
    pe[0x58..0x5a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x68..0x6c].copy_from_slice(&0x1234_u32.to_le_bytes());
    pe[0xc8..0xcc].copy_from_slice(b".x\"\\");
    pe[0xd0..0xd4].copy_from_slice(&0x20_u32.to_le_bytes());
    pe[0xd4..0xd8].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[0xd8..0xdc].copy_from_slice(&0x10_u32.to_le_bytes());
    pe[0xdc..0xe0].copy_from_slice(&0x100_u32.to_le_bytes());
    pe[0xec..0xf0].copy_from_slice(&0x60000020_u32.to_le_bytes());
    fs::write(s.0.join("header.pe"), pe).unwrap();
    let pe_script = s.write(
        "pe-format-print.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, section\nlet report = probe(analyze(\"header.pe\", 272))\nprint report\nprint section(report, 0)\n",
    );
    let vm = Command::new(binary)
        .arg("run")
        .arg(&pe_script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let pe_compiled = s.compile(&pe_script);
    assert!(
        pe_compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&pe_compiled.stderr)
    );
    let pe_executable = PathBuf::from(String::from_utf8(pe_compiled.stdout).unwrap().trim());
    let pe_native = Command::new(pe_executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        pe_native.status.success(),
        "{}",
        String::from_utf8_lossy(&pe_native.stderr)
    );
    assert_eq!(pe_native.stdout, vm.stdout);
    let printed = String::from_utf8_lossy(&vm.stdout);
    assert!(printed.contains(
        "PE32+ little-endian machine=0x8664 entry_rva=0x1234 sections=1 header=[0..240)\nsection(\".x\\\"\\\\\", file=[256..272), va=0x1000, virtual_size=32, flags=0x60000020, writable=false, executable=true, source_sha256:"
    ), "{printed}");
    assert!(printed.ends_with(")\n"));

    let mut unnamed_elf = [0_u8; 128];
    unnamed_elf[..64].copy_from_slice(&elf);
    unnamed_elf[40..48].copy_from_slice(&64_u64.to_le_bytes());
    unnamed_elf[58..60].copy_from_slice(&64_u16.to_le_bytes());
    unnamed_elf[60..62].copy_from_slice(&1_u16.to_le_bytes());
    fs::write(s.0.join("unnamed.elf"), unnamed_elf).unwrap();
    let unnamed_script = s.write(
        "unnamed-section.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, section\nprint section(probe(analyze(\"unnamed.elf\", 128)), 0)\n",
    );
    let vm = Command::new(binary)
        .arg("run")
        .arg(&unnamed_script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&unnamed_script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&vm.stdout).starts_with("section(\"<name unavailable>\""));
}

#[test]
fn text_repeat_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let source = format!(
        "from std.text import repeat, length, byte_length\nfrom std.result import message\nfn negative() -> Result<str> = repeat(\"x\", -1)\nfn excessive() -> Result<str> = repeat(\"x\", 1048577)\nfn oversized() -> Result<str> = repeat(\"{}\", 1048576)\nlet repeated = repeat(\"λ😀\", 3)\nprint repeated\nprint length(repeated)\nprint byte_length(repeated)\nprint repeat(\"x\", 0) == \"\"\nprint repeat(\"\", 1048576) == \"\"\nprint length(repeat(\"ab\", 1024))\nprint message(negative())\nprint message(excessive())\nprint message(oversized())\n",
        "x".repeat(65)
    );
    let script = s.write("repeat.gaks", &source);
    let expected = "λ😀λ😀λ😀\n6\n18\ntrue\ntrue\n2048\nrepeat count must not be negative\nrepeat count exceeds 1048576\nstring memory exceeds 64 MiB\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn text_replace_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "replace.gak",
        "from std.text import replace, repeat\nfrom std.result import message\nfn oversized() -> Result<str> = replace(repeat(\"x\", 1048576), \"x\", repeat(\"y\", 65))\nfn pattern_limit() -> Result<str> = replace(\"abc\", repeat(\"a\", 1048576) + \"a\", \"z\")\nprint replace(\"Aλ😀Z\", \"λ😀\", \"_\")\nprint replace(\"aaaa\", \"aa\", \"b\")\nprint replace(\"λ😀\", \"\", \"|\")\nprint replace(\"\", \"\", \"x\")\nprint replace(\"λ😀\", \"x\", \"q\")\nprint replace(\"aaa\", \"aa\", \"b\")\nprint replace(\"aaa\", \"a\", \"\")\nprint replace(\"aaaab\", \"aaab\", \"X\")\nprint replace(\"abababa\", \"aba\", \"X\")\nprint replace(\"A\\0B\", \"\\0\", \"_\")\nprint message(oversized())\nprint message(pattern_limit())\n",
    );
    let expected = "A_Z\nbb\n|λ|😀|\nx\nλ😀\nba\n\naX\nXbX\nA_B\nstring memory exceeds 64 MiB\nreplacement pattern exceeds 1048576 bytes\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn generated_text_replacements_match_all_execution_modes() {
    fn draw(state: &mut u64, limit: u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state % limit) as usize
    }

    let s = Sandbox::new();
    let mut state = 0x4d59_5df4_d0f3_3173_u64;
    let mut source = String::from("from std.text import replace\n");
    let mut expected = String::new();
    for _ in 0..96 {
        let value = (0..draw(&mut state, 21))
            .map(|_| if draw(&mut state, 2) == 0 { 'a' } else { 'b' })
            .collect::<String>();
        let pattern = (0..draw(&mut state, 6))
            .map(|_| if draw(&mut state, 2) == 0 { 'a' } else { 'b' })
            .collect::<String>();
        let replacement = (0..draw(&mut state, 4))
            .map(|_| if draw(&mut state, 2) == 0 { 'a' } else { 'b' })
            .collect::<String>();
        source.push_str(&format!(
            "print replace(\"{value}\", \"{pattern}\", \"{replacement}\")\n"
        ));
        expected.push_str(&value.replace(&pattern, &replacement));
        expected.push('\n');
    }
    let script = s.write("replace-generated.gaks", &source);
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn text_split_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "split.gak",
        "from std.text import split, repeat\nfrom std.result import message\nfn empty_separator() -> Result<List<str>> = split(\"abc\", \"\")\nfn oversized_separator() -> Result<List<str>> = split(\"abc\", repeat(\"x\", 1048576) + \"x\")\nfn too_many() -> Result<List<str>> = split(repeat(\"a\", 100000), \"a\")\nlet parts: List<str> = split(\"Aλ😀λZ\", \"λ\")\nlet repeated = split(\"aaaa\", \"aa\")\nprint len(parts)\nprint parts[0]\nprint parts[1]\nprint parts[2]\nprint len(repeated)\nprint repeated[0] == \"\"\nprint repeated[1] == \"\"\nprint repeated[2] == \"\"\nprint len(split(\"\", \",\"))\nprint split(\"\", \",\")[0] == \"\"\nprint split(\"A\\0B\", \"\\0\")[1]\nprint split(\"λ😀\", \"😀\")[1] == \"\"\nprint message(empty_separator())\nprint message(oversized_separator())\nprint message(too_many())\n",
    );
    let expected = "3\nA\n😀\nZ\n3\ntrue\ntrue\ntrue\n1\ntrue\nB\ntrue\ntext separator must not be empty\ntext separator exceeds 1048576 bytes\ntext split exceeds 100000 items\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn text_join_matches_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "join.gak",
        "from std.text import join, split\nlet empty: List<str> = []\nlet single: List<str> = [\"λ😀\"]\nprint join([\"A\", \"😀\", \"Z\"], \"λ\")\nprint join(split(\"a,,z\", \",\"), \"|\")\nprint join(empty, \"unused\") == \"\"\nprint join(single, \"unused\")\nprint join([\"A\\0B\", \"C\"], \"|\") == \"A\\0B|C\"\n",
    );
    let expected = "Aλ😀λZ\na||z\ntrue\nλ😀\ntrue\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn generated_text_split_join_matches_all_execution_modes() {
    fn draw(state: &mut u64, limit: u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state % limit) as usize
    }

    let s = Sandbox::new();
    let mut state = 0xa9d4_7f3b_61c8_2095_u64;
    let alphabet = ['a', 'b', 'λ', '😀'];
    let mut source = String::from("from std.text import split, join\n");
    let mut expected = String::new();
    for _ in 0..64 {
        let value = (0..draw(&mut state, 19))
            .map(|_| alphabet[draw(&mut state, alphabet.len() as u64)])
            .collect::<String>();
        let separator = (0..draw(&mut state, 4) + 1)
            .map(|_| alphabet[draw(&mut state, alphabet.len() as u64)])
            .collect::<String>();
        let parts = value.split(&separator).collect::<Vec<_>>();
        source.push_str(&format!("print len(split(\"{value}\", \"{separator}\"))\n"));
        source.push_str(&format!("print join(split(\"{value}\", \"{separator}\"), \"|\")\n"));
        expected.push_str(&format!("{}\n{}\n", parts.len(), parts.join("|")));
    }
    let script = s.write("split-join-generated.gaks", &source);
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn unicode_text_module_matches_ast_vm_bundle_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "text_helpers.gaks",
        "import std.text as text\nfn middle(value: str) -> str = text.slice(value, 1, 2)\n",
    );
    let script = s.write(
        "text-main.gak",
        "import text_helpers as helper\nfrom std.text import length, byte_length, find, contains, starts_with, ends_with, slice\nfrom std.result import is_error, message\nfn invalid() -> Result<str> = slice(\"Aλ😀Z\", 4, 1)\nfn negative() -> Result<str> = slice(\"Aλ😀Z\", -1, 1)\nfn huge() -> Result<str> = slice(\"Aλ😀Z\", 9223372036854775807, 9223372036854775807)\nfn too_long() -> Result<i64> {\n    var text = \"x\"\n    var step = 0\n    while step < 17 {\n        text = text + text\n        step = step + 1\n    }\n    var count = 0\n    for character in text {\n        count = count + 1\n    }\n    return count\n}\nlet value = \"Aλ😀Z\"\nvar roundtrip = \"\"\nvar empty_count = 0\nprint length(value)\nprint byte_length(value)\nprint find(value, \"😀\")\nprint find(value, \"missing\")\nprint contains(value, \"λ😀\")\nprint contains(value, \"Zλ\")\nprint starts_with(value, \"Aλ\")\nprint ends_with(value, \"😀Z\")\nprint helper.middle(value)\nprint slice(value, 4, 0) == \"\"\nprint is_error(invalid())\nprint is_error(negative())\nprint is_error(huge())\nprint message(invalid())\nprint find(\"aaaaab\", \"aaab\")\nprint find(\"A\0B\", \"\0B\")\nprint find(value, \"\")\nfor character in value {\n    roundtrip = roundtrip + character\n}\nprint roundtrip == value\nfor character in \"\" {\n    empty_count = empty_count + 1\n}\nprint empty_count\nprint is_error(too_long())\nprint message(too_long())\n",
    );
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let mut outputs = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        outputs.push(output.stdout);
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
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(binary)
        .arg("exec")
        .arg(bundle)
        .output()
        .unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    for output in [&outputs[0], &outputs[1], &executed.stdout, &native.stdout] {
        assert!(output.starts_with(b"4\n8\n2\n-1\ntrue\nfalse\ntrue\ntrue\n"));
        assert!(String::from_utf8_lossy(output).contains("λ😀\ntrue\ntrue\ntrue\ntrue\n"));
        assert!(String::from_utf8_lossy(output).contains("text slice out of range"));
        assert!(String::from_utf8_lossy(output).contains("2\n1\n0\ntrue\n0\ntrue\n"));
        assert!(output.ends_with(b"loop exceeds 100000 items\n"));
    }
    assert_eq!(outputs[1], outputs[0]);
    assert_eq!(executed.stdout, outputs[0]);
}

#[test]
fn text_module_rejects_incorrect_types_before_execution() {
    let s = Sandbox::new();
    let script = s.write(
        "text-type.gak",
        "from std.text import length\nprint length(7)\n",
    );
    let checked = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("check")
        .arg(&script)
        .output()
        .unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr)
        .contains("text.length argument 1: expected str, got i64"));
}

#[test]
fn string_concatenation_matches_ast_vm_and_native_across_modules() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "joiner.gaks",
        "fn join(left: str, right: str) -> str = left + right\n",
    );
    let script = s.write(
        "main.gak",
        "import joiner\nlet prefix: str = \"Galeikan\"\nprint joiner.join(prefix, \"Script\")\nprint \"λ\" + \"\0\" + \"X\"\nprint joiner.join(\"\", \"\") == \"\"\n",
    );
    let binary = env!("CARGO_BIN_EXE_galeikan");
    let mut outputs = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        outputs.push(output.stdout);
    }
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(outputs[0], b"GaleikanScript\n\xce\xbb\0X\ntrue\n");
    assert_eq!(outputs[1], outputs[0]);
    assert_eq!(native.stdout, outputs[0]);
}

#[test]
fn string_concatenation_limit_is_captured_in_all_engines() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "string-limit.gak",
        "from std.result import is_error, message\nfn grow() -> Result<str> {\n    var value: str = \"x\"\n    var steps = 0\n    while steps < 27 {\n        value = value + value\n        steps = steps + 1\n    }\n    return value\n}\nlet outcome = grow()\nprint is_error(outcome)\nprint message(outcome)\n",
    );
    let binary = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(binary)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.starts_with("true\n"), "{stdout}");
        assert!(stdout.contains("string memory exceeds 64 MiB"), "{stdout}");
    }
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let stdout = String::from_utf8_lossy(&native.stdout);
    assert!(stdout.starts_with("true\n"), "{stdout}");
    assert!(stdout.contains("string memory exceeds 64 MiB"), "{stdout}");
}

fn python_command() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

fn python_available() -> bool {
    Command::new(python_command())
        .arg("--version")
        .output()
        .is_ok()
}

#[test]
fn native_tcp_probe_matches_ast_vm_and_requires_grant() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..6 {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        }
    });
    let script = s.write("probe.gak", "requires { net.connect }\nimport std.net\nimport std.cli\nprint net.probe(cli.arg(0), cli.int(1), 10000)\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for host in ["127.0.0.1", "localhost"] {
        let authority = format!("{host}:{port}");
        let port_text = port.to_string();
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-connect", &authority, "--", host, &port_text])
            .output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable)
            .args(["--allow-connect", &authority, "--", host, &port_text])
            .output().unwrap();
        assert!(ast.status.success(), "{host}: {}", String::from_utf8_lossy(&ast.stderr));
        assert!(vm.status.success(), "{host}: {}", String::from_utf8_lossy(&vm.stderr));
        assert!(native.status.success(), "{host}: {}", String::from_utf8_lossy(&native.stderr));
        let expected = format!("127.0.0.1:{port}\n");
        assert_eq!(ast.stdout, expected.as_bytes());
        assert_eq!(vm.stdout, ast.stdout);
        assert_eq!(native.stdout, ast.stdout);
    }
    let denied = Command::new(&executable)
        .args(["--", "127.0.0.1", &port.to_string()]).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));
    server.join().unwrap();
}

#[test]
fn cidr_membership_matches_ast_vm_and_native_without_network_grant() {
    let s = Sandbox::new();
    let script = s.write(
        "cidr.gak",
        "import std.net\nprint net.cidr_contains(\"192.0.2.0/24\", \"192.0.2.55\")\nprint net.cidr_contains(\"192.0.2.0/24\", \"192.0.3.1\")\nprint net.cidr_contains(\"::/0\", \"2001:db8::1\")\nprint net.cidr_contains(\"2001:db8::/32\", \"2001:db9::1\")\nprint net.cidr_contains(\"192.0.2.0/24\", \"::1\")\n",
    );
    let expected = b"true\nfalse\ntrue\nfalse\nfalse\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable).output().unwrap();
        assert!(output.status.success(), "native: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected);
    }
    let invalid = s.write("bad_cidr.gak", "import std.net\nprint net.cidr_contains(\"192.0.2.0/33\", \"192.0.2.1\")\n");
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&invalid).args(["--engine", engine]).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("CIDR prefix out of range"));
    }
    if gcc_available() {
        let built = s.compile(&invalid);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable).output().unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("CIDR prefix out of range"));
    }
}

#[test]
fn native_dns_resolution_matches_ast_vm_and_requires_grant() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let script = s.write("resolve.gak", "requires { net.connect }\nimport std.cli\nimport std.net\nprint net.resolve(cli.arg(0), cli.int(1), 2000)\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (host, authority, expected) in [
        ("127.0.0.1", "127.0.0.1:53", Some("[127.0.0.1:53]\n")),
        ("::1", "[::1]:53", Some("[[::1]:53]\n")),
        ("localhost", "localhost:53", None),
    ] {
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine, "--allow-connect", authority, "--", host, "53"])
            .output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable)
            .args(["--allow-connect", authority, "--", host, "53"])
            .output().unwrap();
        assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
        assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(ast.stdout, vm.stdout);
        assert_eq!(native.stdout, vm.stdout);
        if let Some(expected) = expected { assert_eq!(vm.stdout, expected.as_bytes()); }
        else { assert!(!vm.stdout.is_empty()); }
        let denied = Command::new(&executable).args(["--", host, "53"]).output().unwrap();
        assert!(!denied.status.success());
        assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));
    }
}

#[test]
fn native_udp_datagram_matches_vm_and_enforces_grant_and_limit() {
    if !gcc_available() {
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "udp.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import datagram\nfrom std.binary import size, extract\nfrom std.bytes import to_hex\nfrom std.cli import int as argument_int\nlet reply: Source = datagram(\"127.0.0.1\", {}, \"PING\", argument_int(0), 2000)\nprint to_hex(extract(reply, 0, size(reply)))\nprint reply\n",
            socket.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable)
        .args(["--", "5"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));

    let server = thread::spawn(move || {
        let mut request = [0; 16];
        for _ in 0..4 {
            let (size, peer) = socket.recv_from(&mut request).unwrap();
            assert_eq!(&request[..size], b"PING");
            socket.send_to(&[0, 0xff, b'A', b'B', b'C'], peer).unwrap();
        }
    });
    let run_vm = |limit: &str| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint, "--", limit])
            .output()
            .unwrap()
    };
    let run_native = |limit: &str| {
        Command::new(&executable)
            .args(["--allow-connect", &endpoint, "--", limit])
            .output()
            .unwrap()
    };
    let vm = run_vm("5");
    let native = run_native("5");
    let vm_limited = run_vm("4");
    let native_limited = run_native("4");
    server.join().unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"00ff414243\n"));
    assert!(String::from_utf8_lossy(&native.stdout).contains(&format!("udp://{endpoint}")));
    assert!(!vm_limited.status.success());
    assert!(!native_limited.status.success());
    assert!(String::from_utf8_lossy(&vm_limited.stderr)
        .contains("LimitExceeded: UDP datagram exceeds 4 bytes"));
    assert!(String::from_utf8_lossy(&native_limited.stderr)
        .contains("LimitExceeded: UDP datagram exceeds 4 bytes"));
}

#[test]
fn native_udp_datagram_times_out_without_response() {
    if !gcc_available() {
        return;
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "udp-timeout.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import datagram\nfrom std.binary import size\nprint size(datagram(\"127.0.0.1\", {}, \"PING\", 4, 100))\n",
            socket.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let server = thread::spawn(move || {
        let mut request = [0; 16];
        let mut received = 0;
        for _ in 0..2 {
            let Ok((size, _)) = socket.recv_from(&mut request) else {
                break;
            };
            assert_eq!(&request[..size], b"PING");
            received += 1;
        }
        received
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint]),
        Duration::from_secs(8),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint]),
        Duration::from_secs(8),
    );
    assert_eq!(
        server.join().unwrap(),
        2,
        "VM stderr: {}; native stderr: {}",
        String::from_utf8_lossy(&vm.stderr),
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("UDP exchange timed out"));
    assert!(String::from_utf8_lossy(&native.stderr).contains("UDP exchange timed out"));
}

#[test]
fn native_udp_datagram_accepts_ipv6_when_loopback_is_available() {
    if !gcc_available() {
        return;
    }
    let Ok(socket) = UdpSocket::bind("[::1]:0") else {
        return;
    };
    socket
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let endpoint = socket.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "udp-ipv6.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import datagram\nfrom std.binary import size\nlet reply: Source = datagram(\"::1\", {}, \"PING\", 3, 2000)\nprint size(reply)\nprint reply\n",
            socket.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let server = thread::spawn(move || {
        let mut request = [0; 16];
        for _ in 0..2 {
            let (size, peer) = socket.recv_from(&mut request).unwrap();
            assert_eq!(&request[..size], b"PING");
            socket.send_to(b"ACK", peer).unwrap();
        }
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    server.join().unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains(&format!("udp://{endpoint}")));
}

#[test]
fn native_udp_datagram_rejects_oversized_request_before_sending() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "udp-request-limit.gak",
        "requires { net.connect }\nfrom std.net import datagram\nfrom std.bytes import from_hex, repeat\nprint datagram(\"127.0.0.1\", 9, repeat(from_hex(\"01\"), 65508), 1, 100)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-connect", "127.0.0.1:9"])
        .output()
        .unwrap();
    let native = Command::new(&executable)
        .args(["--allow-connect", "127.0.0.1:9"])
        .output()
        .unwrap();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("request exceeds 65507 bytes"));
    assert!(String::from_utf8_lossy(&native.stderr).contains("request exceeds 65507 bytes"));
}

#[test]
fn native_tcp_exchange_matches_vm_and_requires_target_grant() {
    if !gcc_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "tcp.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import exchange\nfrom std.binary import size, deep, value\nfrom std.cli import int as argument_int\nlet reply: Source = exchange(\"127.0.0.1\", {}, \"PING\", argument_int(0), 2000)\nprint size(reply)\nprint value(deep(reply, 0, \"u32be\"))\nprint reply\n",
            listener.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable)
        .args(["--", "4"])
        .output()
        .unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));

    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..4 {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "test TCP listener timed out");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("test TCP listener failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            stream.write_all(b"ABCD").unwrap();
        }
    });
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-connect", &address, "--", "4"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let native = Command::new(&executable)
        .args(["--allow-connect", &address, "--", "4"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    let vm_limited = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-connect", &address, "--", "2"])
        .output()
        .unwrap();
    let native_limited = Command::new(&executable)
        .args(["--allow-connect", &address, "--", "2"])
        .output()
        .unwrap();
    server.join().unwrap();
    assert!(!vm_limited.status.success());
    assert!(!native_limited.status.success());
    assert!(String::from_utf8_lossy(&native_limited.stderr)
        .contains("LimitExceeded: TCP response exceeds 2 bytes"));
    assert_eq!(native_limited.stderr, vm_limited.stderr);
}

#[test]
fn native_tcp_exchange_accepts_python_arguments_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    s.write(
        "network_values.py",
        &format!("host = '127.0.0.1'\nport = {port}\npayload = b'PING'\nlimit = 4\ntimeout = 2000\n"),
    );
    let script = s.write(
        "dynamic-network.gak",
        "requires { python.exec, net.connect }\nimport py.network_values\nfrom std.net import exchange\nfrom std.binary import size, extract\nfrom std.bytes import to_hex\nlet reply = exchange(network_values.host, network_values.port, network_values.payload, network_values.limit, network_values.timeout)\nprint size(reply)\nprint to_hex(extract(reply, 0, size(reply)))\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    if TcpStream::connect(probe.local_addr().unwrap()).is_err() {
        eprintln!("loopback TCP is unavailable; network execution skipped");
        return;
    }
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let mut stream = accept_bounded(&listener);
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            stream.write_all(b"PONG").unwrap();
        }
    });
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-connect", &endpoint])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-connect", &endpoint])
        .output().unwrap();
    server.join().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());
}

#[test]
fn native_network_rejects_non_text_python_payloads() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("bad_network.py", "payload = 7\n");
    for (name, source) in [
        ("exchange", "from std.net import exchange\nprint exchange(\"127.0.0.1\", 9, bad_network.payload, 1, 2000)\n"),
        ("request", "from std.net import request\nprint request(\"POST\", \"http://127.0.0.1:9/\", [], bad_network.payload, 1, 2000)\n"),
    ] {
        let script = s.write(
            &format!("bad-{name}.gak"),
            &format!("requires {{ python.exec, net.connect }}\nimport py.bad_network\n{source}"),
        );
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run").arg(&script)
                .args(["--engine", engine, "--allow-python", python_command(), "--allow-connect", "127.0.0.1:9"])
                .output().unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("string or bytes expected"), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let native = Command::new(executable)
            .args(["--allow-python", python_command(), "--allow-connect", "127.0.0.1:9"])
            .output().unwrap();
        assert!(!native.status.success(), "{name}/native");
        assert!(String::from_utf8_lossy(&native.stderr).contains(&format!("net.{name} expects str or bytes")), "{name}/native: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_http_fetch_matches_vm_with_grants_and_response_limits() {
    if !gcc_available() {
        return;
    }
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    if TcpStream::connect(probe.local_addr().unwrap()).is_err() {
        eprintln!("loopback TCP is unavailable; HTTP integration test skipped");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "http-fetch.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import fetch\nfrom std.binary import size, sha256, deep\nfrom std.cli import int as argument_int\nlet source = fetch(\"http://{endpoint}/sample?tag=1\", argument_int(0), 10000)\nprint size(source)\nprint sha256(source)\nimpact deep(source, 0, \"u16le\")\n"
        ),
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).args(["--", "4"]).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));

    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..4 {
            let deadline = Instant::now() + Duration::from_secs(20);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "test HTTP listener timed out");
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("test HTTP listener failed: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") {
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&chunk[..count]);
            }
            assert!(request.starts_with(b"GET /sample?tag=1 HTTP/1.1\r\n"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nGAK\0").unwrap();
        }
    });
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&script)
        .args(["--engine", "vm", "--allow-connect", &endpoint, "--", "4"])
        .output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let native = Command::new(&executable)
        .args(["--allow-connect", &endpoint, "--", "4"])
        .output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    let vm_limited = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&script)
        .args(["--engine", "vm", "--allow-connect", &endpoint, "--", "2"])
        .output().unwrap();
    let native_limited = Command::new(&executable)
        .args(["--allow-connect", &endpoint, "--", "2"])
        .output().unwrap();
    server.join().unwrap();
    assert!(!vm_limited.status.success());
    assert!(!native_limited.status.success());
    assert_eq!(native_limited.stderr, vm_limited.stderr);
}

#[test]
fn native_http_request_matches_vm_response_and_header_access() {
    if !gcc_available() {
        return;
    }
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    if TcpStream::connect(probe.local_addr().unwrap()).is_err() {
        eprintln!("loopback TCP is unavailable; HTTP integration test skipped");
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write("http-request.gak", &format!(
        "requires {{ net.connect }}\nfrom std.net import request, status, body, headers, header_count, header_name, header_value\nfrom std.binary import size, sha256\nfrom std.iter import range\nlet reply: HttpResponse = request(\"POST\", \"http://{endpoint}/submit\", [\"X-Trace: test\"], \"PING\", 4, 2000)\nprint reply\nprint status(reply)\nprint headers(reply, \"X-Trace\")\nprint header_count(reply)\nfor index in range(header_count(reply)) {{\n    print header_name(reply, index)\n    print header_value(reply, index)\n}}\nprint size(body(reply))\nprint sha256(body(reply))\nimpact reply\n"
    ));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("network access not allowed"));
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept_bounded(&listener);
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.windows(4).any(|part| part == b"\r\n\r\n") || !request.ends_with(b"PING") {
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&chunk[..count]);
            }
            assert!(request.starts_with(b"POST /submit HTTP/1.1\r\n"));
            assert!(String::from_utf8_lossy(&request).to_ascii_lowercase().contains("x-trace: test\r\n"));
            stream.write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 4\r\nX-Trace: alpha\r\nConnection: close\r\n\r\nGAK\0").unwrap();
        }
    });
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&script)
        .args(["--engine", "vm", "--allow-connect", &endpoint])
        .output().unwrap();
    let native = Command::new(&executable)
        .args(["--allow-connect", &endpoint]).output().unwrap();
    server.join().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_http_request_accepts_python_arguments_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    s.write(
        "http_values.py",
        &format!("method = 'POST'\nurl = 'http://{endpoint}/sample'\nheaders = ['X-Trace: bridge']\nbody = b'PING'\nlimit = 4\ntimeout = 2000\n"),
    );
    let script = s.write(
        "dynamic-http.gak",
        "requires { python.exec, net.connect }\nimport py.http_values\nfrom std.net import request, status, body, header_count\nfrom std.binary import size, extract\nfrom std.bytes import to_hex\nlet reply = request(http_values.method, http_values.url, http_values.headers, http_values.body, http_values.limit, http_values.timeout)\nprint status(reply)\nprint header_count(reply)\nprint size(body(reply))\nprint to_hex(extract(body(reply), 0, size(body(reply))))\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    if TcpStream::connect(probe.local_addr().unwrap()).is_err() {
        eprintln!("loopback TCP is unavailable; HTTP execution skipped");
        return;
    }
    let server = thread::spawn(move || {
        for _ in 0..3 {
            let mut stream = accept_bounded(&listener);
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut request = Vec::new();
            let mut chunk = [0; 1024];
            while !request.ends_with(b"PING") {
                let count = stream.read(&mut chunk).unwrap();
                assert!(count > 0);
                request.extend_from_slice(&chunk[..count]);
            }
            assert!(request.starts_with(b"POST /sample HTTP/1.1\r\n"));
            assert!(String::from_utf8_lossy(&request).to_ascii_lowercase().contains("x-trace: bridge\r\n"));
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nPONG").unwrap();
        }
    });
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command(), "--allow-connect", &endpoint])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command(), "--allow-connect", &endpoint])
        .output().unwrap();
    server.join().unwrap();
    assert!(native.status.success(), "native: {}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());
}

#[test]
fn native_http_request_rejects_get_body_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write("invalid-http-request.gak",
        "requires { net.connect }\nfrom std.net import request\nprint request(\"GET\", \"http://127.0.0.1:9/\", [], \"PING\", 4, 2000)\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&script)
        .args(["--engine", "vm", "--allow-connect", "127.0.0.1:9"])
        .output().unwrap();
    let native = Command::new(executable)
        .args(["--allow-connect", "127.0.0.1:9"])
        .output().unwrap();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("GET and HEAD requests must have an empty body"));
    assert_eq!(native.stderr, vm.stderr);
}

#[test]
fn native_tcp_exchange_times_out_when_peer_stays_silent() {
    if !gcc_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "silent.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import exchange\nfrom std.binary import size\nprint size(exchange(\"127.0.0.1\", {}, \"PING\", 4, 500))\n",
            listener.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept_bounded(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            thread::sleep(Duration::from_millis(900));
        }
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    server.join().unwrap();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("TCP exchange timed out"));
    assert!(String::from_utf8_lossy(&native.stderr).contains("TCP exchange timed out"));
}

#[test]
fn native_tcp_exchange_preserves_binary_response_and_enforces_exact_limit() {
    if !gcc_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "binary.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import exchange\nfrom std.binary import size, extract\nfrom std.bytes import to_hex\nfrom std.cli import int as argument_int\nlet reply: Source = exchange(\"127.0.0.1\", {}, \"PING\", argument_int(0), 2000)\nprint to_hex(extract(reply, 0, size(reply)))\n",
            listener.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..4 {
            let mut stream = accept_bounded(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            stream.write_all(&[0, 0xff, b'A', b'B', b'C']).unwrap();
        }
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint, "--", "5"]),
        Duration::from_secs(5),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint, "--", "5"]),
        Duration::from_secs(5),
    );
    let vm_limited = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint, "--", "4"]),
        Duration::from_secs(5),
    );
    let native_limited = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint, "--", "4"]),
        Duration::from_secs(5),
    );
    server.join().unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(vm.stdout, b"00ff414243\n");
    assert_eq!(native.stdout, vm.stdout);
    assert!(!vm_limited.status.success());
    assert!(!native_limited.status.success());
    assert!(String::from_utf8_lossy(&vm_limited.stderr)
        .contains("LimitExceeded: TCP response exceeds 4 bytes"));
    assert!(String::from_utf8_lossy(&native_limited.stderr)
        .contains("LimitExceeded: TCP response exceeds 4 bytes"));
}

#[test]
fn native_tcp_exchange_accepts_ipv6_literal_when_loopback_is_available() {
    if !gcc_available() {
        return;
    }
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        return;
    };
    let endpoint = listener.local_addr().unwrap().to_string();
    let s = Sandbox::new();
    let script = s.write(
        "ipv6.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import exchange\nfrom std.binary import size\nprint size(exchange(\"::1\", {}, \"PING\", 3, 2000))\n",
            listener.local_addr().unwrap().port()
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept_bounded(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            stream.write_all(b"ACK").unwrap();
        }
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &endpoint]),
        Duration::from_secs(5),
    );
    server.join().unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(vm.stdout, b"3\n");
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_tcp_exchange_resolves_localhost_and_reports_connected_peer() {
    if !gcc_available() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let host_grant = format!("localhost:{port}");
    let address_grant = format!("127.0.0.1:{port}");
    let s = Sandbox::new();
    let script = s.write(
        "localhost.gak",
        &format!(
            "requires {{ net.connect }}\nfrom std.net import exchange\nlet reply: Source = exchange(\"localhost\", {port}, \"PING\", 3, 5000)\nprint reply\n"
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());

    // Grants apply to the requested host, before DNS resolution; an IP grant
    // must not implicitly authorize the hostname that resolves to that IP.
    let vm_denied = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &address_grant]),
        Duration::from_secs(8),
    );
    let native_denied = bounded_output(
        Command::new(&executable).args(["--allow-connect", &address_grant]),
        Duration::from_secs(8),
    );
    for output in [&vm_denied, &native_denied] {
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains(&format!("network access not allowed: {host_grant}")));
    }

    listener.set_nonblocking(true).unwrap();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let mut stream = accept_bounded(&listener);
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"PING");
            stream.write_all(b"ACK").unwrap();
        }
    });
    let vm = bounded_output(
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-connect", &host_grant]),
        Duration::from_secs(8),
    );
    let native = bounded_output(
        Command::new(&executable).args(["--allow-connect", &host_grant]),
        Duration::from_secs(8),
    );
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    server.join().unwrap();
    assert_eq!(native.stdout, vm.stdout);
    let stdout = String::from_utf8_lossy(&native.stdout);
    assert!(stdout.contains(&format!(
        "source(\"tcp://{host_grant}\", origin: \"tcp://{host_grant} (peer {address_grant})\""
    )));
    assert!(stdout.contains(", 3 bytes)"));
}

fn accept_bounded(listener: &TcpListener) -> std::net::TcpStream {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return stream;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "test TCP listener timed out");
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("test TCP listener failed: {error}"),
        }
    }
}

fn bounded_output(command: &mut Command, timeout: Duration) -> Output {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!(
                "TCP client timed out; stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn native_python_examples_match_ast_vm_bundle_and_native() {
    if !gcc_available() || !python_available() {
        return;
    }
    for (name, source) in [
        ("python_state", include_str!("../examples/python_state.gak")),
        ("python_bridge", include_str!("../examples/python_bridge.gak")),
        ("python_bytes", include_str!("../examples/python_bytes.gak")),
    ] {
        let s = Sandbox::new();
        s.write("python_state_helper.py", include_str!("../examples/python_state_helper.py"));
        s.write("pyhelpers.py", include_str!("../examples/pyhelpers.py"));
        let script = s.write(&format!("{name}.gak"), source);
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(native.status.success(), "{name}: {}", String::from_utf8_lossy(&native.stderr));
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(output.status.success(), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
            assert_eq!(native.stdout, output.stdout, "{name}/{engine}");
        }
        let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("build")
            .arg(&script)
            .output()
            .unwrap();
        assert!(built_bundle.status.success(), "{name}/build: {}", String::from_utf8_lossy(&built_bundle.stderr));
        let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("exec")
            .arg(script.with_extension("gakb"))
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(bundle.status.success(), "{name}/exec: {}", String::from_utf8_lossy(&bundle.stderr));
        assert_eq!(native.stdout, bundle.stdout, "{name}/bundle");
    }
}

#[test]
fn native_python_direct_print_infers_supported_result_types() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "count = 7\nname = 'Galeikan'\ndef positive():\n    return 42\ndef enabled():\n    return True\ndef payload():\n    return b'GAK'\ndef labels():\n    return ['one', 'two']\ndef unsupported():\n    return {'key': 1}\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nprint helper.count\nprint helper.name\nprint helper.positive()\nprint helper.enabled()\nprint helper.payload()\nprint helper.labels()\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(native.stdout, output.stdout, "{engine}");
    }
    let unsupported = s.write(
        "unsupported.gak",
        "requires { python.exec }\nimport py.helper\nprint helper.unsupported()\n",
    );
    let built = s.compile(&unsupported);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let failed = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cannot be represented in Galeikan"));
}

#[test]
fn native_python_untyped_bindings_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "count = 7\nname = 'Galeikan'\ndef labels():\n    return ['one', 'two']\ndef numbers():\n    return [1, 2]\ndef empty():\n    return []\ndef echo(value):\n    return value\n",
    );
    let script = s.write(
        "bindings.gak",
        "requires { python.exec }\nimport py.helper\nlet first = helper.count\nvar second = helper.name\nlet entries = helper.labels()\nvar mutable_entries = helper.labels()\nvar from_empty = helper.empty()\nlet vacant = helper.empty()\nlet typed: i64 = first\nlet names: List<str> = entries\nlet empty_names: List<str> = vacant\nlet sum = first + 2\nlet sum_reversed = 2 + first\nprint first\nprint second\nprint entries\nprint typed + 2\nprint sum\nprint sum_reversed\nprint names[0]\nprint empty_names\nprint helper.echo(first)\nprint helper.echo(entries)\nsecond = helper.name\nprint second\nsecond = \"Again\"\nprint second\nmutable_entries = []\nprint mutable_entries\nfrom_empty = helper.labels()\nprint from_empty\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(previous) = &expected {
            assert_eq!(&output.stdout, previous, "{engine}");
        }
        expected = Some(output.stdout);
    }
    assert_eq!(expected.as_deref(), Some(&b"7\nGaleikan\n[one, two]\n9\n9\n9\none\n[]\n7\n[one, two]\nGaleikan\nAgain\n[]\n[one, two]\n"[..]));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.unwrap());

    let wrong = s.write(
        "wrong-binding.gak",
        "requires { python.exec }\nimport py.helper\nlet raw = helper.name\nlet number: i64 = raw\nprint number\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&wrong)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
    }
    let built = s.compile(&wrong);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("Python result does not match the declared Galeikan type"));

    let changed = s.write(
        "changed-binding.gak",
        "requires { python.exec }\nimport py.helper\nvar value = helper.name\nvalue = helper.count\nprint value\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&changed)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));
    }
    let built = s.compile(&changed);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));

    let changed_list = s.write(
        "changed-list-binding.gak",
        "requires { python.exec }\nimport py.helper\nvar value = helper.labels()\nvalue = helper.numbers()\nprint value\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&changed_list)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));
    }
    let built = s.compile(&changed_list);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));

    let changed_static = s.write(
        "changed-static-binding.gak",
        "requires { python.exec }\nimport py.helper\nvar value = helper.name\nvalue = 7\nprint value\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&changed_static)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));
    }
    let built = s.compile(&changed_static);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("changes runtime type"));
}

#[test]
fn native_python_dynamic_binary_matches_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def seven():\n    return 7\ndef three():\n    return 3\ndef negative():\n    return -8\ndef huge():\n    return 2**63 + 5\ndef big():\n    return 2**63 + 3\ndef left():\n    return 'Gale'\ndef right():\n    return 'ikan'\ndef raw():\n    return b'\\x00\\xff'\ndef raw_other():\n    return b'\\x00\\xfe'\ndef yes():\n    return True\ndef no():\n    return False\ndef echo(value):\n    return value\n",
    );
    let script = s.write(
        "dynamic-binary.gak",
        "requires { python.exec }\nimport py.helper\nlet a = helper.seven()\nlet b = helper.three()\nlet negative = helper.negative()\nlet huge = helper.huge()\nlet big = helper.big()\nlet left = helper.left()\nlet right = helper.right()\nlet raw_a = helper.raw()\nlet raw_b = helper.raw()\nlet raw_other = helper.raw_other()\nlet yes = helper.yes()\nlet no = helper.no()\nlet combined = a + b\nprint a + b\nprint a - b\nprint a * b\nprint a / b\nprint a % b\nprint a & b\nprint a | b\nprint a ^ b\nprint a << b\nprint a >> b\nprint a >>> b\nprint a == b\nprint a != b\nprint a < b\nprint a <= b\nprint a > b\nprint a >= b\nprint left + right\nprint left == left\nprint raw_a == raw_b\nprint raw_a != raw_other\nprint yes != no\nprint negative / b\nprint negative % b\nprint negative >> b\nprint negative >>> b\nprint huge - big\nprint huge > big\nprint combined * b\nprint helper.echo(combined)\n",
    );
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(previous) = &expected {
            assert_eq!(&output.stdout, previous, "{engine}");
        }
        expected = Some(output.stdout);
    }
    assert_eq!(expected.as_deref(), Some(&b"10\n4\n21\n2\n1\n3\n7\n4\n56\n0\n0\nfalse\ntrue\nfalse\nfalse\ntrue\ntrue\nGaleikan\ntrue\ntrue\ntrue\ntrue\n-2\n-2\n-1\n2305843009213693951\n2\ntrue\n30\n10\n"[..]));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.unwrap());
}

#[test]
fn native_lists_accept_dynamic_python_elements() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def seven():\n    return 7\ndef nine():\n    return 9\ndef word():\n    return 'λ'\ndef uint():\n    return 2**63 + 3\ndef flag():\n    return True\ndef raw():\n    return b'\\x00\\xff'\ndef echo(value):\n    return value\n",
    );
    let script = s.write(
        "dynamic-list.gak",
        "requires { python.exec }\nimport py.helper\nimport std.bytes\nlet first = [helper.seven(), 2]\nlet second = [1, helper.nine()]\nlet third = [helper.seven(), helper.nine()]\nlet words = [helper.word(), \"end\"]\nlet typed: List<i64> = [helper.seven(), 2]\nlet uints: List<u64> = [helper.uint(), 1u64]\nlet flags: List<bool> = [helper.flag(), false]\nlet raw: List<bytes> = [helper.raw(), hex\"41\"]\nprint first\nprint second\nprint third[1]\nprint words\nprint len(first)\nprint helper.echo(second)\nprint typed[0]\nprint uints[0]\nprint flags\nprint bytes.to_hex(raw[0])\nprint bytes.to_hex(raw[1])\n",
    );
    let expected = "[7, 2]\n[1, 9]\n9\n[λ, end]\n2\n[1, 9]\n7\n9223372036854775811\n[true, false]\n00ff\n41\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_dynamic_python_lists_reject_mixed_and_nested_elements() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def word():\n    return 'λ'\ndef values():\n    return [1, 2]\n",
    );
    for (name, expression, expected) in [
        ("mixed", "[helper.word(), 2]", "list elements must have one type, got str and i64"),
        ("nested", "[helper.values()]", "nested lists and Result values are not supported as list elements"),
    ] {
        let script = s.write(
            &format!("{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("build")
            .arg(&script)
            .output()
            .unwrap();
        assert!(bundle.status.success(), "{name}: {}", String::from_utf8_lossy(&bundle.stderr));
        let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("exec")
            .arg(script.with_extension("gakb"))
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!executed.status.success(), "{name}/bundle");
        assert!(String::from_utf8_lossy(&executed.stderr).contains(expected), "{name}/bundle: {}", String::from_utf8_lossy(&executed.stderr));
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected), "{name}: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_list_operations_accept_python_values() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def values():\n    return [2, 3]\ndef words():\n    return ['x', 'λ']\ndef empty():\n    return []\ndef four():\n    return 4\ndef three():\n    return 3\n",
    );
    let script = s.write(
        "python-list-ops.gak",
        "requires { python.exec }\nimport py.helper\nimport std.list\nlet values = helper.values()\nprint list.count(values)\nprint list.append(values, 4)\nprint list.append([1], helper.four())\nprint list.append([], helper.four())\nprint list.concat(values, [4])\nprint list.concat([1], values)\nprint list.contains(values, 3)\nprint list.index_of(values, 3)\nprint list.contains(values, 5)\nprint list.index_of(values, 5)\nprint list.contains([2, 3], helper.three())\nprint list.index_of(helper.words(), \"λ\")\nprint list.append(helper.empty(), \"x\")\nprint list.concat(helper.empty(), helper.words())\nprint list.concat(helper.words(), [])\nprint list.concat([], helper.words())\nprint list.contains(helper.empty(), \"x\")\nprint list.index_of(helper.empty(), \"x\")\n",
    );
    let expected = "2\n[2, 3, 4]\n[1, 4]\n[4]\n[2, 3, 4]\n[1, 2, 3]\ntrue\n1\nfalse\n-1\ntrue\n1\n[x]\n[x, λ]\n[x, λ]\n[x, λ]\nfalse\n-1\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_list_operations_reject_python_type_mismatches() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def values():\n    return [2, 3]\ndef words():\n    return ['x']\ndef word():\n    return 'x'\n",
    );
    for (name, expression, expected) in [
        ("append", "list.append(helper.values(), helper.word())", "list.append element type mismatch"),
        ("concat", "list.concat(helper.values(), helper.words())", "list.concat element type mismatch"),
        ("contains", "list.contains(helper.values(), helper.word())", "equality needs two values of the same scalar type"),
        ("index", "list.index_of(helper.values(), helper.word())", "equality needs two values of the same scalar type"),
    ] {
        let script = s.write(
            &format!("{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nimport std.list\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("build")
            .arg(&script)
            .output()
            .unwrap();
        assert!(bundle.status.success(), "{name}: {}", String::from_utf8_lossy(&bundle.stderr));
        let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("exec")
            .arg(script.with_extension("gakb"))
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!executed.status.success(), "{name}/bundle");
        assert!(String::from_utf8_lossy(&executed.stderr).contains(expected), "{name}/bundle: {}", String::from_utf8_lossy(&executed.stderr));
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected), "{name}: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_python_values_work_in_results_and_recovery() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def seven():\n    return 7\ndef nine():\n    return 9\ndef values():\n    return [1, 2]\ndef word():\n    return 'problem'\n",
    );
    let script = s.write(
        "python-results.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nfn checked() -> Result<i64> {\n    return result.ok(helper.seven())\n}\nfn direct() -> Result<i64> {\n    return helper.seven()\n}\nlet raw = result.ok(helper.seven())\nlet typed: Result<i64> = raw\nlet values = result.ok(helper.values())\nprint raw\nprint result.is_ok(raw)\nprint result.recover(raw, 9)\nprint typed\nprint result.recover(typed, helper.nine())\nprint result.recover(checked(), 0)\nprint result.recover(direct(), 0)\nprint result.recover(result.fail(helper.word()), helper.seven())\nprint result.message(result.fail(helper.word()))\nprint values\nprint result.recover(values, [9])\n",
    );
    let expected = "ok(7)\ntrue\n7\nok(7)\n7\n7\n7\n7\nproblem\nok([1, 2])\n[1, 2]\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_result_type_mismatch_fails_without_mutating_original() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def word():\n    return 'wrong'\n");
    let script = s.write(
        "python-result-error.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nfn wrong() -> Result<i64> {\n    return result.ok(helper.word())\n}\nlet original = result.ok(helper.word())\nprint original\nprint result.is_error(wrong())\n",
    );
    let expected = b"ok(wrong)\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!executed.status.success());
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_result_binding_mismatch_is_captured() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def word():\n    return 'wrong'\n");
    let script = s.write(
        "python-result-binding-error.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nfn checked() -> Result<i64> {\n    let raw = result.ok(helper.word())\n    let typed: Result<i64> = raw\n    return result.recover(typed, 0)\n}\nprint result.is_error(checked())\n",
    );
    let expected = b"true\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_results_merge_with_typed_results_in_branches() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def seven():\n    return 7\ndef payload():\n    return b\"A\"\n");
    let script = s.write(
        "python-result-branches.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nfn broken() -> Result<i64> = result.fail(\"fail\")\nfn choose(flag: bool) -> Result<i64> = if flag { result.ok(helper.seven()) } else { result.ok(8) }\nfn choose_match(index: i64) -> Result<i64> = match index { 1 => result.ok(helper.seven()), _ => result.ok(8) }\nfn plus(flag: bool) -> Result<i64> {\n    let value: i64 = choose(flag)?\n    return value + 1\n}\nlet a = if true { result.ok(helper.seven()) } else { result.ok(8) }\nlet b = if false { result.ok(helper.seven()) } else { result.ok(8) }\nlet c = match 1 { 1 => result.ok(helper.seven()), _ => result.ok(8) }\nlet d = match 2 { 1 => result.ok(helper.seven()), _ => result.ok(8) }\nlet e = if false { result.ok(helper.seven()) } else { broken() }\nlet f = match 1 { 1 => broken(), _ => result.ok(helper.seven()) }\nvar mutable = result.ok(helper.seven())\nprint a\nprint result.recover(a, 0)\nprint b\nprint result.recover(b, 0)\nprint c\nprint result.recover(c, 0)\nprint d\nprint result.recover(d, 0)\nprint result.is_error(e)\nprint result.message(e)\nprint result.is_error(f)\nprint result.message(f)\nprint result.recover(choose(true), 0)\nprint result.recover(choose(false), 0)\nprint result.recover(choose_match(1), 0)\nprint result.recover(choose_match(2), 0)\nprint result.recover(plus(true), 0)\nprint result.recover(plus(false), 0)\nprint mutable\nmutable = result.ok(8)\nprint mutable\nmutable = result.fail(\"none\")\nprint result.is_error(mutable)\nprint result.message(mutable)\nmutable = result.ok(\"text\")\nprint result.recover(mutable, \"fallback\")\n",
    );
    let expected = b"ok(7)\n7\nok(8)\n8\nok(7)\n7\nok(8)\n8\ntrue\nfail\ntrue\nfail\n7\n8\n7\n8\n8\n9\nok(7)\nok(8)\ntrue\nnone\ntext\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_untyped_mutable_result_can_gain_a_success_type() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "mutable-result.gak",
        "import std.result\nfn failed_source() -> Result<Source> {\n    var outcome = result.fail(\"source\")\n    return outcome\n}\nfn failed_source_local() -> Result<Source> {\n    var outcome = result.fail(\"local\")\n    let typed: Result<Source> = outcome\n    return typed\n}\nvar outcome = result.fail(\"first\")\nprint result.message(failed_source())\nprint result.message(failed_source_local())\nprint result.message(outcome)\noutcome = result.ok(8)\nprint result.recover(outcome, 0)\noutcome = result.ok(\"text\")\nprint result.recover(outcome, \"fallback\")\noutcome = result.ok([1, 2])\nprint result.recover(outcome, [0])\noutcome = result.fail(\"last\")\nprint result.message(outcome)\n",
    );
    let expected = b"source\nlocal\nfirst\n8\ntext\n[1, 2]\nlast\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);

    let bad = s.write(
        "mutable-result-wrong-return.gak",
        "import std.result\nfn wrong() -> Result<Source> {\n    var outcome = result.fail(\"first\")\n    outcome = result.ok(8)\n    return outcome\n}\nprint wrong()\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&bad)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine} accepted Result<i64> as Result<Source>");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&bad)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(bad.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(!executed.status.success(), "bundle accepted Result<i64> as Result<Source>");
    let built = s.compile(&bad);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(!native.status.success(), "native accepted Result<i64> as Result<Source>");
}

#[test]
fn native_failed_non_bridge_results_merge_with_python_results() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def seven():\n    return 7\ndef payload():\n    return b\"A\"\n");
    let script = s.write(
        "python-source-result-branches.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nfn failed_source() -> Result<Source> = result.fail(\"source\")\nlet from_if = if false { result.ok(helper.seven()) } else { failed_source() }\nlet from_match = match 1 { 1 => failed_source(), _ => result.ok(helper.seven()) }\nprint result.message(from_if)\nprint result.message(from_match)\n",
    );
    let expected = b"source\nsource\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);

    let supported = s.write(
        "python-source-result-success.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nimport std.binary\nfn source() -> Result<Source> = result.ok(binary.snapshot(binary.from_hex(\"41\")))\nfn failure() -> Result<Source> = result.fail(\"missing\")\nlet value = if false { result.ok(helper.seven()) } else { source() }\nlet matched = match 1 { 1 => source(), _ => result.ok(helper.seven()) }\nlet failed = if true { failure() } else { result.ok(helper.seven()) }\nlet typed: Result<Source> = value\nlet recovered = result.recover(value, binary.snapshot(binary.from_hex(\"42\")))\nprint value\nprint matched\nprint binary.size(recovered)\nprint binary.size(result.recover(matched, binary.snapshot(binary.from_hex(\"43\"))))\nprint binary.size(result.recover(typed, binary.snapshot(binary.from_hex(\"44\"))))\nprint binary.size(result.recover(failed, binary.snapshot(binary.from_hex(\"45\"))))\nprint binary.sha256(recovered)\nprint binary.hexdump(recovered, 0, 1)\nprint binary.value_u64(binary.deep(recovered, 0, \"u8\"))\nprint binary.find(recovered, binary.from_hex(\"41\"))\nprint binary.hexdump(binary.view(recovered, 0, 1))\nprint binary.sha256(binary.patch(recovered, 0, binary.from_hex(\"42\")))\nprint binary.extract(recovered, 0, 1)\nprint binary.crc32(recovered)\nprint binary.crc32(recovered, 0u64)\nprint binary.histogram(recovered)[65]\nprint binary.extract(helper.payload(), 0, 1)\nprint binary.crc32(helper.payload())\nprint binary.crc32(helper.payload(), 0u64)\nprint binary.histogram(helper.payload())[65]\nprint len(recovered)\nprint recovered[0]\nfor item in recovered {\n    print item\n}\n",
    );
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&supported)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&supported)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(supported.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, reference.as_ref().unwrap().as_slice());
    let built = s.compile(&supported);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());
}

#[test]
fn native_dynamic_binary_data_rejects_wrong_types_and_bounds() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def number():\n    return 7\ndef payload():\n    return b'A'\n");
    for (name, expression, message) in [
        ("extract-type", "binary.extract(helper.number(), 0, 1)", "Source"),
        ("crc-type", "binary.crc32(helper.number())", "Source"),
        ("histogram-type", "binary.histogram(helper.number())", "Source"),
        ("extract-bounds", "binary.extract(helper.payload(), 1, 1)", "out of bounds"),
        ("source-bounds", "binary.extract(result.recover(if true { source() } else { result.ok(helper.number()) }, binary.snapshot(binary.from_hex(\"42\"))), 1, 1)", "out of bounds"),
    ] {
        let script = s.write(
            &format!("dynamic-binary-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nimport std.binary\nimport std.result\nfn source() -> Result<Source> = result.ok(binary.snapshot(binary.from_hex(\"41\")))\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(message),
                "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}/native");
        assert!(String::from_utf8_lossy(&native.stderr).contains(message),
            "{name}/native: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_formats_accepts_dynamic_source_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def seven():\n    return 7\n");
    let mut elf = vec![0_u8; 64];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]);
    elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    let elf_hex = elf.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let source = r#"requires { python.exec }
import py.helper
import std.binary
import std.formats
import std.result
let elf = result.recover(if true { result.ok(binary.snapshot(binary.from_hex("@ELF@"))) } else { result.ok(helper.seven()) }, binary.snapshot(binary.from_hex("41")))
let report = formats.probe(elf)
let capture = result.recover(if true { result.ok(binary.snapshot(binary.from_hex("d4c3b2a10200040000000000000000000000040001000000"))) } else { result.ok(helper.seven()) }, binary.snapshot(binary.from_hex("41")))
print formats.kind(report)
print formats.count(report)
print formats.pcap_count(capture)
print formats.pcap_link_type_u64(capture)
"#.replace("@ELF@", &elf_hex);
    let script = s.write("dynamic-formats.gak", &source);
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    let built_bundle = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "{}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, reference.as_ref().unwrap().as_slice());
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());

    for (name, expression) in [
        ("probe", "formats.probe(value)"),
        ("pcap-count", "formats.pcap_count(value)"),
    ] {
        let bad = s.write(
            &format!("dynamic-formats-{name}-type.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nimport std.formats\nlet value = helper.seven()\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(galeikan)
                .arg("run").arg(&bad)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output().unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
        }
        let built = s.compile(&bad);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output().unwrap();
        assert!(!output.status.success(), "{name}/native");
    }
}

#[test]
fn native_research_tools_accept_dynamic_source_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def seven():\n    return 7\n");
    let script = s.write("dynamic-research.gak", r#"requires { python.exec }
import py.helper
import std.result
import std.binary
import std.asm
import std.lab
fn source() -> Result<Source> = result.ok(binary.snapshot(binary.from_hex("90 c3")))
let code = result.recover(if true { source() } else { result.ok(helper.seven()) }, binary.snapshot(binary.from_hex("41")))
let instruction = asm.decode(code, 0, 64)
let decoded = asm.linear_source(code, 0, 0x1000u64, 64, 2)
let hits = binary.hunt(code, binary.from_hex("c3"))
let variants = lab.mutate(code, 0, 1, "bitflip", 1)
print asm.mnemonic(instruction)
print asm.count(decoded)
print len(hits)
print len(variants)
"#);
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    let built_bundle = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built_bundle.status.success(), "{}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, reference.as_ref().unwrap().as_slice());
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());

    let bad = s.write("dynamic-research-type.gak", "requires { python.exec }\nimport py.helper\nimport std.asm\nlet value = helper.seven()\nprint asm.decode(value, 0, 64)\n");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run").arg(&bad)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(!output.status.success(), "{engine} accepted integer as Source");
    }
    let built = s.compile(&bad);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(!native.status.success(), "native accepted integer as Source");
}

#[test]
fn native_python_values_initialize_typed_record_fields() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def seven():\n    return 7\ndef values():\n    return [1, 2]\n");
    let script = s.write(
        "python-record-fields.gak",
        "requires { python.exec }\nimport py.helper\nimport std.result\nstruct Number { value: i64 }\nstruct Data { values: List<i64>, outcome: Result<i64> }\nclass Counter {\n    value: i64\n    fn double() -> i64 = self.value * 2\n}\nlet dynamic = helper.seven()\nlet number = Number(dynamic)\nlet counter = Counter(helper.seven())\nlet data = Data(helper.values(), result.ok(helper.seven()))\nprint number.value\nprint counter.double()\nprint data.values[1]\nprint result.recover(data.outcome, 0)\n",
    );
    let expected = b"7\n14\n2\n7\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_record_fields_reject_wrong_python_type() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def word():\n    return 'wrong'\n");
    let bad = s.write(
        "python-record-wrong-type.gak",
        "requires { python.exec }\nimport py.helper\nstruct Number { value: i64 }\nlet dynamic = helper.word()\nprint Number(dynamic).value\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&bad)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine} accepted a wrong record field type");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&bad)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(bad.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!executed.status.success(), "bundle accepted a wrong record field type");
    let built = s.compile(&bad);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!native.status.success(), "native accepted a wrong record field type");
}

#[test]
fn native_match_merges_python_and_galeikan_branch_values() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def word():\n    return 'λ'\ndef values():\n    return [1, 2]\ndef explode():\n    raise RuntimeError('unselected match arm ran')\n",
    );
    let script = s.write(
        "mixed-match.gak",
        "requires { python.exec }\nimport py.helper\nprint match 1 { 1 => helper.word(), _ => \"fallback\" }\nprint match 2 { 1 => helper.word(), 2 => \"two\", _ => \"fallback\" }\nprint match 3 { 1 => \"one\", 2 => \"two\", _ => helper.word() }\nprint match 2 { 1 => helper.values(), 2 => [3, 4], _ => [] }\nprint match 0 { 1 => helper.word(), _ => \"fallback\" }\nprint match 2 { 1 => helper.explode(), 2 => \"safe\", _ => \"other\" }\n",
    );
    let expected = "λ\ntwo\nλ\n[3, 4]\nfallback\nsafe\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn match_python_subjects_have_four_mode_parity() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def number():\n    return 7\ndef unsigned():\n    return 2**63 + 3\ndef flag():\n    return True\ndef word():\n    return 'λ'\ndef raw():\n    return b'\\x00\\xff'\ndef explode():\n    raise RuntimeError('unselected match arm ran')\n",
    );
    let script = s.write(
        "dynamic-match.gak",
        "requires { python.exec }\nimport py.helper\nprint match helper.number() { \"7\" => 0, 7 => 1, _ => 9 }\nprint match helper.unsigned() { 7 => 0, 9223372036854775811u64 => 2, _ => 9 }\nprint match helper.flag() { 7 => 0, true => 3, _ => 9 }\nprint match helper.word() { hex\"cebb\" => 0, \"λ\" => 4, _ => 9 }\nprint match helper.raw() { \"x\" => 0, hex\"00ff\" => 5, _ => 9 }\nprint match helper.number() { \"x\" => helper.explode(), _ => 6 }\n",
    );
    let expected = b"1\n2\n3\n4\n5\n6\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn match_python_list_subjects_fail_in_all_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def values():\n    return [1, 2]\n");
    let script = s.write(
        "dynamic-match-list.gak",
        "requires { python.exec }\nimport py.helper\nprint match helper.values() { _ => 1 }\n",
    );
    let expected = "match subject must be i64, u64, bool, str, or bytes";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!executed.status.success());
    assert!(String::from_utf8_lossy(&executed.stderr).contains(expected), "{}", String::from_utf8_lossy(&executed.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains(expected), "{}", String::from_utf8_lossy(&native.stderr));
}

#[test]
fn native_if_expressions_merge_python_and_galeikan_values() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def yes():\n    return True\ndef no():\n    return False\ndef number():\n    return 11\ndef word():\n    return 'λ'\ndef values():\n    return [1, 2]\n",
    );
    let script = s.write(
        "mixed-if.gak",
        "requires { python.exec }\nimport py.helper\nprint if helper.yes() { 7 } else { helper.number() }\nprint if helper.no() { helper.number() } else { 9 }\nprint if helper.yes() { helper.word() } else { \"fallback\" }\nprint if helper.no() { helper.word() } else { \"fallback\" }\nprint if helper.no() { \"fallback\" } else { helper.word() }\nprint if helper.yes() { [1, 2] } else { helper.values() }\nprint if helper.no() { helper.values() } else { [3, 4] }\nprint if helper.no() { helper.yes() } else { false }\n",
    );
    let expected = "7\n9\nλ\nfallback\nλ\n[1, 2]\n[3, 4]\nfalse\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_dynamic_unary_matches_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def signed():\n    return -7\ndef unsigned():\n    return 2**63 + 3\ndef flag():\n    return True\ndef more(value):\n    return value < 2\ndef explode():\n    raise RuntimeError('must not run')\ndef minimum():\n    return -(2**63)\n",
    );
    let script = s.write(
        "dynamic-unary.gak",
        "requires { python.exec }\nimport py.helper\nlet signed = helper.signed()\nlet unsigned = helper.unsigned()\nlet flag = helper.flag()\nvar index = 0\nprint -signed\nprint ~signed\nprint ~unsigned\nprint not flag\nprint -helper.signed()\nprint not helper.flag()\nprint flag or helper.explode()\nprint not flag and helper.explode()\nprint flag and helper.flag()\nprint if flag { \"yes\" } else { \"no\" }\nif flag {\n    print \"branch\"\n} else {\n    print \"other\"\n}\nwhile helper.more(index) {\n    index += 1\n}\nprint index\n",
    );
    let mut reference = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(expected) = &reference {
            assert_eq!(&output.stdout, expected, "{engine}");
        } else {
            reference = Some(output.stdout);
        }
    }
    assert_eq!(reference.as_deref(), Some(&b"7\n6\n9223372036854775804\nfalse\n7\nfalse\ntrue\nfalse\ntrue\nyes\nbranch\n2\n"[..]));
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, reference.as_ref().unwrap().as_slice());
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, reference.unwrap());
}

#[test]
fn native_python_dynamic_unary_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def signed():\n    return -7\ndef flag():\n    return True\ndef minimum():\n    return -(2**63)\n",
    );
    for (name, expression, expected) in [
        ("wrong-neg", "-helper.flag()", "integer expected"),
        ("wrong-bit-not", "~helper.flag()", "bitwise not expects i64 or u64"),
        ("wrong-not", "not helper.signed()", "boolean expected"),
        ("wrong-and", "helper.signed() and true", "boolean expected"),
        ("wrong-or", "helper.signed() or false", "boolean expected"),
        ("wrong-if", "if helper.signed() { \"yes\" } else { \"no\" }", "boolean expected"),
        ("overflow", "-helper.minimum()", "integer overflow"),
    ] {
        let script = s.write(
            &format!("{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(expected), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected), "{name}: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_python_dynamic_binary_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def maximum():\n    return 9223372036854775807\ndef minimum():\n    return -(2**63)\ndef minus_one():\n    return -1\ndef umaximum():\n    return 2**64 - 1\ndef ubig():\n    return 2**63\ndef one():\n    return 1\ndef zero():\n    return 0\ndef far():\n    return 64\ndef text():\n    return 'Galeikan'\n",
    );
    for (name, expression, message) in [
        ("overflow", "maximum + one", "integer overflow"),
        ("signed-div-overflow", "minimum / minus_one", "integer overflow"),
        ("unsigned-overflow", "umaximum + ubig", "integer overflow"),
        ("zero", "maximum / zero", "division by zero"),
        ("shift", "one << far", "shift count must be in 0..63"),
        ("mixed", "text + one", "numeric operands must both be i64 or u64"),
        ("equality", "text == one", "equality needs two values of the same scalar type"),
    ] {
        let script = s.write(
            &format!("dynamic-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nlet maximum = helper.maximum()\nlet minimum = helper.minimum()\nlet minus_one = helper.minus_one()\nlet umaximum = helper.umaximum()\nlet ubig = helper.ubig()\nlet one = helper.one()\nlet zero = helper.zero()\nlet far = helper.far()\nlet text = helper.text()\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(message), "{name}/{engine}: {}", String::from_utf8_lossy(&output.stderr));
        }
        let built = s.compile(&script);
        assert!(built.status.success(), "{name}: {}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(String::from_utf8_lossy(&native.stderr).contains(message), "{name}/native: {}", String::from_utf8_lossy(&native.stderr));
    }
}

#[test]
fn native_python_dynamic_lengths_and_indices_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "words = ['alpha', 'beta']\nword = 'Gä'\ndata = b'\\x00\\xff'\ndef one():\n    return 1\ndef echo(value):\n    return value\n",
    );
    let script = s.write(
        "dynamic-index.gak",
        "requires { python.exec }\nimport py.helper\nlet words = helper.words\nlet word = helper.word\nlet data = helper.data\nlet position = helper.one()\nprint len(words)\nprint words[position]\nprint len(word)\nprint word[position]\nprint len(data)\nprint data[position]\nprint helper.echo(words[position])\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            output.stdout,
            "2\nbeta\n2\nä\n2\n255\nbeta\n".as_bytes(),
            "{engine}"
        );
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, "2\nbeta\n2\nä\n2\n255\nbeta\n".as_bytes());
}

#[test]
fn native_python_dynamic_index_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "words = ['alpha', 'beta']\nword = 'Gä'\ndata = b'\\x00\\xff'\nnumber = 7\n",
    );
    for (name, expression, message) in [
        ("length-type", "len(number)", "len expects"),
        ("list-bounds", "words[2]", "list index out of range"),
        ("text-bounds", "word[2]", "text index out of range"),
        ("byte-bounds", "data[-1]", "byte index out of range"),
    ] {
        let script = s.write(
            &format!("dynamic-index-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nlet words = helper.words\nlet word = helper.word\nlet data = helper.data\nlet number = helper.number\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "{name}/{engine}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(message),
            "{name}/native: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_python_dynamic_slices_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "words = ['alpha', 'beta']\nword = 'Gä'\ndata = b'\\x00\\xff'\nempty = []\nbyte_list = [b'\\x01', b'\\x02']\ndef one():\n    return 1\n",
    );
    let script = s.write(
        "dynamic-slice.gak",
        "requires { python.exec }\nimport py.helper\nlet words = helper.words\nlet word = helper.word\nlet data = helper.data\nlet empty = helper.empty\nlet byte_list = helper.byte_list\nlet position = helper.one()\nprint words[position:][0]\nprint len(words[:position])\nprint word[:position]\nprint word[position:][0]\nprint data[position:][0]\nprint len(data[:])\nprint len(empty[:])\nprint byte_list[position:][0][0]\n",
    );
    let expected = "beta\n1\nG\nä\n255\n2\n0\n2\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_dynamic_slice_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "words = ['alpha', 'beta']\nword = 'Gä'\ndata = b'\\x00\\xff'\nnumber = 7\n",
    );
    for (name, expression, message) in [
        ("wrong-type", "number[0:1]", "slicing expects"),
        ("list-bounds", "words[0:3]", "slice out of range"),
        ("text-bounds", "word[2:1]", "slice out of range"),
        ("negative-start", "data[-1:]", "slice start must not be negative"),
        ("negative-end", "data[:-1]", "slice end must not be negative"),
    ] {
        let script = s.write(
            &format!("dynamic-slice-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nlet words = helper.words\nlet word = helper.word\nlet data = helper.data\nlet number = helper.number\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "{name}/{engine}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(message),
            "{name}/native: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_python_dynamic_for_loops_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "words = ['alpha', 'beta']\nword = 'Gä'\ndata = b'\\x01\\x02'\nempty = []\nnumber = 7\n",
    );
    let script = s.write(
        "dynamic-for.gak",
        "requires { python.exec }\nimport py.helper\nvar sum = 0\nfor word in helper.words {\n    print word\n}\nfor letter in helper.word {\n    print letter\n}\nfor byte in helper.data {\n    sum = sum + byte\n}\nprint sum\nfor unused in helper.empty {\n    print unused\n}\n",
    );
    let expected = "alpha\nbeta\nG\nä\n3\n".as_bytes();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_dynamic_for_loop_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "number = 7\nlong_text = 'a' * 100001\n");
    for (name, value, message) in [
        ("wrong-type", "number", "for expects a List"),
        ("limit", "long_text", "loop exceeds 100000 items"),
    ] {
        let script = s.write(
            &format!("dynamic-for-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nfor item in helper.{value} {{\n    print item\n}}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "{name}/{engine}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(message),
            "{name}/native: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_python_values_work_as_builtin_arguments() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "start = 1\nstop = 4\nstep = 2\nready = True\nmessage = 'ready'\n",
    );
    let script = s.write(
        "dynamic-builtins.gak",
        "requires { python.exec }\nimport py.helper\nimport std.iter\nlet selected = iter.range(helper.start, helper.stop, helper.step)\nvar total = 0\nprint len(selected)\nprint selected[0]\nprint selected[1]\nfor item in iter.range(helper.start, helper.stop) {\n    total = total + item\n}\nprint total\nprint assert(helper.ready, helper.message)\n",
    );
    let expected = b"2\n1\n3\n6\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_builtin_arguments_reject_wrong_types_and_failed_assertions() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "start = 'one'\nstop = 4\nstep = 0\nready = False\nmessage = 'custom failure'\n",
    );
    for (name, action, message) in [
        ("range-type", "print iter.range(helper.start, helper.stop)", None),
        ("range-step", "print iter.range(1, helper.stop, helper.step)", Some("range step must not be zero")),
        ("assert-type", "print assert(helper.start, helper.message)", None),
        ("assert-false", "print assert(helper.ready, helper.message)", Some("custom failure")),
    ] {
        let script = s.write(
            &format!("dynamic-builtin-{name}.gak"),
            &format!("requires {{ python.exec }}\nimport py.helper\nimport std.iter\n{action}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            if let Some(message) = message {
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains(message),
                    "{name}/{engine}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        if let Some(message) = message {
            assert!(
                String::from_utf8_lossy(&native.stderr).contains(message),
                "{name}/native: {}",
                String::from_utf8_lossy(&native.stderr)
            );
        }
    }
}

#[test]
fn native_python_integer_conversions_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "positive = 7\nnegative = -1\nbig = 9223372036854775808\nmaximum = 18446744073709551615\n",
    );
    let script = s.write(
        "dynamic-conversions.gaks",
        "requires { python.exec }\nimport py.helper\nprint i64(helper.positive)\nprint u64(helper.positive)\nprint u64(helper.big)\nprint u64(helper.maximum)\nprint i64(helper.negative)\n",
    );
    let expected = b"7\n7\n9223372036854775808\n18446744073709551615\n-1\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_integer_conversion_errors_match_interpreters() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "negative = -1\nbig = 9223372036854775808\ntext = 'seven'\n",
    );
    for (name, expression, message) in [
        ("signed-range", "i64(helper.big)", "i64 conversion out of range"),
        ("unsigned-range", "u64(helper.negative)", "u64 conversion out of range"),
        ("signed-type", "i64(helper.text)", "i64 expects i64 or u64"),
        ("unsigned-type", "u64(helper.text)", "u64 expects i64 or u64"),
    ] {
        let script = s.write(
            &format!("dynamic-conversion-{name}.gaks"),
            &format!("requires {{ python.exec }}\nimport py.helper\nprint {expression}\n"),
        );
        for engine in ["ast", "vm"] {
            let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-python", python_command()])
                .output()
                .unwrap();
            assert!(!output.status.success(), "{name}/{engine}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(message),
                "{name}/{engine}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(message),
            "{name}/native: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_python_calls_are_typed_stateful_and_permission_gated() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "count = 0\ndef bump(value):\n    global count\n    count += 1\n    return value + count\ndef upper(value):\n    return value.upper()\ndef even(value):\n    return value % 2 == 0\ndef small():\n    return 7\ndef flip(value):\n    return value[::-1]\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nfrom py.helper import bump as next\nfrom std.bytes import from_hex, to_hex\nfn call(value: i64) -> i64 = next(value)\nlet first: i64 = call(40)\nlet second: i64 = helper.bump(40)\nlet text: str = helper.upper(\"galeikan\")\nlet flag: bool = helper.even(42)\nlet count: i64 = helper.small()\nlet raw: bytes = helper.flip(from_hex(\"41 42\"))\nprint first\nprint second\nprint text\nprint flag\nprint count\nprint to_hex(raw)\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-python"));
    let native = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"41\n42\nGALEIKAN\ntrue\n7\n4241\n");
}

#[test]
fn python_workers_keep_low_level_output_out_of_protocol() {
    if !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "import os, subprocess, sys\ndef answer():\n    os.write(1, b'direct-output\\n')\n    subprocess.run([sys.executable, '-c', \"import os; os.write(1, b'child-output\\\\n')\"], check=True)\n    return 42\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nlet value: i64 = helper.answer()\nprint value\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"42\n", "{engine}");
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
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, b"42\n");
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable)
            .args(["--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, b"42\n");
        assert!(String::from_utf8_lossy(&native.stderr).contains("direct-output"));
        assert!(String::from_utf8_lossy(&native.stderr).contains("child-output"));
    }
}

#[test]
fn native_python_package_relative_imports_match_vm() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "pkg/__init__.py",
        "bonus = 1\ndef value():\n    return bonus\n",
    );
    s.write(
        "pkg/helper.py",
        "def double(value):\n    return value * 2\n",
    );
    s.write("pkg/sub/__init__.py", "");
    s.write("pkg/sub/consumer.py", "from ..helper import double\nfrom .. import bonus\ndef answer(value):\n    return double(value) + bonus\n");
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.pkg\nimport py.pkg.sub.consumer\nlet base: i64 = pkg.value()\nlet answer: i64 = consumer.answer(21)\nprint base\nprint answer\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(vm.stdout, b"1\n43\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn python_top_level_modules_have_distinct_registered_identities() {
    if !python_available() { return; }
    let s = Sandbox::new();
    for (name, value) in [("alpha", 41), ("beta", 42)] {
        s.write(
            &format!("{name}.py"),
            &format!("from __future__ import annotations\nfrom dataclasses import dataclass\n@dataclass\nclass Record:\n    value: int\ndef identity():\n    return __name__\ndef number():\n    return Record({value}).value\n"),
        );
    }
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.alpha\nimport py.beta\nlet first: str = alpha.identity()\nlet second: str = beta.identity()\nlet left: i64 = alpha.number()\nlet right: i64 = beta.number()\nprint first == second\nprint left\nprint right\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"false\n41\n42\n", "{engine}");
    }
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let output = Command::new(executable)
            .args(["--allow-python", python_command()]).output().unwrap();
        assert!(output.status.success(), "native: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"false\n41\n42\n");
    }
}

#[test]
fn standalone_calls_execute_across_ast_vm_bundle_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.gak",
        "fn emit(value: i64) -> i64 {\n    print value\n    return value + 1\n}\n",
    );
    let script = s.write(
        "standalone-calls.gak",
        "from helper import emit as send\nsend(1)\nfor value in [2, 3] {\n    send(value)\n}\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"1\n2\n3\n");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let artifact = PathBuf::from(String::from_utf8(bundle.stdout).unwrap().trim());
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(artifact)
        .output()
        .unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(executed.stdout, b"1\n2\n3\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"1\n2\n3\n");

    let ignored = s.write(
        "ignored-result.gak",
        "from std.result import fail\nfn checked() -> Result<i64> = fail(\"failure\")\nchecked()\n",
    );
    for command in ["check", "compile"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg(command)
            .arg(&ignored)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("standalone call returns Result; handle the result explicitly"),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn standalone_python_calls_accept_none_across_engines_and_native() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "count = 0\ndef tick(value):\n    global count\n    count += value\ndef current():\n    return count\n",
    );
    let script = s.write(
        "python-invoke.gak",
        "requires { python.exec }\nimport py.helper\nfrom py.helper import tick as advance\nfn current() -> i64 = helper.current()\nhelper.tick(20)\nfor value in [1, 1] {\n    advance(value)\n}\nprint current()\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"22\n");
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let artifact = PathBuf::from(String::from_utf8(bundle.stdout).unwrap().trim());
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(artifact)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(executed.stdout, b"22\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, b"22\n");
}

#[test]
fn native_python_module_values_match_vm_and_remain_permission_gated() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    let helper = s.write(
        "helper.py",
        "threshold = 41\nlabel = 'Galeikan'\npayload = b'\\x00\\xff'\nnumbers = [3, -2, 9]\ndef bump():\n    global threshold\n    threshold += 1\n    return threshold\n",
    );
    let script = s.write(
        "values.gak",
        "requires { python.exec }\nfrom py.helper import threshold as initial\nimport py.helper as helper\nfrom std.bytes import to_hex\nfrom std.list import count\nlet before: i64 = initial\nlet label: str = helper.label\nlet payload: bytes = helper.payload\nlet numbers: List<i64> = helper.numbers\nlet bumped: i64 = helper.bump()\nfn latest() -> i64 = helper.threshold\nprint before\nprint label\nprint to_hex(payload)\nprint count(numbers)\nprint numbers[1]\nprint bumped\nprint latest()\n",
    );
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, b"41\nGaleikan\n00ff\n3\n-2\n42\n42\n");
        expected = Some(output.stdout);
    }
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let denied = Command::new(&executable).output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("--allow-python"));
    let native = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected.unwrap());

    let wrong_type = s.write(
        "wrong-value.gak",
        "requires { python.exec }\nimport py.helper\nlet threshold: bool = helper.threshold\nprint threshold\n",
    );
    let wrong_build = s.compile(&wrong_type);
    assert!(
        wrong_build.status.success(),
        "{}",
        String::from_utf8_lossy(&wrong_build.stderr)
    );
    let wrong_executable = PathBuf::from(String::from_utf8(wrong_build.stdout).unwrap().trim());
    let wrong = Command::new(wrong_executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr)
        .contains("does not match the declared Galeikan type"));

    fs::write(&helper, "threshold = 99\n").unwrap();
    let changed = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("changed after compilation"));
}

#[test]
fn native_python_module_hash_and_result_types_are_checked() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    let helper = s.write("helper.py", "def number():\n    return 7\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nlet value: i64 = helper.number()\nprint value\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    fs::write(&helper, "def number():\n    return 8\n").unwrap();
    let changed = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("changed after compilation"));
    let wrong = s.write("wrong.gak", "requires { python.exec }\nimport py.helper\nlet value: bool = helper.number()\nprint value\n");
    let built = s.compile(&wrong);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let result = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr)
        .contains("does not match the declared Galeikan type"));
}

#[test]
fn native_python_values_in_typed_arithmetic_match_ast_and_vm() {
    if !gcc_available() || !python_available() { return; }
    let s = Sandbox::new();
    s.write("helper.py", "threshold = 41\ndef bump():\n    global threshold\n    threshold += 1\n    return threshold\n");
    let script = s.write("arithmetic.gak", "requires { python.exec }\nfrom py.helper import threshold as baseline, bump\nlet x: i64 = baseline + 2\nlet y: i64 = bump() + 2\nlet z: i64 = 1 + baseline\nprint x\nprint y\nprint z\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let mut outputs = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        outputs.push(output.stdout);
    }
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(outputs[0], b"43\n44\n43\n");
    assert_eq!(outputs[0], outputs[1]);
    assert_eq!(outputs[0], native.stdout);
}

#[test]
fn native_python_rechecks_cached_module_after_file_changes() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    let helper = s.write(
        "helper.py",
        "def number():\n    return 7\n\ndef mutate():\n    with open(__file__, 'ab') as handle:\n        handle.write(b'# changed\\n')\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nfrom std.result import is_error\nfn checked() -> Result<i64> {\n    let value: i64 = helper.number()\n    return value\n}\nlet first: i64 = helper.number()\nprint first\nhelper.mutate()\nprint is_error(checked())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let original = fs::read(&helper).unwrap();
    for engine in ["ast", "vm", "native"] {
        fs::write(&helper, &original).unwrap();
        let result = if engine == "native" {
            Command::new(&executable)
                .args(["--allow-python", python_command()]).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run").arg(&script).args(["--engine", engine, "--allow-python", python_command()])
                .output().unwrap()
        };
        assert!(result.status.success(), "{engine}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(result.stdout, b"7\ntrue\n", "{engine}");
    }
}

#[test]
fn native_python_modules_follow_relocated_executable_and_remain_hash_checked() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    let original_helper = s.write(
        "sub/helper.py",
        "def double(value):\n    return value * 2\n",
    );
    s.write(
        "sub/adapter.gak",
        "requires { python.exec }\nimport py.helper\nfn double(value: i64) -> i64 = helper.double(value)\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport sub.adapter as adapter\nprint adapter.double(21)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let relocated = s.0.join("relocated Ω");
    fs::create_dir_all(relocated.join("sub")).unwrap();
    let moved_executable = relocated.join(executable.file_name().unwrap());
    fs::copy(&executable, &moved_executable).unwrap();
    let moved_helper = relocated.join("sub/helper.py");
    fs::copy(&original_helper, &moved_helper).unwrap();
    fs::write(&original_helper, "def double(value):\n    return 999\n").unwrap();
    let valid = Command::new(&moved_executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert_eq!(valid.stdout, b"42\n");
    fs::write(&moved_helper, "def double(value):\n    return 999\n").unwrap();
    let changed = Command::new(&moved_executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("changed after compilation"));
}

#[test]
fn native_python_errors_can_be_captured_as_results() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def crash():\n    raise ValueError('sample failed')\n",
    );
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nfrom std.result import is_error, message\nfn checked() -> Result<i64> {\n    let value: i64 = helper.crash()\n    return value\n}\nprint is_error(checked())\nprint message(checked())\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let result = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let output = String::from_utf8(result.stdout).unwrap();
    assert!(output.starts_with("true\n"), "{output}");
    assert!(
        output.contains("Python call failed: ValueError: sample failed"),
        "{output}"
    );
}

#[test]
fn python_system_exit_does_not_kill_bridge_across_engines() {
    if !gcc_available() || !python_available() { return; }
    let s = Sandbox::new();
    s.write("helper.py", "counter = 0\ndef stop():\n    raise SystemExit(7)\ndef ping():\n    global counter\n    counter += 1\n    return counter\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nfrom std.result import is_error, message\nfn stopped() -> Result<i64> {\n    let value: i64 = helper.stop()\n    return value\n}\nfn ping() -> i64 = helper.ping()\nprint ping()\nprint is_error(stopped())\nprint message(stopped())\nprint ping()\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for engine in ["ast", "vm", "native"] {
        let output = if engine == "native" {
            Command::new(&executable).args(["--allow-python", python_command()]).output().unwrap()
        } else {
            Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run").arg(&script).args(["--engine", engine, "--allow-python", python_command()])
                .output().unwrap()
        };
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.starts_with("1\ntrue\n"), "{engine}: {text}");
        assert!(text.contains("Python call failed: SystemExit: 7"), "{engine}: {text}");
        assert!(text.ends_with("\n2\n"), "{engine}: {text}");
    }
}

#[test]
fn native_python_import_requires_declared_effect() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def value():\n    return 7\n");
    let script = s.write(
        "main.gak",
        "import py.helper\nlet value: i64 = helper.value()\nprint value\n",
    );
    let built = s.compile(&script);
    assert!(!built.status.success());
    assert!(String::from_utf8_lossy(&built.stderr).contains("python.exec was not declared"));
}

#[test]
fn native_local_module_can_call_python_module() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def double(value):\n    return value * 2\n");
    s.write("adapter.gaks", "requires { python.exec }\nimport py.helper\nfn double(value: i64) -> i64 = helper.double(value)\n");
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport adapter\nprint adapter.double(21)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let result = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"42\n");
}

#[test]
fn native_python_call_times_out_without_hanging() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "import time\ndef slow():\n    time.sleep(30)\n    return 1\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nlet value: i64 = helper.slow()\nprint value\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let started = Instant::now();
    let result = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("timed out"));
}

#[test]
fn native_python_unsigned_values_keep_their_type_across_engines() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def echo(value):\n    return value\ndef small():\n    return 7\ndef large():\n    return 2**63\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nfrom std.result import is_error\nfn wrong_i() -> Result<i64> {\n    let value: i64 = helper.echo(7u64)\n    return value\n}\nfn wrong_u() -> Result<u64> {\n    let value: u64 = helper.small()\n    return value\n}\nlet echoed: u64 = helper.echo(7u64)\nlet large: u64 = helper.large()\nprint echoed == 7u64\nprint large == 9223372036854775808u64\nprint is_error(wrong_i())\nprint is_error(wrong_u())\n");
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"true\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine, "--allow-python", python_command()])
            .output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .args(["--allow-python", python_command()]).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()]).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_python_homogeneous_lists_roundtrip_like_vm() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def numbers(values):\n    return [value + 1 for value in values]\ndef unsigned(values):\n    return values[::-1]\ndef flags(values):\n    return [not value for value in values]\ndef words(values):\n    return [value.upper() for value in values]\ndef chunks(values):\n    return [value[::-1] for value in values]\ndef empty(values):\n    return values\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nfrom std.bytes import from_hex, to_hex\nfrom std.list import count\nlet empty_input: List<i64> = []\nlet ints: List<i64> = helper.numbers([1, -2, 3])\nlet uints: List<u64> = helper.unsigned([1u64, 18446744073709551615u64])\nlet bools: List<bool> = helper.flags([true, false])\nlet words: List<str> = helper.words([\"a\", \"weiß\"])\nlet chunks: List<bytes> = helper.chunks([from_hex(\"00 ff\"), from_hex(\"41 42\")])\nlet empty_result: List<i64> = helper.empty(empty_input)\nlet empty_literal: List<i64> = helper.empty([])\nprint ints\nprint uints\nprint bools\nprint words\nprint to_hex(chunks[0])\nprint to_hex(chunks[1])\nprint count(empty_result)\nprint count(empty_literal)\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args([
            "run",
            script.to_str().unwrap(),
            "--engine",
            "vm",
            "--allow-python",
            python_command(),
        ])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.ends_with(b"ff00\n4241\n0\n0\n"));
}

#[test]
fn python_bytes_like_results_match_ast_vm_and_native() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.py",
        "def mutable():\n    return bytearray(b'GAK')\ndef view():\n    return memoryview(b'\\x00\\xff')\ndef mixed():\n    return [b'A', bytearray(b'B'), memoryview(b'C')]\n",
    );
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nfrom std.bytes import to_hex\nlet first: bytes = helper.mutable()\nlet second: bytes = helper.view()\nlet chunks: List<bytes> = helper.mixed()\nprint to_hex(first)\nprint to_hex(second)\nprint to_hex(chunks[0])\nprint to_hex(chunks[1])\nprint to_hex(chunks[2])\n",
    );
    let expected = b"47414b\n00ff\n41\n42\n43\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .args([
                "run",
                script.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-python",
                python_command(),
            ])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}: {}", engine, String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn python_bytes_like_results_enforce_worker_limit() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def large():\n    return memoryview(b'X' * 500001)\n");
    let script = s.write(
        "main.gak",
        "requires { python.exec }\nimport py.helper\nlet payload: bytes = helper.large()\nprint payload\n",
    );
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .args([
                "run",
                script.to_str().unwrap(),
                "--engine",
                engine,
                "--allow-python",
                python_command(),
            ])
            .output()
            .unwrap();
        assert!(!output.status.success(), "{engine}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("Python bytes result exceeds 500000 bytes"), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("Python bytes result exceeds 500000 bytes"), "{}", String::from_utf8_lossy(&native.stderr));
}

#[test]
fn native_python_list_result_rejects_mixed_types() {
    if !gcc_available() || !python_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.py", "def mixed():\n    return [1, 'wrong']\n");
    let script = s.write("main.gak", "requires { python.exec }\nimport py.helper\nlet values: List<i64> = helper.mixed()\nprint values\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .args(["--allow-python", python_command()])
        .output()
        .unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr)
        .contains("does not match the declared Galeikan type"));
}

#[test]
fn native_executables_have_platform_hardening_signals() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write("hardened.gak", "print 42\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let signals = if cfg!(windows) {
        [
            "pe.dynamic_base",
            "pe.nx_compat",
            "pe.high_entropy_va",
            "pe.section_wx",
        ]
    } else {
        [
            "elf.et_dyn",
            "elf.gnu_stack_nx",
            "elf.relro_now",
            "elf.load_rwx",
        ]
    };
    let mut source = String::from("requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, signal\nfrom std.cli import arg\nlet report = probe(analyze(arg(0), 67108864))\n");
    for name in signals {
        source.push_str(&format!("print signal(report, \"{name}\")\n"));
    }
    let verifier = s.write("verify.gak", &source);
    let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(verifier)
        .arg("--allow-read")
        .arg(&s.0)
        .arg("--")
        .arg(&executable)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"present\npresent\npresent\nabsent\n");
}

#[cfg(target_os = "linux")]
#[test]
fn native_stack_guard_rejects_corrupted_generated_frame() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write("guarded.gak", "print 42\n");
    let built = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .arg("--emit-asm")
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let normal = Command::new(&executable).output().unwrap();
    assert!(normal.status.success());
    assert_eq!(normal.stdout, b"42\n");

    let assembly = fs::read_to_string(script.with_extension("gak.linux64.S")).unwrap();
    let check = "    call gak_native_stack_guard\n    cmp QWORD PTR [rbp-8], rax\n    jne gak_native_stack_fail\n    xor eax, eax";
    assert_eq!(assembly.matches(check).count(), 1);
    let tampered = assembly.replacen(
        check,
        &format!("    xor QWORD PTR [rbp-8], 1\n{check}"),
        1,
    );
    let tampered_assembly = s.write("tampered.S", &tampered);
    let tampered_executable = s.0.join("tampered.native");
    let runtime = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/native_call.c");
    let linked = Command::new("gcc")
        .args(["-fstack-protector-strong", "-pie", "-Wl,-z,noexecstack"])
        .arg("-x")
        .arg("assembler")
        .arg(&tampered_assembly)
        .arg("-x")
        .arg("c")
        .arg("-std=c11")
        .arg(runtime)
        .arg("-o")
        .arg(&tampered_executable)
        .output()
        .unwrap();
    assert!(
        linked.status.success(),
        "{}",
        String::from_utf8_lossy(&linked.stderr)
    );
    let failed = Command::new(tampered_executable).output().unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr)
        .contains("native stack integrity check failed"));
}

#[test]
fn scalar_list_membership_matches_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "list-membership.gak",
        "from std.list import contains, index_of\nfrom std.bytes import from_hex\nlet empty: List<u64> = []\nprint contains([1, 2, 3], 2)\nprint not contains([1, 2, 3], 4)\nprint contains([1u64, 18446744073709551615u64], 18446744073709551615u64)\nprint contains([true, false], false)\nprint contains([\"alpha\", \"研究\"], \"研究\")\nprint contains([from_hex(\"00\"), from_hex(\"ff\")], from_hex(\"ff\"))\nprint not contains(empty, 1u64)\nprint not contains([], 1)\nprint index_of([9, 8, 9], 9) == 0\nprint index_of([9, 8], 7) == -1\nprint index_of([\"alpha\", \"研究\"], \"研究\") == 1\nprint index_of([from_hex(\"00\"), from_hex(\"ff\")], from_hex(\"ff\")) == 1\nprint index_of(empty, 1u64) == -1\nprint index_of([], 1) == -1\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let bad = s.write("list-membership-bad.gak", "from std.list import contains\nprint contains([1], \"1\")\n");
    let check = Command::new(galeikan).arg("check").arg(&bad).output().unwrap();
    assert!(!check.status.success());
    let bad_index = s.write("list-index-bad.gak", "from std.list import index_of\nprint index_of([1], \"1\")\n");
    let check = Command::new(galeikan).arg("check").arg(&bad_index).output().unwrap();
    assert!(!check.status.success());
    let expected = b"true\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_empty_lists_keep_their_declared_element_type() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "empty-lists.gak",
        "from std.list import count\nfn empty_numbers() -> List<i64> = []\nlet from_function = empty_numbers()\nlet from_if = if true { [] } else { [5] }\nlet from_match = match 1 { 1 => [], _ => [8] }\nprint count(from_function)\nprint count(from_if)\nprint count(from_match)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"0\n0\n0\n");
}

#[test]
fn native_lists_match_vm_for_indexing_iteration_and_immutable_updates() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "lists.gak",
        "from std.list import append, concat, count\nstruct Marker { label: str, offset: i64 }\nfn total(items: List<i64>) -> i64 {\n    var sum: i64 = 0\n    for item in items {\n        sum = sum + item\n    }\n    return sum\n}\nlet empty: List<i64> = []\nlet values = concat([1, 2], append(empty, 3))\nvar stored: List<i64> = [9]\nlet original = stored\nlet words: List<str> = [\"weiß\", \"研究🔍\"]\nlet markers: List<Marker> = [Marker(\"MZ\", 0), Marker(\"ELF\", 4)]\nstored = append(stored, 10)\nprint total(values)\nprint values[2]\nprint count(values)\nprint count(original)\nprint stored[1]\nfor word in words {\n    print word\n}\nprint markers[1].label\nfor marker in markers {\n    print marker.offset\n}\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        native.stdout,
        "6\n3\n3\n1\n10\nweiß\n研究🔍\nELF\n0\n4\n".as_bytes()
    );
    for (name, index) in [("negative", -1), ("past-end", 1)] {
        let invalid = s.write(
            &format!("list-{name}.gak"),
            &format!("let items: List<i64> = [7]\nprint items[{index}]\n"),
        );
        let compiled = s.compile(&invalid);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains("list index out of range"));
    }
}

#[test]
fn native_string_equality_compares_contents_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "strings.gak",
        "let first: str = \"Galeikan\"\nlet second: str = \"Galeikan\"\nlet other: str = \"GaleikanScript\"\nprint first == second\nprint first != second\nprint first == other\nprint first != other\nprint \"weiß\" == \"weiß\"\nprint if first == second { 42 } else { 0 }\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"true\nfalse\nfalse\ntrue\ntrue\n42\n");
}

#[test]
fn native_strings_preserve_embedded_nul_bytes_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "nul-strings.gak",
        "let first = \"A\0B\"\nlet second = \"A\0C\"\nprint 42\nprint first\nprint first == \"A\0B\"\nprint first == second\nprint first != second\nprint match first { \"A\0B\" => 7, _ => 0 }\nprint \"\"\nprint true\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"42\nA\0B\ntrue\nfalse\ntrue\n7\n\ntrue\n");
}

#[test]
fn native_results_match_vm_for_construction_recovery_and_propagation() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "results.gak",
        "from std.result import ok, fail, is_ok, is_error, message, recover\nfn gate(n: i64) -> Result<i64> = if n < 0 { fail(\"negative\") } else { ok(n) }\nfn bump(n: i64) -> Result<i64> {\n    let checked: i64 = gate(n)?\n    return checked + 1\n}\nfn forward(value: Result<i64>) -> Result<i64> = value\nlet good: Result<i64> = forward(gate(4))\nlet bad: Result<i64> = gate(-1)\nprint is_ok(good)\nprint is_error(bad)\nprint message(bad)\nprint recover(bad, 7)\nprint recover(good, 7)\nprint bump(4)?\nprint message(bump(-1))\nprint ok(\"A\0B\")\nprint fail(\"oops\")\nprint ok(true)\nprint ok(18446744073709551615u64)\nprint recover(fail(\"x\"), \"fallback\")\nprint true\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native
        .stdout
        .starts_with(b"true\ntrue\nnegative\n7\n4\n5\n"));
    assert!(native
        .stdout
        .ends_with(b"ok(A\0B)\nerror(oops)\nok(true)\nok(18446744073709551615)\nfallback\ntrue\n"));
}

#[test]
fn pe_tls_and_clr_signals_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x98 + 0xf0];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&15_u32.to_le_bytes());
    let tls = 0x98 + 112 + 9 * 8;
    let clr = 0x98 + 112 + 14 * 8;
    pe[tls..tls + 4].copy_from_slice(&0x1100_u32.to_le_bytes());
    pe[tls + 4..tls + 8].copy_from_slice(&24_u32.to_le_bytes());
    pe[clr..clr + 4].copy_from_slice(&0x1200_u32.to_le_bytes());
    pe[clr + 4..clr + 8].copy_from_slice(&72_u32.to_le_bytes());
    let mut absent = pe.clone();
    absent[tls..tls + 8].fill(0);
    absent[clr..clr + 8].fill(0);
    let mut incomplete = pe.clone();
    incomplete[tls + 4..tls + 8].fill(0);
    incomplete[clr..clr + 4].fill(0);
    let to_hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let hex = to_hex(&pe);
    let absent_hex = to_hex(&absent);
    let incomplete_hex = to_hex(&incomplete);
    let script = s.write(
        "pe-directories.gak",
        &format!("from std.binary import from_hex, snapshot\nfrom std.formats import probe, signal\nfrom std.audit import signal as audit_signal\nlet report = probe(snapshot(from_hex(\"{hex}\")))\nlet absent = probe(snapshot(from_hex(\"{absent_hex}\")))\nlet incomplete = probe(snapshot(from_hex(\"{incomplete_hex}\")))\nprint signal(report, \"pe.tls_directory\")\nprint signal(report, \"pe.clr_directory\")\nprint signal(absent, \"pe.tls_directory\")\nprint signal(absent, \"pe.clr_directory\")\nprint signal(incomplete, \"pe.tls_directory\")\nprint signal(incomplete, \"pe.clr_directory\")\nimpact audit_signal(report, \"pe.tls_directory\", \"present\", \"tls\")\n"),
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output
            .stdout
            .starts_with(b"present\npresent\nabsent\nabsent\nunknown\nunknown\n"));
        if let Some(reference) = &expected {
            assert_eq!(&output.stdout, reference);
        } else {
            expected = Some(output.stdout);
        }
    }
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected.unwrap());
    }
}

#[test]
fn pe_resource_directory_view_matches_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&3_u32.to_le_bytes());
    let directory = 0x98 + 112 + 2 * 8;
    pe[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
    pe[directory + 4..directory + 8].copy_from_slice(&0x100_u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    pe[section..section + 6].copy_from_slice(b".rsrc\0");
    pe[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    let root = &mut pe[0x2c0..0x3c0];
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
    pe[0x280..0x284].copy_from_slice(b"GAK!");
    let mut absent = pe.clone();
    absent[directory..directory + 8].fill(0);
    let mut incomplete = pe.clone();
    incomplete[directory + 4..directory + 8].fill(0);
    let mut malformed = pe.clone();
    malformed[0x2c0 + 0x54..0x2c0 + 0x58]
        .copy_from_slice(&0x8000_0060_u32.to_le_bytes());
    let hex = pe.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let absent_hex = absent
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let incomplete_hex = incomplete
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let malformed_hex = malformed
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let script = s.write(
        "pe-resources.gak",
        &format!("from std.binary import from_hex, snapshot, size, sha256\nfrom std.formats import probe, signal, resource_directory_view, resource_count, resource_index, resource_type, resource_name, resource_language, resource_rva, resource_size, resource_codepage, resource_data\nfrom std.result import is_error\nfn resource(report: Format) -> Result<Source> = resource_directory_view(report)\nfn missing(report: Format) -> Result<Source> = resource_data(report, 2)\nfn lookup(report: Format, language: str) -> Result<i64> = resource_index(report, \"#10\", \"Résumé🔒\", language)\nfn scan(report: Format) -> Result<i64> = resource_count(report)\nlet report = probe(snapshot(from_hex(\"{hex}\")))\nlet absent = probe(snapshot(from_hex(\"{absent_hex}\")))\nlet incomplete = probe(snapshot(from_hex(\"{incomplete_hex}\")))\nlet malformed = probe(snapshot(from_hex(\"{malformed_hex}\")))\nlet data = resource_directory_view(report)\nprint signal(report, \"pe.resource_directory\")\nprint size(data)\nprint resource_count(report)\nprint resource_index(report, \"#10\", \"Résumé🔒\", \"#1033\")\nprint is_error(lookup(report, \"#1031\"))\nprint resource_type(report, 0)\nprint resource_name(report, 0)\nprint resource_language(report, 0)\nprint resource_rva(report, 0)\nprint resource_size(report, 0)\nprint resource_codepage(report, 0)\nprint sha256(resource_data(report, 0))\nprint is_error(missing(report))\nprint resource_count(absent)\nprint signal(absent, \"pe.resource_directory\")\nprint is_error(resource(absent))\nprint signal(incomplete, \"pe.resource_directory\")\nprint is_error(resource(incomplete))\nprint is_error(scan(malformed))\n"),
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.starts_with(
            b"present\n256\n1\n0\ntrue\n#10\nR\xc3\xa9sum\xc3\xa9\xf0\x9f\x94\x92\n#1033\n4224\n4\n1200\n"
        ));
        assert!(output.stdout.ends_with(b"true\n0\nabsent\ntrue\nunknown\ntrue\ntrue\n"));
        if let Some(reference) = &expected {
            assert_eq!(&output.stdout, reference);
        } else {
            expected = Some(output.stdout);
        }
    }
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected.unwrap());
    }
}

#[test]
fn pe_tls_callbacks_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    let base = 0x140000000_u64;
    pe[0x98 + 24..0x98 + 32].copy_from_slice(&base.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&10_u32.to_le_bytes());
    let directory = 0x98 + 112 + 9 * 8;
    pe[directory..directory + 4].copy_from_slice(&0x1040_u32.to_le_bytes());
    pe[directory + 4..directory + 8].copy_from_slice(&40_u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    pe[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x240 + 24..0x240 + 32].copy_from_slice(&(base + 0x1080).to_le_bytes());
    pe[0x280..0x288].copy_from_slice(&(base + 0x1100).to_le_bytes());
    pe[0x288..0x290].copy_from_slice(&(base + 0x1200).to_le_bytes());
    let hex = pe
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let script = s.write(
        "tls-callbacks.gaks",
        &format!("from std.binary import from_hex, snapshot\nfrom std.formats import probe, tls_callback_count, tls_callback_address_u64\nfrom std.result import is_error\nfn missing(report: Format) -> Result<u64> = tls_callback_address_u64(report, 2)\nlet report = probe(snapshot(from_hex(\"{hex}\")))\nprint tls_callback_count(report)\nprint tls_callback_address_u64(report, 0)\nprint tls_callback_address_u64(report, 1)\nprint is_error(missing(report))\n"),
    );
    let expected = format!("2\n{}\n{}\ntrue\n", base + 0x1100, base + 0x1200);
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected.as_bytes());
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn pe_clr_header_fields_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&15_u32.to_le_bytes());
    let directory = 0x98 + 112 + 14 * 8;
    pe[directory..directory + 4].copy_from_slice(&0x1100_u32.to_le_bytes());
    pe[directory + 4..directory + 8].copy_from_slice(&72_u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    pe[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    let header = 0x300;
    pe[header..header + 4].copy_from_slice(&72_u32.to_le_bytes());
    pe[header + 4..header + 6].copy_from_slice(&2_u16.to_le_bytes());
    pe[header + 6..header + 8].copy_from_slice(&5_u16.to_le_bytes());
    pe[header + 8..header + 12].copy_from_slice(&0x1180_u32.to_le_bytes());
    pe[header + 12..header + 16].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[header + 16..header + 20].copy_from_slice(&9_u32.to_le_bytes());
    pe[header + 20..header + 24].copy_from_slice(&0x06000001_u32.to_le_bytes());
    let mut short = pe.clone();
    short[directory + 4..directory + 8].copy_from_slice(&71_u32.to_le_bytes());
    let to_hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let script = s.write(
        "clr-header.gak",
        &format!("from std.binary import from_hex, snapshot\nfrom std.formats import probe, clr_runtime_major, clr_runtime_minor, clr_metadata_rva, clr_metadata_size, clr_flags, clr_entry_point\nfrom std.result import is_error\nfn invalid(report: Format) -> Result<u64> = clr_flags(report)\nlet report = probe(snapshot(from_hex(\"{}\")))\nlet short = probe(snapshot(from_hex(\"{}\")))\nprint clr_runtime_major(report)\nprint clr_runtime_minor(report)\nprint clr_metadata_rva(report)\nprint clr_metadata_size(report)\nprint clr_flags(report)\nprint clr_entry_point(report)\nprint is_error(invalid(short))\n", to_hex(&pe), to_hex(&short)),
    );
    let expected = b"2\n5\n4480\n128\n9\n100663297\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn pe_clr_metadata_streams_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&15_u32.to_le_bytes());
    let directory = 0x98 + 112 + 14 * 8;
    pe[directory..directory + 4].copy_from_slice(&0x10c0_u32.to_le_bytes());
    pe[directory + 4..directory + 8].copy_from_slice(&72_u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    pe[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x2c0..0x2c4].copy_from_slice(&72_u32.to_le_bytes());
    pe[0x2c8..0x2cc].copy_from_slice(&0x1100_u32.to_le_bytes());
    pe[0x2cc..0x2d0].copy_from_slice(&0x100_u32.to_le_bytes());
    pe[0x300..0x304].copy_from_slice(b"BSJB");
    pe[0x30c..0x310].copy_from_slice(&12_u32.to_le_bytes());
    pe[0x310..0x31b].copy_from_slice(b"v4.0.30319\0");
    pe[0x31e..0x320].copy_from_slice(&2_u16.to_le_bytes());
    pe[0x320..0x324].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x324..0x328].copy_from_slice(&36_u32.to_le_bytes());
    pe[0x328..0x32c].copy_from_slice(b"#~\0\0");
    pe[0x32c..0x330].copy_from_slice(&0xc0_u32.to_le_bytes());
    pe[0x330..0x334].copy_from_slice(&8_u32.to_le_bytes());
    pe[0x334..0x340].copy_from_slice(b"#Strings\0\0\0\0");
    pe[0x380..0x384].copy_from_slice(&[0, 2, 0, 1]);
    pe[0x388..0x390].copy_from_slice(&0x1_0000_0044_u64.to_le_bytes());
    pe[0x398..0x39c].copy_from_slice(&7_u32.to_le_bytes());
    pe[0x39c..0x3a0].copy_from_slice(&11_u32.to_le_bytes());
    pe[0x3a0..0x3a4].copy_from_slice(&1_u32.to_le_bytes());
    pe[0x3c0..0x3c5].copy_from_slice(b"\0Foo\0");
    let mut malformed = pe.clone();
    malformed[0x32c..0x330].copy_from_slice(&0xff_u32.to_le_bytes());
    let mut duplicate = pe.clone();
    duplicate[0x334..0x340].fill(0);
    duplicate[0x334..0x336].copy_from_slice(b"#~");
    let mut invalid_utf8 = pe.clone();
    invalid_utf8[0x3c1] = 0xff;
    let mut with_blob = pe.clone();
    with_blob.resize(0x500, 0);
    with_blob[section + 8..section + 12].copy_from_slice(&0x300_u32.to_le_bytes());
    with_blob[section + 16..section + 20].copy_from_slice(&0x300_u32.to_le_bytes());
    with_blob[0x2cc..0x2d0].copy_from_slice(&0x200_u32.to_le_bytes());
    with_blob[0x31e..0x320].copy_from_slice(&3_u16.to_le_bytes());
    with_blob[0x340..0x344].copy_from_slice(&0xd0_u32.to_le_bytes());
    with_blob[0x344..0x348].copy_from_slice(&0x90_u32.to_le_bytes());
    with_blob[0x348..0x350].copy_from_slice(b"#Blob\0\0\0");
    with_blob[0x3d1..0x3d5].copy_from_slice(&[3, 0xaa, 0xbb, 0xcc]);
    with_blob[0x3d5..0x3d7].copy_from_slice(&[0x80, 0x80]);
    with_blob[0x3d7..0x457].fill(0x7a);
    with_blob[0x45f] = 0x80;
    let mut invalid_blob = with_blob.clone();
    invalid_blob[0x3d5] = 0xe0;
    let mut noncanonical_blob = with_blob.clone();
    noncanonical_blob[0x3d6] = 1;
    let mut with_guid = pe.clone();
    with_guid[0x31e..0x320].copy_from_slice(&3_u16.to_le_bytes());
    with_guid[0x340..0x344].copy_from_slice(&0xd0_u32.to_le_bytes());
    with_guid[0x344..0x348].copy_from_slice(&16_u32.to_le_bytes());
    with_guid[0x348..0x350].copy_from_slice(b"#GUID\0\0\0");
    with_guid[0x3d0..0x3e0].copy_from_slice(&[
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88,
    ]);
    let mut malformed_guid = with_guid.clone();
    malformed_guid[0x344..0x348].copy_from_slice(&15_u32.to_le_bytes());
    let mut with_module = with_guid.clone();
    with_module[0x324..0x328].copy_from_slice(&40_u32.to_le_bytes());
    with_module[0x388..0x390].copy_from_slice(&1_u64.to_le_bytes());
    with_module[0x398..0x39c].copy_from_slice(&1_u32.to_le_bytes());
    with_module[0x39c..0x3a6].copy_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0]);
    let mut wide_module = with_module.clone();
    wide_module[0x324..0x328].copy_from_slice(&48_u32.to_le_bytes());
    wide_module[0x386] = 3;
    wide_module[0x39c..0x3ae]
        .copy_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mut malformed_module = with_module.clone();
    malformed_module[0x398..0x39c].copy_from_slice(&2_u32.to_le_bytes());
    let mut empty_module_name = with_module.clone();
    empty_module_name[0x39e..0x3a0].fill(0);
    let mut missing_module_mvid = with_module.clone();
    missing_module_mvid[0x3a0..0x3a2].copy_from_slice(&2_u16.to_le_bytes());
    let mut with_type = pe.clone();
    with_type[0x31e..0x320].copy_from_slice(&3_u16.to_le_bytes());
    with_type[0x324..0x328].copy_from_slice(&0x44_u32.to_le_bytes());
    with_type[0x32c..0x330].copy_from_slice(&0xd0_u32.to_le_bytes());
    with_type[0x340..0x344].copy_from_slice(&0xe0_u32.to_le_bytes());
    with_type[0x344..0x348].copy_from_slice(&16_u32.to_le_bytes());
    with_type[0x348..0x350].copy_from_slice(b"#GUID\0\0\0");
    with_type[0x380..0x3c4].fill(0);
    with_type[0x381] = 2;
    with_type[0x383] = 1;
    with_type[0x388..0x390].copy_from_slice(&7_u64.to_le_bytes());
    with_type[0x398..0x3a4]
        .copy_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
    with_type[0x3a4..0x3ae].copy_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0]);
    with_type[0x3ae..0x3b4].copy_from_slice(&[0, 0, 1, 0, 5, 0]);
    with_type[0x3b4..0x3c2]
        .copy_from_slice(&[0, 0, 0, 0, 1, 0, 5, 0, 0, 0, 1, 0, 1, 0]);
    with_type[0x3d0..0x3d8].copy_from_slice(b"\0Foo\0Ns\0");
    with_type[0x3e0..0x3f0].copy_from_slice(&with_guid[0x3d0..0x3e0]);
    let mut wide_type = with_type.clone();
    wide_type[0x324..0x328].copy_from_slice(&0x4c_u32.to_le_bytes());
    wide_type[0x386] = 1;
    wide_type[0x3a4..0x3cc].fill(0);
    wide_type[0x3a4..0x3b0]
        .copy_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0]);
    wide_type[0x3b0..0x3ba].copy_from_slice(&[0, 0, 1, 0, 0, 0, 5, 0, 0, 0]);
    wide_type[0x3ba..0x3cc]
        .copy_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
    let mut two_types = with_type.clone();
    two_types[0x324..0x328].copy_from_slice(&0x50_u32.to_le_bytes());
    two_types[0x32c..0x330].copy_from_slice(&0xe0_u32.to_le_bytes());
    two_types[0x330..0x334].copy_from_slice(&12_u32.to_le_bytes());
    two_types[0x340..0x344].copy_from_slice(&0xf0_u32.to_le_bytes());
    two_types[0x3a0..0x3a4].copy_from_slice(&2_u32.to_le_bytes());
    two_types[0x3c2..0x3d0]
        .copy_from_slice(&[0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 1, 0, 1, 0]);
    two_types[0x3e0..0x3ec].copy_from_slice(b"\0Foo\0Bar\0\0\0\0");
    two_types[0x3f0..0x400].copy_from_slice(&with_guid[0x3d0..0x3e0]);
    let mut truncated_type = with_type.clone();
    truncated_type[0x324..0x328].copy_from_slice(&0x40_u32.to_le_bytes());
    let mut missing_type_name = with_type.clone();
    missing_type_name[0x3b8..0x3ba].fill(0);
    let mut bad_type_namespace = with_type.clone();
    bad_type_namespace[0x3ba..0x3bc].copy_from_slice(&8_u16.to_le_bytes());
    let mut truncated_type_ref = with_type.clone();
    truncated_type_ref[0x324..0x328].copy_from_slice(&0x33_u32.to_le_bytes());
    let mut missing_type_ref_name = with_type.clone();
    missing_type_ref_name[0x3b0..0x3b2].fill(0);
    let mut bad_type_ref_namespace = with_type.clone();
    bad_type_ref_namespace[0x3b2..0x3b4].copy_from_slice(&8_u16.to_le_bytes());
    let mut with_methods = with_type.clone();
    with_methods.resize(0x500, 0);
    with_methods[section + 8..section + 12].copy_from_slice(&0x300_u32.to_le_bytes());
    with_methods[section + 16..section + 20].copy_from_slice(&0x300_u32.to_le_bytes());
    with_methods[0x2cc..0x2d0].copy_from_slice(&0x200_u32.to_le_bytes());
    with_methods[0x31e..0x320].copy_from_slice(&4_u16.to_le_bytes());
    with_methods[0x324..0x328].copy_from_slice(&0x70_u32.to_le_bytes());
    with_methods[0x32c..0x330].copy_from_slice(&0x100_u32.to_le_bytes());
    with_methods[0x330..0x334].copy_from_slice(&20_u32.to_le_bytes());
    with_methods[0x340..0x344].copy_from_slice(&0x120_u32.to_le_bytes());
    with_methods[0x350..0x354].copy_from_slice(&0x140_u32.to_le_bytes());
    with_methods[0x354..0x358].copy_from_slice(&16_u32.to_le_bytes());
    with_methods[0x358..0x360].copy_from_slice(b"#Blob\0\0\0");
    with_methods[0x380..0x3f0].fill(0);
    with_methods[0x380..0x384].copy_from_slice(&[0, 2, 0, 1]);
    with_methods[0x388..0x390].copy_from_slice(&0x57_u64.to_le_bytes());
    with_methods[0x398..0x3ac].copy_from_slice(&[
        1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0,
    ]);
    with_methods[0x3ac..0x3b6].copy_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 0, 0]);
    with_methods[0x3b6..0x3bc].copy_from_slice(&[0, 0, 1, 0, 9, 0]);
    with_methods[0x3bc..0x3ca].copy_from_slice(&[
        0, 0, 0, 0, 1, 0, 9, 0, 0, 0, 1, 0, 1, 0,
    ]);
    with_methods[0x3ca..0x3d0].copy_from_slice(&[0, 0, 1, 0, 0, 0]);
    with_methods[0x3d0..0x3de].copy_from_slice(&[
        0x34, 0x12, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0,
    ]);
    with_methods[0x3de..0x3ec].copy_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 1, 0,
    ]);
    with_methods[0x3d4..0x3d6].copy_from_slice(&8_u16.to_le_bytes());
    with_methods[0x3d6..0x3d8].copy_from_slice(&22_u16.to_le_bytes());
    with_methods[0x3da..0x3dc].copy_from_slice(&1_u16.to_le_bytes());
    with_methods[0x3e8..0x3ea].copy_from_slice(&5_u16.to_le_bytes());
    with_methods[0x400..0x411].copy_from_slice(b"\0Foo\0Run\0Ns\0Next\0");
    with_methods[0x420..0x430].copy_from_slice(&with_guid[0x3d0..0x3e0]);
    with_methods[0x440..0x44a].copy_from_slice(&[0, 3, 0, 0, 1, 4, 0, 1, 8, 8]);
    let mut with_il = with_methods.clone();
    with_il[0x3d0..0x3d4].copy_from_slice(&0x1260_u32.to_le_bytes());
    with_il[0x3de..0x3e2].copy_from_slice(&0x1280_u32.to_le_bytes());
    with_il[0x460..0x463].copy_from_slice(&[0x0a, 0x17, 0x2a]);
    with_il[0x480..0x48f].copy_from_slice(&[
        0x03, 0x30, 8, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0x16, 0x26, 0x2a,
    ]);
    let mut invalid_il_header = with_il.clone();
    invalid_il_header[0x460] = 0;
    let mut invalid_fat_header = with_il.clone();
    invalid_fat_header[0x481] = 0x20;
    let mut missing_il = with_il.clone();
    missing_il[0x3d0..0x3d4].fill(0);
    let mut native_method = with_il.clone();
    native_method[0x3d4..0x3d6].copy_from_slice(&1_u16.to_le_bytes());
    let mut truncated_il = with_il.clone();
    truncated_il[0x3d0..0x3d4].copy_from_slice(&0x12ff_u32.to_le_bytes());
    truncated_il[0x4ff] = 0xfe;
    let mut wide_method = with_methods.clone();
    wide_method[0x324..0x328].copy_from_slice(&0x80_u32.to_le_bytes());
    wide_method[0x386] = 4;
    wide_method[0x3ca..0x400].fill(0);
    wide_method[0x3ca..0x3d2].copy_from_slice(&[0, 0, 1, 0, 0, 0, 0, 0]);
    wide_method[0x3d2..0x3e2].copy_from_slice(&[
        0x34, 0x12, 0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 0, 0, 1, 0,
    ]);
    wide_method[0x3e2..0x3f2].copy_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 5, 0, 0, 0, 1, 0,
    ]);
    let mut pointer_methods = with_methods.clone();
    pointer_methods[0x324..0x328].copy_from_slice(&0x78_u32.to_le_bytes());
    pointer_methods[0x388..0x390].copy_from_slice(&0x77_u64.to_le_bytes());
    pointer_methods[0x398..0x3f8].fill(0);
    pointer_methods[0x398..0x3b0].copy_from_slice(&[
        1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0, 0,
    ]);
    pointer_methods[0x3b0..0x3d4].copy_from_slice(&with_methods[0x3ac..0x3d0]);
    pointer_methods[0x3d4..0x3d8].copy_from_slice(&[2, 0, 1, 0]);
    pointer_methods[0x3d8..0x3f4].copy_from_slice(&with_methods[0x3d0..0x3ec]);
    let mut invalid_pointer_method = pointer_methods.clone();
    invalid_pointer_method[0x3d4..0x3d6].copy_from_slice(&3_u16.to_le_bytes());
    let mut invalid_method_list = with_methods.clone();
    invalid_method_list[0x3c8..0x3ca].copy_from_slice(&2_u16.to_le_bytes());
    let mut two_owner_methods = with_methods.clone();
    two_owner_methods[0x324..0x328].copy_from_slice(&0x80_u32.to_le_bytes());
    two_owner_methods[0x3a0..0x3a4].copy_from_slice(&2_u32.to_le_bytes());
    two_owner_methods[0x3d8..0x3de].copy_from_slice(&with_methods[0x3ca..0x3d0]);
    two_owner_methods[0x3de..0x3fa].copy_from_slice(&with_methods[0x3d0..0x3ec]);
    two_owner_methods[0x3ca..0x3d8].copy_from_slice(&with_methods[0x3bc..0x3ca]);
    two_owner_methods[0x3ce..0x3d0].copy_from_slice(&12_u16.to_le_bytes());
    two_owner_methods[0x3d4..0x3d6].copy_from_slice(&2_u16.to_le_bytes());
    two_owner_methods[0x3d6..0x3d8].copy_from_slice(&2_u16.to_le_bytes());
    let mut truncated_method = with_methods.clone();
    truncated_method[0x324..0x328].copy_from_slice(&0x65_u32.to_le_bytes());
    let mut missing_method_name = with_methods.clone();
    missing_method_name[0x3d8..0x3da].fill(0);
    let mut missing_method_signature = with_methods.clone();
    missing_method_signature[0x3da..0x3dc].fill(0);
    let mut invalid_method_signature = with_methods.clone();
    invalid_method_signature[0x3da..0x3dc].copy_from_slice(&0xff_u16.to_le_bytes());
    let mut truncated_method_signature = with_methods.clone();
    truncated_method_signature[0x441] = 20;
    let mut complex_method_signature = with_methods.clone();
    complex_method_signature[0x441..0x44c]
        .copy_from_slice(&[10, 0x30, 1, 2, 0x1d, 8, 0x10, 0x13, 0, 0x12, 5]);
    let mut invalid_decoded_signature = with_methods.clone();
    invalid_decoded_signature[0x444] = 0xff;
    let mut trailing_decoded_signature = with_methods.clone();
    trailing_decoded_signature[0x441] = 4;
    let mut nested_method_signature = with_methods.clone();
    nested_method_signature[0x441..0x450].copy_from_slice(&[
        14, 0, 1, 0x15, 0x12, 5, 2, 8, 0x1d, 0x0e, 0x1b, 0, 1, 1, 8,
    ]);
    let mut array_method_signature = with_methods.clone();
    array_method_signature[0x441..0x44b]
        .copy_from_slice(&[9, 0, 0, 0x14, 8, 2, 1, 3, 1, 0]);
    let mut bad_array_signature = array_method_signature.clone();
    bad_array_signature[0x446] = 0;
    let mut signed_array_signature = array_method_signature.clone();
    signed_array_signature[0x44a] = 0x7b;
    let mut vararg_fnptr_signature = with_methods.clone();
    vararg_fnptr_signature[0x441..0x44c]
        .copy_from_slice(&[10, 0, 1, 1, 0x1b, 5, 2, 1, 8, 0x41, 0x0e]);
    let mut cdecl_fnptr_signature = with_methods.clone();
    cdecl_fnptr_signature[0x441..0x44a]
        .copy_from_slice(&[8, 0, 1, 1, 0x1b, 1, 1, 1, 8]);
    let mut invalid_fnptr_sentinel = vararg_fnptr_signature.clone();
    invalid_fnptr_sentinel[0x446] = 0;
    let mut type_def_signature = with_methods.clone();
    type_def_signature[0x441..0x446].copy_from_slice(&[4, 0, 0, 0x11, 4]);
    let mut missing_type_ref_signature = complex_method_signature.clone();
    missing_type_ref_signature[0x44b] = 9;
    let mut nested_type_ref = with_methods.clone();
    nested_type_ref[0x324..0x328].copy_from_slice(&0x80_u32.to_le_bytes());
    nested_type_ref[0x39c..0x3a0].copy_from_slice(&2_u32.to_le_bytes());
    nested_type_ref[0x3b6..0x400].fill(0);
    nested_type_ref[0x3b6..0x3bc].copy_from_slice(&[0, 0, 1, 0, 9, 0]);
    nested_type_ref[0x3bc..0x3c2].copy_from_slice(&[7, 0, 12, 0, 0, 0]);
    nested_type_ref[0x3c2..0x3d0].copy_from_slice(&[
        0, 0, 0, 0, 1, 0, 9, 0, 0, 0, 1, 0, 1, 0,
    ]);
    nested_type_ref[0x3d0..0x3d6].copy_from_slice(&[0, 0, 1, 0, 0, 0]);
    nested_type_ref[0x3d6..0x3e4].copy_from_slice(&[
        0x34, 0x12, 0, 0, 0, 0, 0, 0, 5, 0, 1, 0, 1, 0,
    ]);
    nested_type_ref[0x3e4..0x3f2].copy_from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 5, 0, 1, 0,
    ]);
    let mut scoped_type_ref_signature = nested_type_ref.clone();
    scoped_type_ref_signature[0x441..0x44c]
        .copy_from_slice(&[10, 0x30, 1, 2, 0x1d, 8, 0x10, 0x13, 0, 0x12, 9]);
    let mut cyclic_type_ref = nested_type_ref.clone();
    cyclic_type_ref[0x3b6..0x3b8].copy_from_slice(&11_u16.to_le_bytes());
    let mut missing_parent_type_ref = nested_type_ref.clone();
    missing_parent_type_ref[0x3bc..0x3be].copy_from_slice(&15_u16.to_le_bytes());
    let mut truncated = pe.clone();
    truncated[0x324..0x328].copy_from_slice(&24_u32.to_le_bytes());
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let script = s.write(
        "clr-streams.gaks",
        &format!("from std.binary import from_hex, snapshot, read_cstring, size, extract\nfrom std.bytes import to_hex\nfrom std.formats import probe, clr_metadata_version, clr_stream_count, clr_stream_name, clr_stream_rva, clr_stream_size, clr_stream_data, clr_string, clr_blob, clr_guid, clr_module_name, clr_module_mvid, clr_type_name, clr_type_namespace, clr_type_ref_name, clr_type_ref_namespace, clr_type_ref_full_name, clr_method_name, clr_method_rva, clr_method_impl_flags, clr_method_flags, clr_method_owner, clr_method_signature, clr_method_il, clr_method_signature_text, clr_table_present, clr_table_rows\nfrom std.result import is_error, message\nfn invalid(report: Format) -> Result<i64> = clr_stream_count(report)\nfn bad_string(report: Format, offset: i64) -> Result<str> = clr_string(report, offset)\nfn bad_blob(report: Format, offset: i64) -> Result<Source> = clr_blob(report, offset)\nfn bad_guid(report: Format, index: i64) -> Result<str> = clr_guid(report, index)\nfn bad_module_name(report: Format) -> Result<str> = clr_module_name(report)\nfn bad_module_mvid(report: Format) -> Result<str> = clr_module_mvid(report)\nfn bad_type_name(report: Format, index: i64) -> Result<str> = clr_type_name(report, index)\nfn bad_type_namespace(report: Format, index: i64) -> Result<str> = clr_type_namespace(report, index)\nfn bad_type_ref_name(report: Format, index: i64) -> Result<str> = clr_type_ref_name(report, index)\nfn bad_type_ref_namespace(report: Format, index: i64) -> Result<str> = clr_type_ref_namespace(report, index)\nfn bad_type_ref_full_name(report: Format, index: i64) -> Result<str> = clr_type_ref_full_name(report, index)\nfn bad_method_name(report: Format, index: i64) -> Result<str> = clr_method_name(report, index)\nfn bad_method_owner(report: Format, index: i64) -> Result<i64> = clr_method_owner(report, index)\nfn bad_method_signature(report: Format, index: i64) -> Result<Source> = clr_method_signature(report, index)\nfn bad_method_il(report: Format, index: i64) -> Result<Source> = clr_method_il(report, index)\nfn bad_decoded_signature(report: Format, index: i64) -> Result<str> = clr_method_signature_text(report, index)\nfn bad_table(report: Format) -> Result<i64> = clr_table_rows(report, 64)\nfn bad_rows(report: Format) -> Result<i64> = clr_table_rows(report, 2)\nfn unknown_table(report: Format) -> Result<i64> = clr_table_rows(report, \"UnknownTable\")\nlet report = probe(snapshot(from_hex(\"{}\")))\nlet broken = probe(snapshot(from_hex(\"{}\")))\nlet short = probe(snapshot(from_hex(\"{}\")))\nlet duplicate = probe(snapshot(from_hex(\"{}\")))\nlet invalid_utf8 = probe(snapshot(from_hex(\"{}\")))\nlet blob_report = probe(snapshot(from_hex(\"{}\")))\nlet invalid_blob = probe(snapshot(from_hex(\"{}\")))\nlet noncanonical_blob = probe(snapshot(from_hex(\"{}\")))\nlet guid_report = probe(snapshot(from_hex(\"{}\")))\nlet malformed_guid = probe(snapshot(from_hex(\"{}\")))\nlet module_report = probe(snapshot(from_hex(\"{}\")))\nlet wide_module = probe(snapshot(from_hex(\"{}\")))\nlet malformed_module = probe(snapshot(from_hex(\"{}\")))\nlet empty_module_name = probe(snapshot(from_hex(\"{}\")))\nlet missing_module_mvid = probe(snapshot(from_hex(\"{}\")))\nlet type_report = probe(snapshot(from_hex(\"{}\")))\nlet wide_type = probe(snapshot(from_hex(\"{}\")))\nlet two_types = probe(snapshot(from_hex(\"{}\")))\nlet truncated_type = probe(snapshot(from_hex(\"{}\")))\nlet missing_type_name = probe(snapshot(from_hex(\"{}\")))\nlet bad_namespace_report = probe(snapshot(from_hex(\"{}\")))\nlet truncated_type_ref = probe(snapshot(from_hex(\"{}\")))\nlet missing_type_ref_name = probe(snapshot(from_hex(\"{}\")))\nlet bad_type_ref_namespace_report = probe(snapshot(from_hex(\"{}\")))\nlet method_report = probe(snapshot(from_hex(\"{}\")))\nlet wide_method = probe(snapshot(from_hex(\"{}\")))\nlet truncated_method = probe(snapshot(from_hex(\"{}\")))\nlet missing_method_name = probe(snapshot(from_hex(\"{}\")))\nlet missing_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet invalid_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet truncated_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet complex_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet invalid_decoded_signature = probe(snapshot(from_hex(\"{}\")))\nlet trailing_decoded_signature = probe(snapshot(from_hex(\"{}\")))\nlet nested_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet array_method_signature = probe(snapshot(from_hex(\"{}\")))\nlet bad_array_signature = probe(snapshot(from_hex(\"{}\")))\nlet signed_array_signature = probe(snapshot(from_hex(\"{}\")))\nlet vararg_fnptr_signature = probe(snapshot(from_hex(\"{}\")))\nlet cdecl_fnptr_signature = probe(snapshot(from_hex(\"{}\")))\nlet invalid_fnptr_sentinel = probe(snapshot(from_hex(\"{}\")))\nlet type_def_signature = probe(snapshot(from_hex(\"{}\")))\nlet missing_type_ref_signature = probe(snapshot(from_hex(\"{}\")))\nlet nested_type_ref = probe(snapshot(from_hex(\"{}\")))\nlet scoped_type_ref_signature = probe(snapshot(from_hex(\"{}\")))\nlet cyclic_type_ref = probe(snapshot(from_hex(\"{}\")))\nlet missing_parent_type_ref = probe(snapshot(from_hex(\"{}\")))\nlet table_name = \"MethodDef\"\nlet pointer_report = probe(snapshot(from_hex(\"{}\")))\nlet invalid_pointer_report = probe(snapshot(from_hex(\"{}\")))\nlet invalid_list_report = probe(snapshot(from_hex(\"{}\")))\nlet two_owner_report = probe(snapshot(from_hex(\"{}\")))\nlet il_report = probe(snapshot(from_hex(\"{}\")))\nlet invalid_il_header_report = probe(snapshot(from_hex(\"{}\")))\nlet invalid_fat_header_report = probe(snapshot(from_hex(\"{}\")))\nlet missing_il_report = probe(snapshot(from_hex(\"{}\")))\nlet native_method_report = probe(snapshot(from_hex(\"{}\")))\nlet truncated_il_report = probe(snapshot(from_hex(\"{}\")))\nlet il_first = clr_method_il(il_report, 1)\nlet il_second = clr_method_il(il_report, 2)\nprint clr_metadata_version(report)\nprint clr_stream_count(report)\nprint clr_stream_name(report, 0)\nprint clr_stream_rva(report, 0)\nprint clr_stream_size(report, 0)\nprint size(clr_stream_data(report, 0))\nprint clr_stream_name(report, 1)\nprint read_cstring(clr_stream_data(report, 1), 1, 7)\nprint clr_table_present(report, 2)\nprint clr_table_rows(report, 2)\nprint clr_table_rows(report, 6)\nprint clr_table_rows(report, 32)\nprint clr_table_present(report, 5)\nprint clr_table_rows(report, 5)\nprint clr_table_rows(report, \"TypeDef\")\nprint clr_table_rows(report, table_name)\nprint clr_table_present(report, \"Assembly\")\nprint clr_table_rows(report, \"AssemblyRef\")\nprint is_error(unknown_table(report))\nprint message(unknown_table(report))\nprint is_error(bad_table(report))\nprint is_error(invalid(broken))\nprint is_error(bad_rows(short))\nprint is_error(invalid(duplicate))\nprint message(invalid(duplicate))\nprint clr_string(report, 1)\nprint is_error(bad_string(report, 8))\nprint is_error(bad_string(report, -1))\nprint is_error(bad_string(invalid_utf8, 1))\nprint size(clr_blob(blob_report, 0))\nprint to_hex(extract(clr_blob(blob_report, 1), 0, 3))\nprint size(clr_blob(blob_report, 5))\nprint is_error(bad_blob(blob_report, 144))\nprint is_error(bad_blob(blob_report, -1))\nprint is_error(bad_blob(blob_report, 143))\nprint is_error(bad_blob(invalid_blob, 5))\nprint is_error(bad_blob(noncanonical_blob, 5))\nprint is_error(bad_blob(report, 0))\nprint clr_guid(guid_report, 1)\nprint is_error(bad_guid(guid_report, 0))\nprint is_error(bad_guid(guid_report, 2))\nprint is_error(bad_guid(report, 1))\nprint is_error(bad_guid(malformed_guid, 1))\nprint clr_module_name(module_report)\nprint clr_module_mvid(module_report)\nprint clr_module_name(wide_module)\nprint clr_module_mvid(wide_module)\nprint is_error(bad_module_name(malformed_module))\nprint is_error(bad_module_name(empty_module_name))\nprint is_error(bad_module_mvid(missing_module_mvid))\nprint is_error(bad_module_name(report))\nprint clr_type_name(type_report, 1)\nprint clr_type_namespace(type_report, 1)\nprint clr_type_name(wide_type, 1)\nprint clr_type_namespace(wide_type, 1)\nprint clr_type_name(two_types, 2)\nprint is_error(bad_type_name(type_report, 0))\nprint is_error(bad_type_name(type_report, 2))\nprint is_error(bad_type_name(truncated_type, 1))\nprint is_error(bad_type_name(missing_type_name, 1))\nprint is_error(bad_type_namespace(bad_namespace_report, 1))\nprint clr_type_ref_name(type_report, 1)\nprint clr_type_ref_namespace(type_report, 1)\nprint clr_type_ref_name(wide_type, 1)\nprint clr_type_ref_namespace(wide_type, 1)\nprint is_error(bad_type_ref_name(type_report, 0))\nprint is_error(bad_type_ref_name(type_report, 2))\nprint is_error(bad_type_ref_name(truncated_type_ref, 1))\nprint is_error(bad_type_ref_name(missing_type_ref_name, 1))\nprint is_error(bad_type_ref_namespace(bad_type_ref_namespace_report, 1))\nprint clr_method_name(method_report, 1)\nprint clr_method_rva(method_report, 1)\nprint clr_method_impl_flags(method_report, 1)\nprint clr_method_flags(method_report, 1)\nprint clr_method_name(method_report, 2)\nprint clr_method_rva(method_report, 2)\nprint clr_method_name(wide_method, 1)\nprint clr_method_rva(wide_method, 1)\nprint clr_method_name(wide_method, 2)\nprint to_hex(extract(clr_method_signature(wide_method, 2), 0, 4))\nprint is_error(bad_method_name(method_report, 0))\nprint is_error(bad_method_name(method_report, 3))\nprint is_error(bad_method_name(truncated_method, 2))\nprint is_error(bad_method_name(missing_method_name, 1))\nprint to_hex(extract(clr_method_signature(method_report, 1), 0, 3))\nprint size(clr_method_signature(method_report, 2))\nprint to_hex(extract(clr_method_signature(method_report, 2), 0, 4))\nprint clr_method_name(missing_method_signature, 1)\nprint is_error(bad_method_signature(method_report, 0))\nprint is_error(bad_method_signature(missing_method_signature, 1))\nprint is_error(bad_method_signature(invalid_method_signature, 1))\nprint is_error(bad_method_signature(truncated_method_signature, 1))\nprint clr_method_signature_text(method_report, 1)\nprint clr_method_signature_text(method_report, 2)\nprint clr_method_signature_text(wide_method, 2)\nprint clr_method_signature_text(complex_method_signature, 1)\nprint is_error(bad_decoded_signature(invalid_decoded_signature, 1))\nprint is_error(bad_decoded_signature(trailing_decoded_signature, 1))\nprint is_error(bad_decoded_signature(truncated_method_signature, 1))\nprint clr_method_signature_text(nested_method_signature, 1)\nprint clr_method_signature_text(array_method_signature, 1)\nprint clr_method_signature_text(signed_array_signature, 1)\nprint is_error(bad_decoded_signature(bad_array_signature, 1))\nprint clr_method_signature_text(vararg_fnptr_signature, 1)\nprint clr_method_signature_text(cdecl_fnptr_signature, 1)\nprint is_error(bad_decoded_signature(invalid_fnptr_sentinel, 1))\nprint clr_method_signature_text(type_def_signature, 1)\nprint is_error(bad_decoded_signature(missing_type_ref_signature, 1))\nprint clr_type_ref_full_name(nested_type_ref, 1)\nprint clr_type_ref_full_name(nested_type_ref, 2)\nprint clr_method_signature_text(scoped_type_ref_signature, 1)\nprint is_error(bad_type_ref_full_name(cyclic_type_ref, 2))\nprint is_error(bad_type_ref_full_name(missing_parent_type_ref, 2))\nprint is_error(bad_type_ref_full_name(nested_type_ref, 0))\nprint clr_method_owner(method_report, 1)\nprint clr_method_owner(method_report, 2)\nprint clr_method_name(pointer_report, 1)\nprint clr_method_name(pointer_report, 2)\nprint clr_method_owner(pointer_report, 1)\nprint clr_method_owner(pointer_report, 2)\nprint is_error(bad_method_owner(invalid_pointer_report, 1))\nprint is_error(bad_method_owner(invalid_list_report, 1))\nprint is_error(bad_method_owner(method_report, 0))\nprint clr_method_owner(two_owner_report, 1)\nprint clr_method_owner(two_owner_report, 2)\nprint clr_type_name(two_owner_report, clr_method_owner(two_owner_report, 2))\nprint to_hex(extract(il_first, 0, size(il_first)))\nprint to_hex(extract(il_second, 0, size(il_second)))\nprint size(il_first)\nprint is_error(bad_method_il(invalid_il_header_report, 1))\nprint is_error(bad_method_il(invalid_fat_header_report, 2))\nprint is_error(bad_method_il(missing_il_report, 1))\nprint is_error(bad_method_il(native_method_report, 1))\nprint is_error(bad_method_il(truncated_il_report, 1))\n", hex(&pe), hex(&malformed), hex(&truncated), hex(&duplicate), hex(&invalid_utf8), hex(&with_blob), hex(&invalid_blob), hex(&noncanonical_blob), hex(&with_guid), hex(&malformed_guid), hex(&with_module), hex(&wide_module), hex(&malformed_module), hex(&empty_module_name), hex(&missing_module_mvid), hex(&with_type), hex(&wide_type), hex(&two_types), hex(&truncated_type), hex(&missing_type_name), hex(&bad_type_namespace), hex(&truncated_type_ref), hex(&missing_type_ref_name), hex(&bad_type_ref_namespace), hex(&with_methods), hex(&wide_method), hex(&truncated_method), hex(&missing_method_name), hex(&missing_method_signature), hex(&invalid_method_signature), hex(&truncated_method_signature), hex(&complex_method_signature), hex(&invalid_decoded_signature), hex(&trailing_decoded_signature), hex(&nested_method_signature), hex(&array_method_signature), hex(&bad_array_signature), hex(&signed_array_signature), hex(&vararg_fnptr_signature), hex(&cdecl_fnptr_signature), hex(&invalid_fnptr_sentinel), hex(&type_def_signature), hex(&missing_type_ref_signature), hex(&nested_type_ref), hex(&scoped_type_ref_signature), hex(&cyclic_type_ref), hex(&missing_parent_type_ref), hex(&pointer_methods), hex(&invalid_pointer_method), hex(&invalid_method_list), hex(&two_owner_methods), hex(&with_il), hex(&invalid_il_header), hex(&invalid_fat_header), hex(&missing_il), hex(&native_method), hex(&truncated_il)),
    );
    let expected =
        b"v4.0.30319\n2\n#~\n4480\n36\n36\n#Strings\nFoo\ntrue\n7\n11\n1\nfalse\n0\n7\n11\ntrue\n0\ntrue\nunknown PE CLR table name\ntrue\ntrue\ntrue\ntrue\nduplicate PE CLR stream name\nFoo\ntrue\ntrue\ntrue\n0\naabbcc\n128\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n12345678-9abc-def0-1122-334455667788\ntrue\ntrue\ntrue\ntrue\nFoo\n12345678-9abc-def0-1122-334455667788\nFoo\n12345678-9abc-def0-1122-334455667788\ntrue\ntrue\ntrue\ntrue\nFoo\nNs\nFoo\nNs\nBar\ntrue\ntrue\ntrue\ntrue\ntrue\nFoo\nNs\nFoo\nNs\ntrue\ntrue\ntrue\ntrue\ntrue\nRun\n4660\n8\n22\nNext\n0\nRun\n4660\nNext\n00010808\ntrue\ntrue\ntrue\ntrue\n000001\n4\n00010808\nRun\ntrue\ntrue\ntrue\ntrue\n() -> void\n(i32) -> i32\n(i32) -> i32\ninstance generic<M0>(ref<T0>, class<Ns.Foo>) -> vector<i32>\ntrue\ntrue\ntrue\n(fn(i32) -> void) -> class<Ns.Foo, i32, vector<string>>\n() -> array<i32, sizes=[3], lower=[0], rank=2>\n() -> array<i32, sizes=[3], lower=[-3], rank=2>\ntrue\n(vararg fn(i32, ..., string) -> void) -> void\n(cdecl fn(i32) -> void) -> void\ntrue\n() -> value<Ns.Foo>\ntrue\nNs.Foo\nNs.Foo/Next\ninstance generic<M0>(ref<T0>, class<Ns.Foo/Next>) -> vector<i32>\ntrue\ntrue\ntrue\n1\n1\nRun\nNext\n1\n1\ntrue\ntrue\ntrue\n1\n2\nNext\n172a\n16262a\n2\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }

    let mut header_values = with_il.clone();
    header_values[0x482..0x484].copy_from_slice(&37_u16.to_le_bytes());
    header_values[0x488..0x48c].copy_from_slice(&0x1100_0002_u32.to_le_bytes());
    let header_script = s.write(
        "clr_header.gak",
        &format!(
            "from std.binary import from_hex, snapshot\nfrom std.formats import probe, clr_method_max_stack, clr_method_local_sig_token\nfrom std.result import is_error\nfn max_stack(report: Format, index: i64) -> Result<u64> = clr_method_max_stack(report, index)\nfn local_sig(report: Format, index: i64) -> Result<u64> = clr_method_local_sig_token(report, index)\nlet report = probe(snapshot(from_hex(\"{}\")))\nlet bad = probe(snapshot(from_hex(\"{}\")))\nlet missing = probe(snapshot(from_hex(\"{}\")))\nlet native = probe(snapshot(from_hex(\"{}\")))\nlet truncated = probe(snapshot(from_hex(\"{}\")))\nprint clr_method_max_stack(report, 1)\nprint clr_method_local_sig_token(report, 1)\nprint clr_method_max_stack(report, 2)\nprint clr_method_local_sig_token(report, 2)\nprint is_error(max_stack(bad, 2))\nprint is_error(local_sig(missing, 1))\nprint is_error(max_stack(native, 1))\nprint is_error(local_sig(truncated, 1))\nprint is_error(max_stack(report, -1))\n",
            hex(&header_values),
            hex(&invalid_fat_header),
            hex(&missing_il),
            hex(&native_method),
            hex(&truncated_il)
        ),
    );
    let header_expected = b"8\n0\n37\n285212674\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&header_script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, header_expected, "{engine}");
    }
    let bundle = Command::new(galeikan).arg("build").arg(&header_script).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(header_script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, header_expected);
    if gcc_available() {
        let built = s.compile(&header_script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, header_expected);
    }

    header_values[0x480..0x482].copy_from_slice(&0x300b_u16.to_le_bytes());
    header_values[0x490..0x4a0].copy_from_slice(&[
        0x81, 0x10, 0, 0, 0, 0, 0, 0, 1, 1, 0, 2, 1, 0, 0, 1,
    ]);
    header_values[0x4a0..0x4a4].copy_from_slice(&[0x41, 0x1c, 0, 0]);
    for (part, value) in [0_u32, 0, 1, 1, 2, 0x0100_0002].into_iter().enumerate() {
        header_values[0x4a4 + part * 4..0x4a8 + part * 4]
            .copy_from_slice(&value.to_le_bytes());
    }
    let mut bad_section = header_values.clone();
    bad_section[0x491] = 0;
    let mut bad_clause = header_values.clone();
    bad_clause[0x498] = 4;
    let mut bad_chain = header_values.clone();
    bad_chain[0x4a1] = 0xff;
    let eh_script = s.write(
        "clr_eh.gak",
        &format!(
            r#"from std.binary import from_hex, snapshot
from std.formats import probe, clr_method_eh_count, clr_method_eh_field
from std.result import is_error
fn count(report: Format, method: i64) -> Result<i64> = clr_method_eh_count(report, method)
fn field(report: Format, method: i64, clause: i64, name: str) -> Result<u64> = clr_method_eh_field(report, method, clause, name)
let report = probe(snapshot(from_hex("{}")))
let bad_section = probe(snapshot(from_hex("{}")))
let bad_clause = probe(snapshot(from_hex("{}")))
let bad_chain = probe(snapshot(from_hex("{}")))
print clr_method_eh_count(report, 1)
print clr_method_eh_count(report, 2)
print clr_method_eh_field(report, 2, 0, "flags")
print clr_method_eh_field(report, 2, 0, "try_offset")
print clr_method_eh_field(report, 2, 0, "try_length")
print clr_method_eh_field(report, 2, 0, "handler_offset")
print clr_method_eh_field(report, 2, 0, "handler_length")
print clr_method_eh_field(report, 2, 0, "token_or_filter")
print clr_method_eh_field(report, 2, 1, "token_or_filter")
print is_error(count(bad_section, 2))
print is_error(count(bad_clause, 2))
print is_error(count(bad_chain, 2))
print is_error(field(report, 2, 2, "flags"))
print is_error(field(report, 2, -1, "flags"))
print is_error(field(report, 2, 0, "unknown"))
print is_error(count(report, -1))
"#,
            hex(&header_values), hex(&bad_section), hex(&bad_clause), hex(&bad_chain)
        ),
    );
    let eh_expected = b"0\n2\n0\n0\n1\n1\n2\n16777217\n16777218\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run").arg(&eh_script).args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, eh_expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&eh_script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec")
        .arg(eh_script.with_extension("gakb")).output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, eh_expected);
    if gcc_available() {
        let built = s.compile(&eh_script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, eh_expected);
    }
}

#[test]
fn compound_assignments_match_all_execution_modes_and_keep_mutability_checks() {
    let s = Sandbox::new();
    let script = s.write(
        "compound-assignments.gaks",
        "from std.result import is_error\nfn total() -> i64 {\n    var result = 0\n    for item in [1, 2, 3] {\n        result += item\n    }\n    return result\n}\nfn overflow() -> Result<i64> {\n    var high = 9223372036854775807\n    high += 1\n    return high\n}\nvar value = 10\nvar bits: u64 = u64(16)\nvalue += 5\nvalue -= 3\nvalue *= 2\nvalue /= 3\nvalue %= 3\nvalue |= 8\nvalue &= 11\nvalue ^= 3\nvalue <<= 1\nvalue >>= 2\nbits >>>= u64(2)\nprint value\nprint bits\nprint total()\nprint is_error(overflow())\n",
    );
    let expected = b"4\n4\n6\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
    let immutable = s.write("immutable-compound.gak", "let value = 1\nvalue += 1\n");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&immutable)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "{engine} accepted immutable assignment"
        );
    }
    if gcc_available() {
        assert!(!s.compile(&immutable).status.success());
    }
}

#[test]
fn binary_histogram_and_entropy_windows_match_all_execution_modes_on_views() {
    let s = Sandbox::new();
    let script = s.write(
        "binary-distribution.gaks",
        "from std.binary import from_hex, snapshot, view, histogram, entropy_windows, offset, width, value\nlet bytes = from_hex(\"00 01 01 ff 00\")\nlet region = view(snapshot(bytes), 1, 3)\nlet counts = histogram(region)\nlet windows = entropy_windows(region, 2, 1)\nprint len(counts)\nprint counts[0]\nprint counts[1]\nprint counts[255]\nprint histogram(bytes)[0]\nprint histogram(from_hex(\"\"))[0]\nprint len(windows)\nprint offset(windows[0])\nprint offset(windows[1])\nprint width(windows[1])\nprint value(windows[0])\nprint value(windows[1])\n",
    );
    let expected = b"256\n0\n2\n1\n2\n0\n2\n0\n1\n2\n0\n1000\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli)
            .args(["run", script.to_str().unwrap(), "--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_binary_research_lists_match_vm_for_formats_sections_and_offsets() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x98 + 0xf0 + 40];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 0xf0 + 36..0x98 + 0xf0 + 40].copy_from_slice(&0xe000_0020_u32.to_le_bytes());
    let hex = pe
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let script = s.write(
        "binary-research-lists.gak",
        &format!(
            "from std.binary import from_hex, snapshot, hunt\nfrom std.formats import probe, section, kind, writable\nfrom std.list import append, concat, count\nfn first_kind(reports: List<Format>) -> str = kind(reports[0])\nfn writable_count(sections: List<Section>) -> i64 {{\n    var total = 0\n    for item in sections {{\n        if writable(item) {{\n            total = total + 1\n        }}\n    }}\n    return total\n}}\nlet source = snapshot(from_hex(\"{hex}\"))\nlet report = probe(source)\nlet reports: List<Format> = append([report], report)\nlet sections: List<Section> = concat([section(report, 0)], [section(report, 0)])\nlet hits: List<Offsets> = [hunt(source, \"MZ\"), hunt(source, \"PE\")]\nlet region_groups: List<Regions> = []\nlet regions: List<Region> = []\nprint first_kind(reports)\nprint count(reports)\nprint writable_count(sections)\nprint count(hits)\nprint hits\nfor offsets in hits {{\n    print offsets\n}}\nprint region_groups\nprint regions\n"
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"pe\n2\n2\n2\n"));
}

#[test]
fn native_print_formats_lists_records_and_record_results_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "compound-print.gak",
        "from std.result import ok, fail\nstruct Item { name: str, offsets: List<i64> }\nstruct Wrapper { item: Result<Item> }\nfn missing() -> Result<Item> = fail(\"missing\")\nlet item = Item(\"A\0B\", [1, 2])\nprint item\nprint [Item(\"x\", [3]), Item(\"y\", [])]\nprint [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]\nprint ok(item)\nprint Wrapper(ok(item))\nprint missing()\nprint []\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native
        .stdout
        .starts_with(b"Item(name: A\0B, offsets: [1, 2])\n"));
    assert!(native.stdout.ends_with(
        b"ok(Item(name: A\0B, offsets: [1, 2]))\nWrapper(item: ok(Item(name: A\0B, offsets: [1, 2])))\nerror(missing)\n[]\n"
    ));
}

#[test]
fn native_result_functions_capture_arithmetic_errors_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "result-arithmetic.gak",
        "from std.result import is_error, message\nfn divide() -> Result<i64> = 1 / 0\nfn overflow() -> Result<i64> {\n    let value = 9223372036854775807 + 1\n    return value\n}\nprint is_error(divide())\nprint message(divide())\nprint is_error(overflow())\nprint message(overflow())\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_result_functions_capture_result_api_errors_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "result-api-errors.gak",
        "from std.result import ok, fail, is_error, message\nfn empty() -> Result<i64> = fail(\"\")\nfn nul() -> Result<i64> = fail(\"a\0b\")\nfn success_message() -> Result<str> = message(ok(1))\nprint is_error(empty())\nprint message(empty())\nprint is_error(nul())\nprint message(nul())\nprint is_error(success_message())\nprint message(success_message())\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_nested_result_errors_keep_module_and_action_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.gak",
        "fn raw() -> i64 {\n    let value = 1 / 0\n    return value\n}\nfn checked() -> Result<i64> {\n    let value = raw()\n    return value\n}\n",
    );
    let script = s.write(
        "nested-result.gak",
        "import helper\nfrom std.result import message\nprint message(helper.checked())\nprint helper.checked()?\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(!vm.status.success());
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(!native.status.success());
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stderr, vm.stderr);
}

#[test]
fn native_uncaught_runtime_errors_keep_action_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, source) in [
        ("direct-error.gak", "print 1 / 0\n"),
        (
            "nested-error.gak",
            "fn raw() -> i64 {\n    let value = 1 / 0\n    return value\n}\nprint raw()\n",
        ),
    ] {
        let script = s.write(name, source);
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout);
        assert_eq!(native.stderr, vm.stderr);
    }
}

#[test]
fn native_numeric_cli_arguments_match_vm_across_imports_and_boundaries() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "helper.gak",
        "from std.cli import count as arguments\nfn amount() -> i64 = arguments()\n",
    );
    let script = s.write(
        "cli.gak",
        "import helper\nfrom std.cli import int as number\nfrom std.cli import arg as text\nprint helper.amount()\nprint number(0)\nprint number(1)\nprint text(2)\nprint text(2) == text(2)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for args in [
        ["12", "-3", "Galeikan"],
        [
            "+9223372036854775807",
            "-9223372036854775808",
            "Pfad mit äöü",
        ],
        ["0007", "-0", "研究🔍"],
    ] {
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            vm.status.success(),
            "{}",
            String::from_utf8_lossy(&vm.stderr)
        );
        let native = Command::new(&executable).args(args).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout);
    }
    for args in [
        vec!["not-a-number", "1", "ok"],
        vec!["9223372036854775808", "1", "ok"],
        vec!["-9223372036854775809", "1", "ok"],
        vec!["+", "1", "ok"],
        vec!["1", "2"],
        vec!["1"],
        vec![],
    ] {
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--"])
            .args(&args)
            .output()
            .unwrap();
        let native = Command::new(&executable).args(&args).output().unwrap();
        assert!(!vm.status.success(), "{args:?}");
        assert!(!native.status.success(), "{args:?}");
    }
    let bad_index = s.write("cli-bad-index.gak", "import std.cli\nprint cli.arg(-1)\n");
    let built = s.compile(&bad_index);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("argument index out of range"));
}

#[test]
fn native_unsigned_64_bit_values_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "unsigned.gak",
        "let max: u64 = 18446744073709551615u64\nprint max\nprint ~0u64\nprint max > 9223372036854775807u64\nprint 0x8000000000000000u64 >> 63u64\nprint 3u64 * 7u64\nprint match max { 0xffffffffffffffffu64 => 1, _ => 0 }\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_match_expression_matches_vm_and_evaluates_subject_once() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "match.gaks",
        "fn code() -> i64 {\n    print 90\n    return 0x5a\n}\nprint match code() {\n    0x4d => 1 / 0,\n    0x5a => 7,\n    _ => 0,\n}\nprint match \"ELF\" { \"MZ\" => 0, \"ELF\" => 2, _ => 3 }\nprint match true { false => 0, _ => 1 }\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"90\n7\n2\n1\n");
}

#[test]
fn radix_literals_match_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "radix-literals.gaks",
        "print 0b1111_0000 & 0o77\nprint 0O755\nprint 1_000_000 + 0X10\nprint 0b1000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000_0000u64 >> 63u64\nprint match 0b1010 { 0o12 => 1, _ => 0 }\nprint 0xFFFF_FFFF_FFFF_FFFF\n",
    );
    let expected = b"48\n493\n1000016\n1\n1\n-1\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let result = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(result.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan).arg("exec").arg(script.with_extension("gakb"))
        .output().unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_bitwise_operations_match_vm_and_reject_invalid_shifts() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bits.gaks",
        "print 0xffffffffffffffff\nprint ~0\nprint 0x8000000000000000 >>> 63\nprint -8 >> 2\nprint 1 << 63\nprint 0xf0 & 0x3c | 0x80 ^ 0x01\nprint 1 + 2 << 3\nprint 4 & 3 == 0\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    for (index, source) in ["print 1 << 64\n", "print 1 >>> -1\n"].iter().enumerate() {
        let bad = s.write(&format!("invalid-{index}.gak"), source);
        let compiled = s.compile(&bad);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let result = Command::new(executable).output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("shift count must be in 0..63"));
    }
}

#[test]
fn generated_integer_expressions_match_ast_vm_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut source = String::new();
    let mut expected = String::new();
    for _ in 0..32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let left = (state % 1001) as i64 - 500;
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let right = (state % 63 + 1) as i64;
        let shift = (state % 8) as u32;
        let cases = [
            (
                format!("(({left}) + {right}) * 3 - {right}"),
                (left + right) * 3 - right,
            ),
            (format!("({left}) / {right}"), left / right),
            (format!("({left}) % {right}"), left % right),
            (
                format!("(({left}) & {right}) | (({left}) ^ {right})"),
                (left & right) | (left ^ right),
            ),
            (format!("({left}) >> {shift}"), left >> shift),
            (format!("({left}) << {shift}"), left << shift),
        ];
        for (expression, value) in cases {
            source.push_str(&format!("print {expression}\n"));
            expected.push_str(&format!("{value}\n"));
        }
    }
    let script = s.write("integer-parity.gak", &source);
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected.as_bytes());
}

#[test]
fn generated_class_loops_match_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let mut source = String::from(
        "from std.iter import range\nclass Counter {\n    seed: i64\n    fn fold(limit: i64, step: i64) -> i64 {\n        var total: i64 = self.seed\n        for index in range(limit) {\n            if index % 2 == 0 {\n                total += index * step\n            } else {\n                total -= index\n            }\n        }\n        return total\n    }\n}\nfn evaluate(seed: i64, limit: i64, step: i64) -> i64 = Counter(seed).fold(limit, step)\n",
    );
    let mut expected = String::new();
    let mut state = 0x4d59_5df4_d0f3_3173_u64;
    for _ in 0..32 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        let seed = (state % 201) as i64 - 100;
        let limit = ((state >> 11) % 17) as i64;
        let step = ((state >> 23) % 11) as i64 - 5;
        source.push_str(&format!("print evaluate({seed}, {limit}, {step})\n"));
        let mut total = seed;
        for index in 0..limit {
            if index % 2 == 0 {
                total += index * step;
            } else {
                total -= index;
            }
        }
        expected.push_str(&format!("{total}\n"));
    }
    let script = s.write("generated-class-loops.gak", &source);
    for engine in ["ast", "vm"] {
        let result = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(result.status.success(), "{engine}: {}", String::from_utf8_lossy(&result.stderr));
        assert_eq!(result.stdout, expected.as_bytes(), "{engine}");
    }
    let built_bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(built_bundle.status.success(), "{}", String::from_utf8_lossy(&built_bundle.stderr));
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected.as_bytes(), "bundle");
    if !gcc_available() {
        return;
    }
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.as_bytes(), "native");
}

#[test]
fn native_class_methods_match_vm_across_modules_and_nested_fields() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "model.gaks",
        "class Point {\n    x: i64\n    y: i64\n    fn sum() -> i64 = self.x + self.y\n    fn shift(dx: i64, dy: i64) -> Point = Point(self.x + dx, self.y + dy)\n}\nfn build() -> Point {\n    print 99\n    return Point(1, 2)\n}\nlet origin = Point(1, 1)\n",
    );
    let script = s.write(
        "main.gak",
        "import model\nclass Tagged {\n    point: model.Point\n    label: str\n    fn total() -> i64 = self.point.sum()\n}\nlet first = model.Point(3, 4)\nlet second = first.shift(2, 5)\nlet tagged = Tagged(second, \"ok\")\nprint first.sum()\nprint second.sum()\nprint tagged.point.sum()\nprint tagged.total()\nprint model.Point(10, 1).sum()\nprint first.shift(1, 1).sum()\nprint model.build().sum()\nprint model.origin.sum()\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = if cfg!(windows) {
        script.with_extension("gak.exe")
    } else {
        script.with_extension("gak.native")
    };
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        "7\n14\n14\n14\n11\n9\n99\n3\n2\n"
    );
}

#[test]
fn native_impl_methods_on_structs_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "model.gaks",
        "struct Pair { left: i64, right: i64 }\nimpl Pair {\n    fn sum() -> i64 = self.left + self.right\n    fn doubled() -> i64 = self.sum() * 2\n}\n",
    );
    let script = s.write(
        "main.gak",
        "import model\nfrom model import Pair as P\nlet pair: P = P(3, 4)\nprint pair.sum()\nprint pair.doubled()\nprint model.Pair(5, 6).sum()\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = if cfg!(windows) {
        script.with_extension("gak.exe")
    } else {
        script.with_extension("gak.native")
    };
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout), "7\n14\n11\n");
}

#[test]
fn native_standard_namespace_calls_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "standard.gak",
        "let source = std.binary.snapshot(std.binary.from_hex(\"4d 5a\"))\nprint std.binary.size(source)\nprint std.bytes.to_hex(std.binary.extract(source, 0, 2))\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = if cfg!(windows) {
        script.with_extension("gak.exe")
    } else {
        script.with_extension("gak.native")
    };
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout), "2\n4d5a\n");
}

#[test]
fn native_break_and_continue_match_vm_in_nested_loops_and_functions() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "loops.gaks",
        "import std.iter\nvar total = 0\nfn count(limit: i64) -> i64 {\n    var index = 0\n    var sum = 0\n    while index < limit {\n        index = index + 1\n        if index == 2 {\n            continue\n        }\n        if index == 4 {\n            break\n        }\n        sum = sum + index\n    }\n    return sum\n}\nfor outer in iter.range(4) {\n    if outer == 3 {\n        break\n    }\n    for inner in iter.range(5) {\n        if inner == 1 {\n            continue\n        }\n        if inner == 4 {\n            break\n        }\n        total = total + outer * 10 + inner\n    }\n}\nprint total\nprint count(7)\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = if cfg!(windows) {
        script.with_extension("gaks.exe")
    } else {
        script.with_extension("gaks.native")
    };
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout), "105\n4\n");
}

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("galeikan-native-test-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, name: &str, source: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, source).unwrap();
        path
    }

    fn compile(&self, path: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("compile")
            .arg(path)
            .output()
            .unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn gcc_available() -> bool {
    Command::new("gcc").arg("--version").output().is_ok()
}

#[test]
fn native_structs_match_vm_across_modules_calls_and_field_access() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "model.gaks",
        "struct Header { marker: str, offset: i64 }\nfn make(offset: i64) -> Header = Header(\"MZ\", offset)\n",
    );
    let script = s.write(
        "main.gak",
        "import model\nfrom model import Header as H\nstruct Tagged { header: model.Header, verified: bool }\nfn tag(value: model.Header) -> Tagged = Tagged(value, true)\nvar first: H = model.make(4)\nlet second = model.make(8)\nprint first.marker\nprint second.offset\nfirst = H(\"ELF\", 16)\nprint tag(first).header.marker\nprint tag(first).verified\nprint second.marker\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    fs::remove_file(&script).unwrap();
    fs::remove_file(s.0.join("model.gaks")).unwrap();
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"MZ\n8\nELF\ntrue\nMZ\n");
}

#[test]
fn native_struct_allocations_stop_at_the_corpus_limit() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let fields = (0..64)
        .map(|index| format!("field{index}: i64"))
        .collect::<Vec<_>>()
        .join(", ");
    let values = vec!["0"; 64].join(", ");
    let script = s.write(
        "bounded.gak",
        &format!(
            "struct Block {{ {fields} }}\nvar index = 0\nwhile index < 131073 {{\n    let item = Block({values})\n    index = index + 1\n}}\n"
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable).output().unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("native struct memory exceeds 64 MiB"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn native_compiler_accepts_gaks_entry_and_local_module() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("helper.gaks", "fn twice(value: i64) -> i64 = value * 2\n");
    let script = s.write("main.gaks", "import helper\nprint helper.twice(21)\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    assert_eq!(
        executable,
        script.with_extension(if cfg!(windows) {
            "gaks.exe"
        } else {
            "gaks.native"
        })
    );
    fs::remove_file(&script).unwrap();
    fs::remove_file(s.0.join("helper.gaks")).unwrap();
    let output = Command::new(executable).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"42\n");
}

#[test]
fn native_typed_bindings_match_vm_and_reject_wrong_types() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "typed.gak",
        "var total: i64 = 0\nfn sum(end: i64) -> i64 {\n    var index: i64 = 0\n    var result: i64 = 0\n    while index < end {\n        let item: i64 = index + 1\n        result = result + item\n        index = index + 1\n    }\n    return result\n}\ntotal = sum(3)\nprint total\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(vm.stdout, b"6\n");
    let build = s.compile(&script);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);

    let invalid = s.write("invalid.gak", "let value: bool = 1\nprint value\n");
    let output = s.compile(&invalid);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("binding value"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn native_else_if_chain_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "decision_chain.gak",
        include_str!("../examples/decision_chain.gak"),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_conditional_action_blocks_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "conditional_actions.gak",
        include_str!("../examples/conditional_actions.gak"),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_early_returns_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "early_return.gak",
        include_str!("../examples/early_return.gak"),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_exhaustive_returns_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "exhaustive_return.gak",
        include_str!("../examples/exhaustive_return.gak"),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_from_import_reads_local_module_values() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write("config.gak", "let base: i64 = 40\n");
    let script = s.write(
        "main.gak",
        "from config import base as start\nprint start + 2\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let out = Command::new(executable).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"42\n");
}

#[test]
fn native_compiler_imports_package_initializer() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "toolkit/__init__.gaks",
        "import util\nfn twice(n: i64) -> i64 = util.double(n)\n",
    );
    s.write("toolkit/util.gak", "fn double(n: i64) -> i64 = n * 2\n");
    let script = s.write("main.gak", "import toolkit\nprint toolkit.twice(21)\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable).output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"42\n");
}

#[test]
fn native_scalar_program_matches_vm_and_runs_without_source() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "main.gak",
        "var index = 0\nvar total = 0\nwhile index < 4 {\n    total = total + index\n    print if index == 0 { \"start\" } else { \"next\" }\n    index = index + 1\n}\nprint total\nprint 100 / 5 / 2\nprint true and not false\nprint false and 1 / 0 == 0\nprint true or 1 / 0 == 0\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let build = s.compile(&script);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
    assert!(executable.is_file());
    let native = Command::new(&executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    fs::remove_file(&script).unwrap();
    assert_eq!(
        Command::new(&executable).output().unwrap().stdout,
        vm.stdout
    );
}

#[test]
fn native_scalar_functions_match_vm_with_locals_and_nested_calls() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "functions.gak",
        "var base = 10\nfn twice(n: i64) -> i64 = n * 2\nfn add_base(n: i64) -> i64 = n + base\nfn countdown(n: i64) -> i64 {\n    var current = n\n    var total = 0\n    while current > 0 {\n        total = total + current\n        current = current - 1\n    }\n    return total\n}\nfn greet(flag: bool) -> str = if flag { \"yes\" } else { \"no\" }\nfn noisy(n: i64) -> i64 {\n    print \"inside\"\n    return n + 1\n}\nprint twice(21)\nprint add_base(5)\nbase = 20\nprint add_base(5)\nprint countdown(4)\nprint greet(true)\nprint 3 + noisy(4)\nprint twice(twice(2))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let build = s.compile(&script);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
    let native = Command::new(&executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    fs::remove_file(&script).unwrap();
    assert_eq!(
        Command::new(&executable).output().unwrap().stdout,
        vm.stdout
    );
}

#[test]
fn native_local_modules_match_vm_and_run_without_sources() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let core = s.write(
        "core.gak",
        "var bias = 3\nfn bump(n: i64) -> i64 = n + bias\nfn set_bias(n: i64) -> i64 {\n    bias = n\n    return bias\n}\n",
    );
    let math = s.write(
        "tools/math.gak",
        "import \"../core.gak\" as c\nlet start = c.bias\nfn triple(n: i64) -> i64 = (c.bump(n) + start) * 3\n",
    );
    let script = s.write(
        "modules.gak",
        "import core\nfrom tools.math import triple\nprint triple(2)\nprint core.bias\nprint core.set_bias(10)\nprint triple(2)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(vm.stdout, b"24\n3\n10\n45\n");
    let build = s.compile(&script);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
    let native = Command::new(&executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    fs::remove_file(script).unwrap();
    fs::remove_file(core).unwrap();
    fs::remove_file(math).unwrap();
    assert_eq!(Command::new(executable).output().unwrap().stdout, vm.stdout);
}

#[test]
fn native_locked_package_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "galeikan.json",
        "{\"version\":1,\"dependencies\":{\"math\":\"vendor/math\"}}\n",
    );
    s.write("vendor/math/main.gak", "fn twice(n: i64) -> i64 = n * 2\n");
    let script = s.write(
        "main.gak",
        "import pkg.math as math\nprint math.twice(21)\n",
    );
    let lock = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("lock")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let build = s.compile(&script);
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
    let native = Command::new(&executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"42\n");
}

#[test]
fn native_versioned_transitive_package_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    s.write(
        "galeikan.json",
        "{\"version\":2,\"dependencies\":{\"math\":{\"path\":\"vendor/math\",\"version\":\"1.0.0\"}}}\n",
    );
    s.write(
        "vendor/math/galeikan.json",
        "{\"version\":2,\"package\":{\"name\":\"math\",\"version\":\"1.0.0\"},\"dependencies\":{\"core\":{\"path\":\"vendor/core\",\"version\":\"0.2.0\"}}}\n",
    );
    s.write(
        "vendor/core/galeikan.json",
        "{\"version\":2,\"package\":{\"name\":\"core\",\"version\":\"0.2.0\"},\"dependencies\":{}}\n",
    );
    s.write("vendor/core/main.gak", "fn twice(n: i64) -> i64 = n * 2\n");
    s.write(
        "vendor/math/main.gak",
        "import pkg.core\nfn answer() -> i64 = core.twice(21)\n",
    );
    let script = s.write("main.gak", "import pkg.math\nprint math.answer()\n");
    let lock = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("lock")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        lock.status.success(),
        "{}",
        String::from_utf8_lossy(&lock.stderr)
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"42\n");
}

#[test]
fn native_recursive_functions_match_vm_and_limit_call_depth() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "recursive.gak",
        "fn factorial(n: i64) -> i64 {\n    if n <= 1 {\n        return 1\n    }\n    return n * factorial(n - 1)\n}\nprint factorial(6)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"720\n");

    let endless = s.write(
        "endless.gak",
        "fn again(n: i64) -> i64 = again(n)\nprint again(1)\n",
    );
    let built = s.compile(&endless);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let output = Command::new(executable).output().unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("call depth exceeded"));
}

#[test]
fn native_large_frames_probe_stack_pages_in_main_and_recursive_calls() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut program = String::from("fn deep(n: i64) -> i64 {\n");
    for index in 0..1100 {
        program.push_str(&format!("    let slot_{index} = {index}\n"));
    }
    program.push_str("    if n == 0 {\n        return slot_1099\n    }\n    return deep(n - 1) + 1\n}\nprint deep(3)\n");
    let script = s.write("large-frame.gak", &program);
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, b"1102\n");
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_mutual_recursion_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "mutual.gak",
        "fn even(n: i64) -> bool = if n == 0 { true } else { odd(n - 1) }\nfn odd(n: i64) -> bool = if n == 0 { false } else { even(n - 1) }\nprint even(12)\nprint odd(13)\nprint even(13)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"true\ntrue\nfalse\n");
}

#[test]
fn native_recursive_result_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "recursive-result.gak",
        "from std.result import fail, is_error, message, recover\nfn descend(n: i64) -> Result<i64> {\n    if n == 0 {\n        return fail(\"bottom\")\n    }\n    let value: i64 = descend(n - 1)?\n    return value + 1\n}\nprint is_error(descend(3))\nprint message(descend(3))\nprint recover(descend(3), 9)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"true\n"));
    assert!(native.stdout.ends_with(b"bottom\n9\n"));
}

#[test]
fn native_arithmetic_and_loop_limits_fail_closed() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, source, message) in [
        (
            "overflow",
            "print 9223372036854775807 + 1\n",
            "integer overflow",
        ),
        ("division", "print 5 / 0\n", "division by zero"),
        (
            "limit",
            "while true {\n}\n",
            "execution exceeds 1000000 action steps",
        ),
        (
            "function_overflow",
            "fn bump(n: i64) -> i64 = n + 1\nprint bump(9223372036854775807)\n",
            "integer overflow",
        ),
        (
            "function_limit",
            "fn spin() -> i64 {\n    while true {\n    }\n    return 1\n}\nprint spin()\n",
            "execution exceeds 1000000 action steps",
        ),
    ] {
        let script = s.write(&format!("{name}.gak"), source);
        let build = s.compile(&script);
        assert!(
            build.status.success(),
            "{}",
            String::from_utf8_lossy(&build.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(build.stdout).unwrap().trim());
        let result = Command::new(executable).output().unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(message));
    }
}

#[test]
fn native_range_loops_match_vm_across_local_module_and_nested_calls() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let helper = s.write(
        "helper.gak",
        "from std.iter import range as indices\nfn score(start: i64, end: i64) -> i64 {\n    var total: i64 = 0\n    for outer in indices(start, end) {\n        for inner in indices(2) {\n            total = total + outer + inner\n        }\n    }\n    return total\n}\n",
    );
    let script = s.write(
        "range.gak",
        "import helper\nfrom std.iter import range\nvar calls = 0\nvar total = 0\nfn endpoint() -> i64 {\n    calls = calls + 1\n    return 4\n}\nprint helper.score(1, endpoint())\nprint calls\nfor index in range(3, 6) {\n    total = total + index\n}\nfor skipped in range(5, 2) {\n    total = total + 1000\n}\nprint total\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(vm.stdout, b"15\n1\n12\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    fs::remove_file(&script).unwrap();
    fs::remove_file(helper).unwrap();
    assert_eq!(Command::new(executable).output().unwrap().stdout, vm.stdout);
}

#[test]
fn native_list_operations_match_vm_for_empty_text_bytes_and_u64() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "list-operations.gak",
        "from std.list import append, concat, contains, count, index_of\nlet empty: List<str> = []\nlet labels = append(empty, \"blue\")\nlet combined = concat(labels, [\"white\", \"blue\"])\nlet bytes = [hex\"00ff\", hex\"00fe\"]\nlet addresses = [0x8000000000000000u64, 0xffffffffffffffffu64]\nprint count(empty)\nprint count(combined)\nprint contains(combined, \"white\")\nprint index_of(combined, \"blue\")\nprint contains(bytes, hex\"00fe\")\nprint index_of(bytes, hex\"00ff\")\nprint index_of(addresses, 0xffffffffffffffffu64)\nprint contains(addresses, 0u64)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .arg("--engine")
        .arg("vm")
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    assert_eq!(vm.stdout, b"0\n3\ntrue\n0\ntrue\n0\n1\nfalse\n");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_range_rejects_invalid_bounds_and_oversized_sequences_at_runtime() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, call, expected) in [
        (
            "negative-start",
            "range(-1, 2)",
            "range start must not be negative",
        ),
        (
            "negative-end",
            "range(0, -1)",
            "range end must not be negative",
        ),
        ("too-many", "range(0, 100001)", "range exceeds 100000 items"),
    ] {
        let script = s.write(
            &format!("{name}.gak"),
            &format!("from std.iter import range\nfor item in {call} {{\n    print item\n}}\n"),
        );
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .arg("--engine")
            .arg("vm")
            .output()
            .unwrap();
        assert!(!vm.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(expected));
    }
}

#[test]
fn native_compiler_rejects_unknown_standard_modules() {
    let s = Sandbox::new();
    let script = s.write("module.gak", "import std.notimplemented\nprint 42\n");
    let result = s.compile(&script);
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr)
        .contains("unknown standard module std.notimplemented"));
}

#[test]
fn native_asm_decode_matches_vm_and_installs_decoder_sidecar() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "decode.gak",
        "import std.binary\nimport std.asm\nfn inspect(source: Source) -> Instruction = asm.decode(source, 0, 0x1000, 64)\nlet source: Source = binary.snapshot(binary.from_hex(\"75 02 90 c3 90 c3\"))\nlet branch: Instruction = inspect(source)\nprint branch\nprint asm.text(branch)\nprint asm.mnemonic(branch)\nprint asm.flow(branch)\nprint asm.size(branch)\nprint asm.offset(branch)\nprint asm.next(branch)\nprint asm.address(branch)\nprint asm.target(branch)\nprint asm.address_u64(branch)\nprint asm.target_u64(branch)\nprint asm.register_usage_complete(branch)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    assert!(executable.with_file_name(if cfg!(windows) {
        "galeikan_asm.dll"
    } else {
        "libgaleikan_asm.so"
    }).is_file());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);

}

#[test]
fn native_asm_instruction_bytes_and_source_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "instruction-source.gak",
        concat!(
            "import std.binary\nimport std.bytes\nimport std.asm\n",
            "let source = binary.snapshot(binary.from_hex(\"90 75 02 90 c3\"))\n",
            "let branch = asm.decode(source, 1, 0x1001, 64)\n",
            "let view: Source = asm.source(branch)\n",
            "let lines = asm.reachable(source, 0, 0x1000u64, 64, 4)\n",
            "let second = asm.at(lines, 1)\n",
            "print bytes.to_hex(asm.bytes(branch))\n",
            "impact branch\n",
            "print binary.size(view)\n",
            "print binary.sha256(view)\n",
            "print view\n",
            "print bytes.to_hex(binary.extract(view, 0, binary.size(view)))\n",
            "print bytes.to_hex(asm.bytes(second))\n",
            "print binary.sha256(asm.source(second))\n",
            "print asm.source(second)\n",
            "impact second\n",
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&vm.stdout),
    );
}

#[test]
fn native_asm_entry_matches_vm_for_executable_pe_and_elf() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let section = 0x80 + 4 + 20 + 0xf0;
    let payload = section + 40;
    let mut pe = vec![0_u8; payload + 12];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0xa8..0xac].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section..section + 5].copy_from_slice(b".text");
    pe[section + 8..section + 12].copy_from_slice(&7_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&7_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&(payload as u32).to_le_bytes());
    pe[section + 36..section + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
    pe[payload..payload + 5].copy_from_slice(b"\xe8\x02\0\0\0");
    pe[payload + 5..payload + 7].copy_from_slice(b"\x90\x90");

    let mut elf = vec![0_u8; 0x110];
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]);
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1_u32.to_le_bytes());
    elf[68..72].copy_from_slice(&5_u32.to_le_bytes());
    elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0x401000_u64.to_le_bytes());
    elf[96..104].copy_from_slice(&7_u64.to_le_bytes());
    elf[104..112].copy_from_slice(&7_u64.to_le_bytes());
    elf[0x100..0x105].copy_from_slice(b"\xe8\x02\0\0\0");
    elf[0x105..0x107].copy_from_slice(b"\x90\x90");

    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let script = s.write(
        "entry.gak",
        &format!(
            "import std.binary\nimport std.formats\nimport std.asm\nimport std.bytes\nlet pe = formats.probe(binary.snapshot(binary.from_hex(\"{}\")))\nlet elf = formats.probe(binary.snapshot(binary.from_hex(\"{}\")))\nlet pe_instruction = asm.entry(pe)\nlet elf_instruction = asm.entry(elf)\nlet pe_linear = asm.linear(pe, 3)\nlet elf_linear = asm.linear(elf, 3)\nlet pe_reachable = asm.reachable_entry(pe, 3)\nlet elf_reachable = asm.reachable_entry(elf, 3)\nlet pe_function = asm.function_entry(pe, 3)\nlet elf_function = asm.function_entry(elf, 3)\nprint asm.count(pe_function)\nprint asm.count(elf_function)\nprint asm.offset(pe_instruction)\nprint asm.address_u64(pe_instruction)\nprint asm.target_u64(pe_instruction)\nprint bytes.to_hex(asm.bytes(pe_instruction))\nprint asm.source(pe_instruction)\nprint pe_instruction\nprint asm.offset(elf_instruction)\nprint asm.address_u64(elf_instruction)\nprint asm.target_u64(elf_instruction)\nprint bytes.to_hex(asm.bytes(elf_instruction))\nprint asm.source(elf_instruction)\nprint elf_instruction\nprint asm.count(pe_linear)\nprint asm.count(elf_linear)\nprint asm.count(pe_reachable)\nprint asm.count(elf_reachable)\nprint asm.block_count(pe_linear)\nprint asm.offset(asm.at(pe_linear, 1))\nprint asm.source(asm.at(pe_reachable, 0))\nprint asm.source(asm.at(elf_reachable, 0))\nfor instruction in pe_linear {{\n    print asm.mnemonic(instruction)\n}}\n",
            hex(&pe), hex(&elf)
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);

    let display_script = s.write(
        "disassembly-display.gak",
        &format!(
            "import std.binary\nimport std.formats\nimport std.asm\nlet pe = formats.probe(binary.snapshot(binary.from_hex(\"{}\")))\nlet elf = formats.probe(binary.snapshot(binary.from_hex(\"{}\")))\nlet pe_linear = asm.linear(pe, 3)\nlet elf_linear = asm.linear(elf, 3)\nlet pe_reachable = asm.reachable_entry(pe, 3)\nlet elf_reachable = asm.reachable_entry(elf, 3)\nprint pe_linear\nimpact pe_linear\nprint elf_linear\nimpact elf_linear\nprint pe_reachable\nimpact pe_reachable\nprint elf_reachable\nimpact elf_reachable\nimpact asm.entry(pe)\nimpact asm.entry(elf)\n",
            hex(&pe), hex(&elf)
        ),
    );
    let display_vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&display_script).args(["--engine", "vm"]).output().unwrap();
    assert!(display_vm.status.success(), "{}", String::from_utf8_lossy(&display_vm.stderr));
    let display_built = s.compile(&display_script);
    assert!(display_built.status.success(), "{}", String::from_utf8_lossy(&display_built.stderr));
    let display_executable = PathBuf::from(String::from_utf8(display_built.stdout).unwrap().trim());
    let display_native = Command::new(display_executable).output().unwrap();
    assert!(display_native.status.success(), "{}", String::from_utf8_lossy(&display_native.stderr));
    assert_eq!(display_native.stdout, display_vm.stdout);

    let mut pe_noexec = pe.clone();
    pe_noexec[section + 36..section + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
    let mut elf_noexec = elf.clone();
    elf_noexec[68..72].copy_from_slice(&4_u32.to_le_bytes());
    let mut elf_other_machine = elf.clone();
    elf_other_machine[18..20].copy_from_slice(&183_u16.to_le_bytes());
    for (name, bytes, expected) in [
        ("pe-noexec.gak", pe_noexec, "PE entry section is not executable"),
        ("elf-noexec.gak", elf_noexec, "ELF entry load segment is not executable"),
        ("elf-other-machine.gak", elf_other_machine,
         "asm.entry supports only matching little-endian x86 PE/ELF images"),
    ] {
        let invalid = s.write(name, &format!(
            "import std.binary\nimport std.formats\nimport std.asm\nlet report = formats.probe(binary.snapshot(binary.from_hex(\"{}\")))\nprint asm.entry(report)\n",
            hex(&bytes)
        ));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&invalid).args(["--engine", "vm"]).output().unwrap();
        assert!(!vm.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(expected));
        let built = s.compile(&invalid);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
    }
}

#[test]
fn native_asm_preserves_u64_addresses_and_decoder_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let high = s.write(
        "high.gaks",
        "import std.binary\nimport std.asm\nlet source = binary.snapshot(binary.from_hex(\"75 02 90 c3\"))\nlet branch: Instruction = asm.decode_u64(source, 0, 0x8000000000000000u64, 64)\nprint asm.address_u64(branch)\nprint asm.target_u64(branch)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&high)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    let built = s.compile(&high);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(vm.status.success());
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);

    for (name, expression, expected) in [
        (
            "bad-bitness.gak",
            "asm.decode(binary.snapshot(binary.from_hex(\"90\")), 0, 8)",
            "x86 bitness must be 16, 32, or 64",
        ),
        (
            "missing-target.gak",
            "asm.target(asm.decode(binary.snapshot(binary.from_hex(\"90\")), 0, 64))",
            "instruction has no direct branch target",
        ),
        (
            "negative-address.gak",
            "asm.decode(binary.snapshot(binary.from_hex(\"90\")), 0, -1, 64)",
            "instruction address must be nonnegative",
        ),
    ] {
        let script = s.write(
            name,
            &format!("import std.binary\nimport std.asm\nprint {expression}\n"),
        );
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
    }
}

#[test]
fn native_asm_reachable_matches_vm_blocks_and_bounds() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "reachable.gak",
        concat!(
            "import std.binary\nimport std.asm\nimport std.list\n",
            "let source = binary.snapshot(binary.from_hex(\"75 03 90 c3 90 c3\"))\n",
            "let lines: Disassembly = asm.reachable(source, 0, 0x8000000000000000u64, 64, 4)\n",
            "let edges: List<u64> = asm.successors(asm.at(lines, 0))\n",
            "let block_edges: List<u64> = asm.block_successors(lines, 0)\n",
            "let direct: List<u64> = asm.block_path(lines, 0, 2)\n",
            "let incoming: List<u64> = asm.xrefs(lines, 0x8000000000000005u64)\n",
            "let loop_source = binary.snapshot(binary.from_hex(\"90 75 01 c3 eb fa\"))\n",
            "let loop_lines: Disassembly = asm.reachable(loop_source, 0, 0x9000u64, 64, 4)\n",
            "let loop_body: List<u64> = asm.block_natural_loop(loop_lines, 0, 0, 2)\n",
            "print asm.count(lines)\nprint asm.block_count(lines)\nprint asm.overlap_count(lines)\n",
            "print asm.block_start(lines, 0)\nprint asm.block_end(lines, 0)\n",
            "print asm.block_instruction_count(lines, 0)\nprint asm.block_unresolved(lines, 0)\n",
            "print asm.mnemonic(asm.at(lines, 0))\nprint asm.address_u64(asm.at(lines, 3))\n",
            "print asm.overlap_at(lines, 0)\nprint list.count(edges)\nprint edges[0]\nprint edges[1]\n",
            "print block_edges[1]\nprint list.count(incoming)\nprint incoming[0]\n",
            "print list.count(direct)\nprint direct[0]\nprint direct[1]\n",
            "print list.count(asm.block_path(lines, 1, 2))\n",
            "print asm.block_path(lines, 2, 2)[0]\n",
            "print asm.block_dominators(lines, 0, 1)[0]\n",
            "print asm.block_dominators(lines, 0, 1)[1]\n",
            "print list.count(asm.block_dominators(lines, 1, 2))\n",
            "print asm.block_dominators(lines, 2, 2)[0]\n",
            "print list.count(asm.call_targets(lines))\nprint list.count(asm.data_refs(lines))\n",
            "print list.count(asm.data_xrefs(lines, 0u64))\n",
            "for instruction in lines {\n    print asm.mnemonic(instruction)\n}\n",
            "print lines\nimpact lines\n",
            "print list.count(loop_body)\nprint loop_body[0]\nprint loop_body[1]\n",
            "print list.count(asm.block_natural_loop(loop_lines, 0, 0, 1))\n",
            "print list.count(asm.block_predecessors(loop_lines, 0))\n",
            "print asm.block_predecessors(loop_lines, 0)[0]\n",
            "print list.count(asm.block_predecessors(lines, 0))\n",
            "print list.count(asm.block_scc(loop_lines, 0))\n",
            "print asm.block_scc(loop_lines, 0)[0]\n",
            "print asm.block_scc(loop_lines, 0)[1]\n",
            "print list.count(asm.block_scc(lines, 2))\n",
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let ast = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "ast"])
        .output()
        .unwrap();
    assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
    assert_eq!(ast.stdout, vm.stdout);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
    assert!(vm.stdout.ends_with(b"2\n36864\n36868\n0\n1\n36868\n0\n2\n36864\n36868\n1\n"));

    for (name, body, expected) in [
        (
            "reachable-count.gaks",
            "let lines = asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 0)\nprint asm.count(lines)",
            "instruction count must be between 1 and 10000",
        ),
        (
            "reachable-offset.gak",
            "let lines = asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 1, 0u64, 64, 1)\nprint asm.count(lines)",
            "reachable entry offset out of bounds",
        ),
        (
            "reachable-at.gak",
            "print asm.at(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 1)",
            "instruction index out of range",
        ),
        (
            "reachable-path.gak",
            "print asm.block_path(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 0, 1)",
            "block index out of range",
        ),
        (
            "reachable-dominators.gak",
            "print asm.block_dominators(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 0, 1)",
            "block index out of range",
        ),
        (
            "reachable-predecessors.gak",
            "print asm.block_predecessors(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 1)",
            "block index out of range",
        ),
        (
            "reachable-scc.gak",
            "print asm.block_scc(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 1)",
            "block index out of range",
        ),
        (
            "reachable-natural-loop.gak",
            "print asm.block_natural_loop(asm.reachable(binary.snapshot(binary.from_hex(\"90\")), 0, 0u64, 64, 1), 0, 0, 1)",
            "block index out of range",
        ),
    ] {
        let script = s.write(name, &format!("import std.binary\nimport std.asm\n{body}\n"));
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
    }
}

#[test]
fn native_instruction_and_disassembly_lists_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "analysis.gaks",
        concat!(
            "import std.binary\nimport std.asm\n",
            "from std.list import count\nfrom std.result import ok, recover, is_error\n",
            "fn instructions(lines: Disassembly) -> Result<List<Instruction>> = ok([asm.at(lines, 0), asm.at(lines, 1)])\n",
            "fn preserve(items: List<Disassembly>) -> Result<List<Disassembly>> = ok(items)\n",
            "let source = binary.snapshot(binary.from_hex(\"90 c3\"))\n",
            "let decoded: Disassembly = asm.reachable(source, 0, 0u64, 64, 2)\n",
            "let stored: List<Instruction> = recover(instructions(decoded), [])\n",
            "let series: List<Disassembly> = recover(preserve([decoded]), [])\n",
            "print count(stored)\nprint asm.mnemonic(stored[1])\n",
            "print asm.block_count(series[0])\nprint is_error(instructions(decoded))\n",
            "for item in stored {\n    print asm.mnemonic(item)\n}\n",
        ),
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"2\nret\n1\nfalse\nnop\nret\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_asm_register_flags_and_block_instruction_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "registers.gaks",
        concat!(
            "import std.binary\nimport std.asm\nimport std.list\n",
            "let source = binary.snapshot(binary.from_hex(\"48 89 d8 48 01 d8 75 01 90 c3\"))\n",
            "let mov = asm.decode(source, 0, 0x1000, 64)\n",
            "let add = asm.decode(source, 3, 0x1003, 64)\n",
            "let branch = asm.decode(source, 6, 0x1006, 64)\n",
            "let fxsave = asm.decode(binary.snapshot(binary.from_hex(\"0f ae 00\")), 0, 64)\n",
            "let lines = asm.reachable(source, 0, 0x1000u64, 64, 5)\n",
            "let reads: List<str> = asm.register_reads(add)\n",
            "let writes: List<str> = asm.register_writes(add)\n",
            "let modified: List<str> = asm.flags_modified(add)\n",
            "print asm.register_reads(mov)[0]\nprint asm.register_writes(mov)[0]\n",
            "print list.count(reads)\nprint reads[0]\nprint reads[1]\nprint writes[0]\n",
            "print list.count(modified)\nprint modified[0]\n",
            "print asm.flags_read(branch)[0]\n",
            "print list.count(asm.flags_modified(mov))\n",
            "print asm.register_usage_complete(mov)\n",
            "print asm.register_usage_complete(fxsave)\n",
            "print asm.mnemonic(asm.block_instruction(lines, 0, 1))\n",
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);

    for (name, expression, expected) in [
        (
            "block-index.gak",
            "asm.block_instruction(lines, 9, 0)",
            "block index out of range",
        ),
        (
            "block-within.gak",
            "asm.block_instruction(lines, 0, 9)",
            "block instruction index out of range",
        ),
    ] {
        let source = format!(
            "import std.binary\nimport std.asm\nlet lines = asm.reachable(binary.snapshot(binary.from_hex(\"90 c3\")), 0, 0u64, 64, 2)\nprint {expression}\n"
        );
        let script = s.write(name, &source);
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
    }
}

#[test]
fn native_asm_memory_and_stack_effects_match_interpreters() {
    let s = Sandbox::new();
    let script = s.write(
        "memory-effects.gak",
        r#"import std.binary
import std.asm
from std.result import is_error
let code = binary.snapshot(binary.from_hex("48 8b 43 08 48 89 43 08 48 01 03 50 c3 48 83 c4 08"))
let load = asm.decode(code, 0, 64)
let store = asm.decode(code, 4, 64)
let update = asm.decode(code, 8, 64)
let push = asm.decode(code, 11, 64)
let ret = asm.decode(code, 12, 64)
let explicit = asm.decode(code, 13, 64)
let fxsave = asm.decode(binary.snapshot(binary.from_hex("0f ae 00")), 0, 64)
let indexed = asm.decode(binary.snapshot(binary.from_hex("48 8b 44 8b 20")), 0, 64)
let lea = asm.decode(binary.snapshot(binary.from_hex("48 8d 44 8b 20")), 0, 64)
fn bad_index() -> Result<str> = asm.memory_access_kind(indexed, 1)
fn negative_index() -> Result<str> = asm.memory_access_kind(indexed, -1)
print asm.memory_read(load)
print asm.memory_write(load)
print asm.memory_read(store)
print asm.memory_write(store)
print asm.memory_read(update)
print asm.memory_write(update)
print asm.memory_write(push)
print asm.implicit_stack_delta(push)
print asm.memory_read(ret)
print asm.implicit_stack_delta(ret)
print asm.implicit_stack_delta(explicit)
print asm.memory_usage_complete(fxsave)
print asm.memory_access_count(indexed)
print asm.memory_access_index(load, 0) == ""
print asm.memory_access_kind(update, 0)
print asm.memory_access_kind(indexed, 0)
print asm.memory_access_segment(indexed, 0)
print asm.memory_access_base(indexed, 0)
print asm.memory_access_index(indexed, 0)
print asm.memory_access_scale(indexed, 0)
print asm.memory_access_displacement_u64(indexed, 0)
print asm.memory_access_displacement_i64(push, 0)
print asm.memory_access_size(indexed, 0)
print asm.memory_access_count(lea)
print is_error(bad_index())
print is_error(negative_index())
"#,
    );
    let expected = b"true\nfalse\nfalse\ntrue\ntrue\ntrue\ntrue\n-8\ntrue\n8\n0\nfalse\n1\ntrue\nread_write\nread\nds\nrbx\nrcx\n4\n32\n-8\n8\n0\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_asm_explicit_operands_match_interpreters() {
    let s = Sandbox::new();
    let script = s.write(
        "operands.gak",
        r#"import std.binary
import std.asm
from std.result import is_error
let mov = asm.decode(binary.snapshot(binary.from_hex("48 b8 ff ff ff ff ff ff ff ff")), 0, 64)
let add = asm.decode(binary.snapshot(binary.from_hex("48 83 c0 ff")), 0, 64)
let load = asm.decode(binary.snapshot(binary.from_hex("48 8b 43 08")), 0, 64)
let lea = asm.decode(binary.snapshot(binary.from_hex("48 8d 43 08")), 0, 64)
let call = asm.decode(binary.snapshot(binary.from_hex("e8 01 00 00 00")), 0, 64)
let nop = asm.decode(binary.snapshot(binary.from_hex("90")), 0, 64)
fn bad_index() -> Result<str> = asm.operand_kind(load, 2)
fn negative_index() -> Result<str> = asm.operand_kind(load, -1)
fn wrong_register() -> Result<str> = asm.operand_register(load, 1)
fn wrong_immediate() -> Result<u64> = asm.operand_immediate_u64(load, 1)
print asm.operand_count(mov)
print asm.operand_kind(mov, 0)
print asm.operand_register(mov, 0)
print asm.operand_kind(mov, 1)
print asm.operand_immediate_u64(mov, 1)
print asm.operand_immediate_i64(add, 1)
print asm.operand_kind(load, 1)
print asm.operand_kind(call, 0)
print asm.operand_count(nop)
print asm.operand_access(mov, 0)
print asm.operand_access(mov, 1)
print asm.operand_access(add, 0)
print asm.operand_access(load, 1)
print asm.operand_access(lea, 1)
print is_error(bad_index())
print is_error(negative_index())
print is_error(wrong_register())
print is_error(wrong_immediate())
"#,
    );
    let expected = b"2\nregister\nrax\nimmediate\n18446744073709551615\n-1\nmemory\nnear_branch\n0\nwrite\nread\nread_write\nread\nno_mem_access\ntrue\ntrue\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_compiler_removes_temporary_c_helpers_after_success_and_failure() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "scratch.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, kind\nfrom std.text import length\nprint length(kind(probe(analyze(\"unused.bin\", 64))))\n",
    );
    let compile = |path: &str| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("compile")
            .arg(&script)
            .env("PATH", path)
            .output()
            .unwrap()
    };
    let current_path = std::env::var("PATH").unwrap();
    let built = compile(&current_path);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    assert!(executable.is_file());
    let assembly = script.with_extension(if cfg!(windows) {
        "gak.win64.S"
    } else {
        "gak.linux64.S"
    });
    assert!(!assembly.exists(), "default compilation left an assembly sidecar");
    let stale = || {
        fs::read_dir(&s.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| {
                name.starts_with("galeikan-native-")
                    || name.contains(".native_") && name.ends_with(".c")
            })
            .collect::<Vec<_>>()
    };
    assert!(
        stale().is_empty(),
        "temporary build files remain: {:?}",
        stale()
    );

    let failed = compile("");
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cannot start gcc"));
    assert!(
        stale().is_empty(),
        "temporary build files remain: {:?}",
        stale()
    );
    assert!(executable.is_file());
    assert!(!assembly.exists(), "failed compilation left an assembly sidecar");
    let failed_emit = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .arg("--emit-asm")
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!failed_emit.status.success());
    assert!(!assembly.exists(), "failed assembly build left a sidecar");
    let emitted = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .arg("--emit-asm")
        .output()
        .unwrap();
    assert!(emitted.status.success(), "{}", String::from_utf8_lossy(&emitted.stderr));
    assert!(fs::metadata(&assembly).unwrap().len() > 0);
    assert!(stale().is_empty());
    let original_assembly = fs::read(&assembly).unwrap();
    fs::write(&script, "print 7\n").unwrap();
    let failed_emit = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .arg("--emit-asm")
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!failed_emit.status.success());
    assert_eq!(fs::read(&assembly).unwrap(), original_assembly);
    assert!(stale().is_empty());
    let updated = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .arg("--emit-asm")
        .output()
        .unwrap();
    assert!(updated.status.success(), "{}", String::from_utf8_lossy(&updated.stderr));
    assert_ne!(fs::read(&assembly).unwrap(), original_assembly);
    assert_eq!(Command::new(&executable).output().unwrap().stdout, b"7\n");
    assert!(stale().is_empty());
}

#[test]
#[cfg(target_os = "linux")]
fn native_compiler_preserves_previous_output_after_failed_link() {
    use std::os::unix::fs::PermissionsExt;

    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write("main.gak", "print 42\n");
    let first = s.compile(&script);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    let executable = PathBuf::from(String::from_utf8(first.stdout).unwrap().trim());
    let original = fs::read(&executable).unwrap();

    let shim_dir = s.0.join("shim");
    fs::create_dir(&shim_dir).unwrap();
    let fake_gcc = shim_dir.join("gcc");
    let fake_source = "#!/bin/sh\nwhile [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = '-o' ]; then\n    shift\n    printf 'rejected output' > \"$1\"\n    exit 1\n  fi\n  shift\ndone\nexit 1\n";
    fs::write(
        &fake_gcc,
        fake_source,
    )
    .unwrap();
    fs::set_permissions(&fake_gcc, fs::Permissions::from_mode(0o755)).unwrap();
    let failed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .env("PATH", &shim_dir)
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("native link failed"));
    assert_eq!(fs::read(&executable).unwrap(), original);
    fs::write(&fake_gcc, fake_source.replace("exit 1", "exit 0")).unwrap();
    let rejected = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .env("PATH", &shim_dir)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("native output format verification failed"));
    assert_eq!(fs::read(&executable).unwrap(), original);
    fs::write(
        &fake_gcc,
        "#!/bin/sh\ni=0\nwhile [ \"$i\" -lt 4000 ]; do\n  printf '0123456789abcdef0123456789abcdef\\n' >&2\n  i=$((i+1))\ndone\nexit 1\n",
    )
    .unwrap();
    let noisy = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .env("PATH", &shim_dir)
        .output()
        .unwrap();
    assert!(!noisy.status.success());
    assert!(noisy.stderr.starts_with(b"native link failed:"));
    assert!(noisy.stderr.len() <= 4200);
    assert_eq!(fs::read(&executable).unwrap(), original);
    let run = Command::new(&executable).output().unwrap();
    assert!(run.status.success());
    assert_eq!(run.stdout, b"42\n");
    fs::write(&script, "print 43\n").unwrap();
    let updated = s.compile(&script);
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    let run = Command::new(&executable).output().unwrap();
    assert!(run.status.success());
    assert_eq!(run.stdout, b"43\n");
    assert!(!fs::read_dir(&s.0)
        .unwrap()
        .any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with("galeikan-native-")));
}

#[test]
#[cfg(target_os = "windows")]
fn native_compiler_replaces_previous_windows_output_and_preserves_it_on_failure() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write("main.gak", "print 42\n");
    let first = s.compile(&script);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(first.stdout).unwrap().trim());
    assert_eq!(Command::new(&executable).output().unwrap().stdout, b"42\n");
    let original = fs::read(&executable).unwrap();

    fs::write(&script, "print 43\n").unwrap();
    let failed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("compile")
        .arg(&script)
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cannot start gcc"));
    assert_eq!(fs::read(&executable).unwrap(), original);

    let updated = s.compile(&script);
    assert!(
        updated.status.success(),
        "{}",
        String::from_utf8_lossy(&updated.stderr)
    );
    assert_eq!(Command::new(&executable).output().unwrap().stdout, b"43\n");
    assert!(!fs::read_dir(&s.0)
        .unwrap()
        .any(|entry| entry.unwrap().file_name().to_string_lossy().starts_with("galeikan-native-")));
}

#[test]
fn native_elf32_rel_and_rela_match_vm_in_both_byte_orders() {
    if !gcc_available() {
        return;
    }
    fn put16(bytes: &mut [u8], at: usize, value: u16, big: bool) {
        bytes[at..at + 2].copy_from_slice(&if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }
    fn put32(bytes: &mut [u8], at: usize, value: u32, big: bool) {
        bytes[at..at + 4].copy_from_slice(&if big {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        });
    }
    let s = Sandbox::new();
    let file = s.0.join("relocations32.elf");
    let script = s.write(
        "elf32_relocations.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, relocation_count, relocation_location, relocation_address, relocation_address_u64, relocation_type, relocation_kind, relocation_summary, relocation_symbol, relocation_addend\nfrom std.result import is_error, recover\nlet report: Format = probe(analyze(\"relocations32.elf\", 4096))\nfn addend() -> Result<i64> = relocation_addend(report, 0)\nprint relocation_count(report)\nprint relocation_location(report)\nprint relocation_summary(report, 0)\nprint relocation_address(report, 0)\nprint relocation_address_u64(report, 0)\nprint relocation_type(report, 0)\nprint relocation_kind(report, 0)\nprint relocation_symbol(report, 0)\nprint is_error(addend())\nprint recover(addend(), 0)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for big in [false, true] {
        for rela in [false, true] {
            for (machine, kind, expected) in
                [(3u16, 1u32, "R_386_32"), (40u16, 2u32, "R_ARM_ABS32")]
            {
                let mut bytes = vec![0u8; 0x200];
                bytes[..4].copy_from_slice(b"\x7fELF");
                bytes[4..7].copy_from_slice(&[1, if big { 2 } else { 1 }, 1]);
                put16(&mut bytes, 16, 1, big);
                put16(&mut bytes, 18, machine, big);
                put32(&mut bytes, 20, 1, big);
                put32(&mut bytes, 32, 0x80, big);
                put16(&mut bytes, 40, 52, big);
                put16(&mut bytes, 46, 40, big);
                put16(&mut bytes, 48, 2, big);
                let section = 0xa8;
                let entry_size = if rela { 12 } else { 8 };
                put32(&mut bytes, section + 4, if rela { 4 } else { 9 }, big);
                put32(&mut bytes, section + 16, 0x150, big);
                put32(&mut bytes, section + 20, entry_size, big);
                put32(&mut bytes, section + 36, entry_size, big);
                put32(&mut bytes, 0x150, 0x10, big);
                put32(&mut bytes, 0x154, (2 << 8) | kind, big);
                if rela {
                    put32(&mut bytes, 0x158, u32::MAX - 3, big);
                }
                fs::write(&file, bytes).unwrap();
                let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
                    .arg("run")
                    .arg(&script)
                    .args(["--engine", "vm", "--allow-read"])
                    .arg(&s.0)
                    .output()
                    .unwrap();
                let native = Command::new(&executable)
                    .arg("--allow-read")
                    .arg(&s.0)
                    .output()
                    .unwrap();
                assert!(
                    vm.status.success(),
                    "{}",
                    String::from_utf8_lossy(&vm.stderr)
                );
                assert!(
                    native.status.success(),
                    "{}",
                    String::from_utf8_lossy(&native.stderr)
                );
                assert_eq!(native.stdout, vm.stdout);
                let output = String::from_utf8_lossy(&native.stdout);
                assert!(output.starts_with("1\nsection_offset\n"));
                assert!(output.contains(expected));
                assert!(output.ends_with(if rela { "false\n-4\n" } else { "true\n0\n" }));
            }
        }
    }
}

#[test]
fn native_elf_relr_matches_vm_with_sections_dynamic_tags_and_bitmap_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut bytes = vec![0u8; 0x500];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400100u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&0x300u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&0x300u64.to_le_bytes());
    bytes[120..124].copy_from_slice(&2u32.to_le_bytes());
    bytes[128..136].copy_from_slice(&0x120u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&0x400120u64.to_le_bytes());
    bytes[152..160].copy_from_slice(&64u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&64u64.to_le_bytes());
    for (index, (tag, value)) in [(36u64, 0x400280u64), (35, 24), (37, 8), (0, 0)]
        .into_iter()
        .enumerate()
    {
        let at = 0x120 + index * 16;
        bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    for (index, entry) in [0x405000u64, 0b1011, 0b101].into_iter().enumerate() {
        let at = 0x280 + index * 8;
        bytes[at..at + 8].copy_from_slice(&entry.to_le_bytes());
    }
    let file = s.0.join("relr.elf");
    let script = s.write(
        "relr.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, relocation_count, relocation_location, relocation_address, relocation_kind, relocation_summary, relocation_type, relocation_symbol\nfrom std.iter import range\nfrom std.result import is_error, message\nlet report: Format = probe(analyze(\"relr.elf\", 4096))\nfn missing_type() -> Result<i64> = relocation_type(report, 0)\nfn missing_symbol() -> Result<i64> = relocation_symbol(report, 0)\nprint relocation_count(report)\nprint relocation_location(report)\nfor index in range(relocation_count(report)) {\n    print relocation_summary(report, index)\n    print relocation_address(report, index)\n    print relocation_kind(report, index)\n}\nprint is_error(missing_type())\nprint message(missing_type())\nprint is_error(missing_symbol())\nprint message(missing_symbol())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    for section in [false, true] {
        let mut variant = bytes.clone();
        if section {
            variant[40..48].copy_from_slice(&0x300u64.to_le_bytes());
            variant[58..60].copy_from_slice(&64u16.to_le_bytes());
            variant[60..62].copy_from_slice(&2u16.to_le_bytes());
            variant[0x344..0x348].copy_from_slice(&19u32.to_le_bytes());
            variant[0x358..0x360].copy_from_slice(&0x280u64.to_le_bytes());
            variant[0x360..0x368].copy_from_slice(&24u64.to_le_bytes());
            variant[0x378..0x380].copy_from_slice(&8u64.to_le_bytes());
        }
        fs::write(&file, variant).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(
            vm.status.success(),
            "{}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout);
        let output = String::from_utf8_lossy(&native.stdout);
        assert!(output.starts_with("4\nva\nRELR_RELATIVE @ va 0x405000\n"));
        assert!(output.contains("RELR_RELATIVE @ va 0x405208\n"));
        assert!(output.ends_with("true\nRELR relocation has no raw type code\ntrue\nRELR relocation has no symbol index\n"));
    }
    let mut malformed = bytes.clone();
    malformed[0x280..0x288].copy_from_slice(&3u64.to_le_bytes());
    fs::write(&file, malformed).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("ELF RELR bitmap without address"));
    assert!(String::from_utf8_lossy(&native.stderr).contains("ELF RELR bitmap without address"));
}

#[test]
fn elf_build_ids_match_ast_vm_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut bytes = vec![0_u8; 0x200];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&20_u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&20_u64.to_le_bytes());
    bytes[0x100..0x104].copy_from_slice(&4_u32.to_le_bytes());
    bytes[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
    bytes[0x108..0x10c].copy_from_slice(&3_u32.to_le_bytes());
    bytes[0x10c..0x110].copy_from_slice(b"GNU\0");
    bytes[0x110..0x114].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let mut big = vec![0_u8; 0x200];
    big[..4].copy_from_slice(b"\x7fELF");
    big[4..7].copy_from_slice(&[1, 2, 1]);
    big[16..18].copy_from_slice(&2_u16.to_be_bytes());
    big[18..20].copy_from_slice(&3_u16.to_be_bytes());
    big[20..24].copy_from_slice(&1_u32.to_be_bytes());
    big[28..32].copy_from_slice(&52_u32.to_be_bytes());
    big[40..42].copy_from_slice(&52_u16.to_be_bytes());
    big[42..44].copy_from_slice(&32_u16.to_be_bytes());
    big[44..46].copy_from_slice(&1_u16.to_be_bytes());
    big[52..56].copy_from_slice(&4_u32.to_be_bytes());
    big[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
    big[68..72].copy_from_slice(&20_u32.to_be_bytes());
    big[72..76].copy_from_slice(&20_u32.to_be_bytes());
    big[0x100..0x104].copy_from_slice(&4_u32.to_be_bytes());
    big[0x104..0x108].copy_from_slice(&4_u32.to_be_bytes());
    big[0x108..0x10c].copy_from_slice(&3_u32.to_be_bytes());
    big[0x10c..0x110].copy_from_slice(b"GNU\0");
    big[0x110..0x114].copy_from_slice(&[0x01, 0x23, 0x45, 0x67]);
    let file = s.0.join("notes.elf");
    let script = s.write(
        "elf-build-id.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, build_id\nprint build_id(probe(analyze(\"notes.elf\", 4096)))\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (name, variant, expected) in [
        ("program note", bytes.clone(), Ok("deadbeef\n")),
        ("big-endian ELF32", big, Ok("01234567\n")),
        (
            "without note",
            {
                let mut variant = bytes.clone();
                variant[64..68].copy_from_slice(&0_u32.to_le_bytes());
                variant
            },
            Ok("\n"),
        ),
        (
            "duplicate section",
            {
                let mut variant = bytes.clone();
                variant[40..48].copy_from_slice(&0x140_u64.to_le_bytes());
                variant[58..60].copy_from_slice(&64_u16.to_le_bytes());
                variant[60..62].copy_from_slice(&2_u16.to_le_bytes());
                variant[0x184..0x188].copy_from_slice(&7_u32.to_le_bytes());
                variant[0x198..0x1a0].copy_from_slice(&0x100_u64.to_le_bytes());
                variant[0x1a0..0x1a8].copy_from_slice(&20_u64.to_le_bytes());
                variant
            },
            Ok("deadbeef\n"),
        ),
        (
            "section note without program note",
            {
                let mut variant = bytes.clone();
                variant[64..68].copy_from_slice(&0_u32.to_le_bytes());
                variant[40..48].copy_from_slice(&0x140_u64.to_le_bytes());
                variant[58..60].copy_from_slice(&64_u16.to_le_bytes());
                variant[60..62].copy_from_slice(&2_u16.to_le_bytes());
                variant[0x184..0x188].copy_from_slice(&7_u32.to_le_bytes());
                variant[0x198..0x1a0].copy_from_slice(&0x100_u64.to_le_bytes());
                variant[0x1a0..0x1a8].copy_from_slice(&20_u64.to_le_bytes());
                variant
            },
            Ok("deadbeef\n"),
        ),
        (
            "truncated header",
            {
                let mut variant = bytes.clone();
                variant[96..104].copy_from_slice(&11_u64.to_le_bytes());
                variant
            },
            Err("truncated ELF note header"),
        ),
        (
            "truncated note",
            {
                let mut variant = bytes.clone();
                variant[96..104].copy_from_slice(&19_u64.to_le_bytes());
                variant
            },
            Err("truncated ELF note data"),
        ),
        (
            "oversized build ID",
            {
                let mut variant = bytes.clone();
                variant[96..104].copy_from_slice(&84_u64.to_le_bytes());
                variant[0x104..0x108].copy_from_slice(&65_u32.to_le_bytes());
                variant[0x110..0x151].fill(0xaa);
                variant
            },
            Err("ELF build ID exceeds 64 bytes"),
        ),
        (
            "conflicting notes",
            {
                let mut variant = bytes.clone();
                variant[56..58].copy_from_slice(&2_u16.to_le_bytes());
                variant[0x78..0x7c].copy_from_slice(&4_u32.to_le_bytes());
                variant[0x80..0x88].copy_from_slice(&0x120_u64.to_le_bytes());
                variant[0x98..0xa0].copy_from_slice(&20_u64.to_le_bytes());
                variant[0xa0..0xa8].copy_from_slice(&20_u64.to_le_bytes());
                let note = variant[0x100..0x114].to_vec();
                variant[0x120..0x134].copy_from_slice(&note);
                variant[0x130] = 0xaa;
                variant
            },
            Err("conflicting ELF build IDs"),
        ),
    ] {
        fs::write(&file, variant).unwrap();
        let run = |engine: &str| {
            Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", engine, "--allow-read"])
                .arg(&s.0)
                .output()
                .unwrap()
        };
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap();
        assert_eq!(ast.status.success(), vm.status.success(), "{name}");
        assert_eq!(native.status.success(), vm.status.success(), "{name}");
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        match expected {
            Ok(output) => assert_eq!(vm.stdout, output.as_bytes(), "{name}"),
            Err(error) => {
                assert!(
                    String::from_utf8_lossy(&vm.stderr).contains(error),
                    "{name}"
                );
                assert_eq!(native.stderr, vm.stderr, "{name}");
            }
        }
    }
}

#[test]
fn elf_notes_match_ast_vm_and_native() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let mut bytes = vec![0_u8; 0x200];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&20_u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&20_u64.to_le_bytes());
    bytes[0x100..0x104].copy_from_slice(&4_u32.to_le_bytes());
    bytes[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
    bytes[0x108..0x10c].copy_from_slice(&3_u32.to_le_bytes());
    bytes[0x10c..0x110].copy_from_slice(b"GNU\0");
    bytes[0x110..0x114].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let file = s.0.join("notes.elf");
    let script = s.write(
        "elf-notes.gak",
        "requires { file.read }\nimport std.binary\nimport std.formats\nlet report = formats.probe(binary.analyze(\"notes.elf\", 4096))\nprint formats.note_count(report)\nprint formats.note_name(report, 0)\nprint formats.note_type_u64(report, 0)\nprint formats.note_offset_u64(report, 0)\nprint formats.note_size(report, 0)\nprint binary.sha256(formats.note_data(report, 0))\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let expected = "1\nGNU\n3\n272\n4\n5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953\n";
    for (name, variant, expected_output, error) in [
        ("program note", bytes.clone(), Some(expected), None),
        ("big-endian ELF32", {
            let mut v = vec![0_u8; 0x200];
            v[..4].copy_from_slice(b"\x7fELF");
            v[4..7].copy_from_slice(&[1, 2, 1]);
            v[16..18].copy_from_slice(&2_u16.to_be_bytes());
            v[18..20].copy_from_slice(&3_u16.to_be_bytes());
            v[20..24].copy_from_slice(&1_u32.to_be_bytes());
            v[28..32].copy_from_slice(&52_u32.to_be_bytes());
            v[40..42].copy_from_slice(&52_u16.to_be_bytes());
            v[42..44].copy_from_slice(&32_u16.to_be_bytes());
            v[44..46].copy_from_slice(&1_u16.to_be_bytes());
            v[52..56].copy_from_slice(&4_u32.to_be_bytes());
            v[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
            v[68..72].copy_from_slice(&20_u32.to_be_bytes());
            v[72..76].copy_from_slice(&20_u32.to_be_bytes());
            v[0x100..0x104].copy_from_slice(&4_u32.to_be_bytes());
            v[0x104..0x108].copy_from_slice(&4_u32.to_be_bytes());
            v[0x108..0x10c].copy_from_slice(&3_u32.to_be_bytes());
            v[0x10c..0x114].copy_from_slice(&bytes[0x10c..0x114]);
            v
        }, Some(expected), None),
        ("overlapping section", {
            let mut v = bytes.clone();
            v[40..48].copy_from_slice(&0x140_u64.to_le_bytes());
            v[58..60].copy_from_slice(&64_u16.to_le_bytes());
            v[60..62].copy_from_slice(&2_u16.to_le_bytes());
            v[0x184..0x188].copy_from_slice(&7_u32.to_le_bytes());
            v[0x198..0x1a0].copy_from_slice(&0x100_u64.to_le_bytes());
            v[0x1a0..0x1a8].copy_from_slice(&20_u64.to_le_bytes());
            v
        }, Some(expected), None),
        ("section only", {
            let mut v = bytes.clone();
            v[64..68].copy_from_slice(&0_u32.to_le_bytes());
            v[40..48].copy_from_slice(&0x140_u64.to_le_bytes());
            v[58..60].copy_from_slice(&64_u16.to_le_bytes());
            v[60..62].copy_from_slice(&2_u16.to_le_bytes());
            v[0x184..0x188].copy_from_slice(&7_u32.to_le_bytes());
            v[0x198..0x1a0].copy_from_slice(&0x100_u64.to_le_bytes());
            v[0x1a0..0x1a8].copy_from_slice(&20_u64.to_le_bytes());
            v
        }, Some(expected), None),
        ("empty descriptor", {
            let mut v = bytes.clone();
            v[96..104].copy_from_slice(&16_u64.to_le_bytes());
            v[104..112].copy_from_slice(&16_u64.to_le_bytes());
            v[0x104..0x108].copy_from_slice(&0_u32.to_le_bytes());
            v
        }, Some("1\nGNU\n3\n272\n0\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"), None),
        ("truncated data", {
            let mut v = bytes.clone();
            v[96..104].copy_from_slice(&19_u64.to_le_bytes());
            v
        }, None, Some("truncated ELF note data")),
    ] {
        fs::write(&file, variant).unwrap();
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine, "--allow-read"])
            .arg(&s.0).output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable)
            .arg("--allow-read").arg(&s.0).output().unwrap();
        assert_eq!(ast.status.success(), vm.status.success(), "{name}");
        assert_eq!(native.status.success(), vm.status.success(), "{name}");
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        if let Some(expected_output) = expected_output {
            assert_eq!(vm.stdout, expected_output.as_bytes(), "{name}");
        }
        if let Some(error) = error {
            assert!(String::from_utf8_lossy(&vm.stderr).contains(error), "{name}");
            assert_eq!(native.stderr, vm.stderr, "{name}");
        }
    }
}

#[test]
fn elf_core_file_mappings_match_ast_vm_and_native() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let mut descriptor = Vec::new();
    for word in [2_u64, 4096, 0x400000, 0x402000, 0, 0x700000, 0x701000, 3] {
        descriptor.extend_from_slice(&word.to_le_bytes());
    }
    descriptor.extend_from_slice(b"/usr/bin/sample\0/lib/libc.so\0");
    let mut note = Vec::new();
    note.extend_from_slice(&5_u32.to_le_bytes());
    note.extend_from_slice(&(descriptor.len() as u32).to_le_bytes());
    note.extend_from_slice(&0x46494c45_u32.to_le_bytes());
    note.extend_from_slice(b"CORE\0\0\0\0");
    note.extend_from_slice(&descriptor);
    while note.len() % 4 != 0 { note.push(0); }
    let mut bytes = vec![0_u8; 0x300];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&4_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(note.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(note.len() as u64).to_le_bytes());
    bytes[0x100..0x100 + note.len()].copy_from_slice(&note);
    let file = s.0.join("core.elf");
    let script = s.write(
        "core-files.gak",
        "requires { file.read }\nimport std.binary\nimport std.formats\nlet report = formats.probe(binary.analyze(\"core.elf\", 4096))\nprint formats.note_count(report)\nprint formats.core_file_count(report)\nprint formats.core_file_page_size_u64(report)\nprint formats.core_file_start_u64(report, 0)\nprint formats.core_file_end_u64(report, 0)\nprint formats.core_file_offset_u64(report, 1)\nprint formats.core_file_path(report, 1)\nprint formats.core_file_index_at_address(report, 0x700123u64)\n",
    );
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (name, variant, output, error) in [
        ("valid core", bytes.clone(), Some("1\n2\n4096\n4194304\n4202496\n12288\n/lib/libc.so\n1\n"), None),
        ("big-endian ELF32 core", {
            let mut d = Vec::new();
            for word in [2_u32, 4096, 0x400000, 0x402000, 0, 0x700000, 0x701000, 3] {
                d.extend_from_slice(&word.to_be_bytes());
            }
            d.extend_from_slice(b"/usr/bin/sample\0/lib/libc.so\0");
            let mut n = Vec::new();
            n.extend_from_slice(&5_u32.to_be_bytes());
            n.extend_from_slice(&(d.len() as u32).to_be_bytes());
            n.extend_from_slice(&0x46494c45_u32.to_be_bytes());
            n.extend_from_slice(b"CORE\0\0\0\0");
            n.extend_from_slice(&d);
            while n.len() % 4 != 0 { n.push(0); }
            let mut v = vec![0_u8; 0x300];
            v[..4].copy_from_slice(b"\x7fELF");
            v[4..7].copy_from_slice(&[1, 2, 1]);
            v[16..18].copy_from_slice(&4_u16.to_be_bytes());
            v[18..20].copy_from_slice(&3_u16.to_be_bytes());
            v[20..24].copy_from_slice(&1_u32.to_be_bytes());
            v[28..32].copy_from_slice(&52_u32.to_be_bytes());
            v[40..42].copy_from_slice(&52_u16.to_be_bytes());
            v[42..44].copy_from_slice(&32_u16.to_be_bytes());
            v[44..46].copy_from_slice(&1_u16.to_be_bytes());
            v[52..56].copy_from_slice(&4_u32.to_be_bytes());
            v[56..60].copy_from_slice(&0x100_u32.to_be_bytes());
            v[68..72].copy_from_slice(&(n.len() as u32).to_be_bytes());
            v[72..76].copy_from_slice(&(n.len() as u32).to_be_bytes());
            v[0x100..0x100 + n.len()].copy_from_slice(&n);
            v
        }, Some("1\n2\n4096\n4194304\n4202496\n12288\n/lib/libc.so\n1\n"), None),
        ("missing NT_FILE", {
            let mut v = bytes.clone();
            v[0x108..0x10c].copy_from_slice(&3_u32.to_le_bytes());
            v
        }, None, Some("ELF core has no NT_FILE note")),
        ("unterminated path", {
            let mut v = bytes.clone();
            let last = 0x114 + descriptor.len() - 1;
            v[last] = b'X';
            v
        }, None, Some("unterminated ELF NT_FILE path")),
        ("zero page size", {
            let mut v = bytes.clone();
            v[0x11c..0x124].fill(0);
            v
        }, None, Some("ELF NT_FILE page size is zero")),
        ("file offset overflow", {
            let mut v = bytes.clone();
            v[0x11c..0x124].copy_from_slice(&u64::MAX.to_le_bytes());
            v
        }, None, Some("ELF NT_FILE file offset overflow")),
        ("address outside mappings", {
            let mut v = bytes.clone();
            v[0x144..0x14c].copy_from_slice(&0x700100_u64.to_le_bytes());
            v
        }, None, Some("ELF core address has no file mapping")),
        ("non-core ELF", {
            let mut v = bytes.clone();
            v[16..18].copy_from_slice(&2_u16.to_le_bytes());
            v
        }, None, Some("ELF core file mappings require an ELF core image")),
    ] {
        fs::write(&file, variant).unwrap();
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine, "--allow-read"])
            .arg(&s.0).output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable)
            .arg("--allow-read").arg(&s.0).output().unwrap();
        assert_eq!(ast.status.success(), vm.status.success(), "{name}");
        assert_eq!(native.status.success(), vm.status.success(), "{name}");
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        if let Some(expected) = output {
            assert_eq!(vm.stdout, expected.as_bytes(), "{name}");
        }
        if let Some(expected) = error {
            assert!(String::from_utf8_lossy(&vm.stderr).contains(expected), "{name}");
            assert_eq!(native.stderr, vm.stderr, "{name}");
        }
    }
}

#[test]
fn elf_core_auxv_matches_ast_vm_and_native() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let mut descriptor = Vec::new();
    for word in [3_u64, 0x400040, 6, 4096, 0, 0] {
        descriptor.extend_from_slice(&word.to_le_bytes());
    }
    let mut note = Vec::new();
    note.extend_from_slice(&5_u32.to_le_bytes());
    note.extend_from_slice(&(descriptor.len() as u32).to_le_bytes());
    note.extend_from_slice(&6_u32.to_le_bytes());
    note.extend_from_slice(b"CORE\0\0\0\0");
    note.extend_from_slice(&descriptor);
    let mut bytes = vec![0_u8; 0x200];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&4_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(note.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(note.len() as u64).to_le_bytes());
    bytes[0x100..0x100 + note.len()].copy_from_slice(&note);
    let file = s.0.join("core.elf");
    let script = s.write("core-auxv.gak", "requires { file.read }\nimport std.binary\nimport std.formats\nlet report = formats.probe(binary.analyze(\"core.elf\", 4096))\nprint formats.core_auxv_count(report)\nprint formats.core_auxv_tag_u64(report, 0)\nprint formats.core_auxv_value_u64(report, 0)\nprint formats.core_auxv_find_u64(report, 6u64)\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (name, variant, expected_output, expected_error) in [
        ("valid", bytes.clone(), Some("2\n3\n4194368\n4096\n"), None),
        ("missing terminator", { let mut v = bytes.clone(); v[0x134..0x13c].copy_from_slice(&1_u64.to_le_bytes()); v }, None, Some("ELF NT_AUXV has no terminator")),
        ("duplicate note", { let mut v = bytes.clone(); v[96..104].copy_from_slice(&((note.len() * 2) as u64).to_le_bytes()); v[104..112].copy_from_slice(&((note.len() * 2) as u64).to_le_bytes()); v[0x100 + note.len()..0x100 + note.len() * 2].copy_from_slice(&note); v }, None, Some("multiple ELF NT_AUXV notes")),
        ("non-core", { let mut v = bytes.clone(); v[16..18].copy_from_slice(&2_u16.to_le_bytes()); v }, None, Some("ELF core auxiliary vector requires an ELF core image")),
    ] {
        fs::write(&file, variant).unwrap();
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine, "--allow-read"])
            .arg(&s.0).output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable).arg("--allow-read").arg(&s.0).output().unwrap();
        assert_eq!(ast.status.success(), vm.status.success(), "{name}");
        assert_eq!(native.status.success(), vm.status.success(), "{name}");
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        if let Some(expected) = expected_output { assert_eq!(vm.stdout, expected.as_bytes(), "{name}"); }
        if let Some(expected) = expected_error {
            assert!(String::from_utf8_lossy(&vm.stderr).contains(expected), "{name}");
            assert_eq!(native.stderr, vm.stderr, "{name}");
        }
    }
}

#[test]
fn elf_core_thread_registers_match_ast_vm_and_native() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let note = |pid: i32, signal: i16, rip: u64, rsp: u64| {
        let mut descriptor = vec![0_u8; 336];
        descriptor[12..14].copy_from_slice(&signal.to_le_bytes());
        descriptor[32..36].copy_from_slice(&pid.to_le_bytes());
        descriptor[112 + 16 * 8..112 + 17 * 8].copy_from_slice(&rip.to_le_bytes());
        descriptor[112 + 19 * 8..112 + 20 * 8].copy_from_slice(&rsp.to_le_bytes());
        let mut record = Vec::new();
        record.extend_from_slice(&5_u32.to_le_bytes());
        record.extend_from_slice(&336_u32.to_le_bytes());
        record.extend_from_slice(&1_u32.to_le_bytes());
        record.extend_from_slice(b"CORE\0\0\0\0");
        record.extend_from_slice(&descriptor);
        record
    };
    let mut first = note(1234, 11, 0x400040, 0x7fff0000);
    first[20 + 112 + 4 * 8..20 + 112 + 5 * 8].copy_from_slice(&0x7fff0000_u64.to_le_bytes());
    let second = note(1235, 0, 0x400080, 0x7fff1000);
    let mut bytes = vec![0_u8; 0x500];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&4_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64_u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&3_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&4_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    let note_size = (first.len() + second.len()) as u64;
    bytes[96..104].copy_from_slice(&note_size.to_le_bytes());
    bytes[104..112].copy_from_slice(&note_size.to_le_bytes());
    bytes[120..124].copy_from_slice(&1_u32.to_le_bytes());
    bytes[128..136].copy_from_slice(&0x400_u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&0x400040_u64.to_le_bytes());
    bytes[144..152].copy_from_slice(&0x400040_u64.to_le_bytes());
    bytes[152..160].copy_from_slice(&32_u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&32_u64.to_le_bytes());
    bytes[168..172].copy_from_slice(&5_u32.to_le_bytes());
    bytes[176..180].copy_from_slice(&1_u32.to_le_bytes());
    bytes[180..184].copy_from_slice(&6_u32.to_le_bytes());
    bytes[184..192].copy_from_slice(&0x440_u64.to_le_bytes());
    bytes[192..200].copy_from_slice(&0x7fff0000_u64.to_le_bytes());
    bytes[200..208].copy_from_slice(&0x7fff0000_u64.to_le_bytes());
    bytes[208..216].copy_from_slice(&32_u64.to_le_bytes());
    bytes[216..224].copy_from_slice(&32_u64.to_le_bytes());
    bytes[0x100..0x100 + first.len()].copy_from_slice(&first);
    bytes[0x100 + first.len()..0x100 + first.len() + second.len()].copy_from_slice(&second);
    bytes[0x400] = 0x90;
    bytes[0x448..0x450].copy_from_slice(&0x400080_u64.to_le_bytes());
    let file = s.0.join("core.elf");
    let script = s.write("core-threads.gak", "requires { file.read }\nimport std.binary\nimport std.formats\nlet report = formats.probe(binary.analyze(\"core.elf\", 4096))\nprint formats.core_thread_count(report)\nprint formats.core_thread_pid(report, 0)\nprint formats.core_thread_signal(report, 0)\nprint formats.core_thread_register_u64(report, 0, \"rip\")\nprint formats.core_thread_register_u64(report, 1, \"rsp\")\nprint formats.core_thread_pid(report, 1)\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (name, variant, expected_output, expected_error) in [
        ("valid", bytes.clone(), Some("2\n1234\n11\n4194368\n2147422208\n1235\n"), None),
        ("invalid note length", { let mut v = bytes.clone(); v[0x104..0x108].copy_from_slice(&335_u32.to_le_bytes()); v }, None, Some("invalid x86-64 ELF NT_PRSTATUS length")),
        ("unsupported machine", { let mut v = bytes.clone(); v[18..20].copy_from_slice(&183_u16.to_le_bytes()); v }, None, Some("x86-64 ELF core required for thread registers")),
    ] {
        fs::write(&file, variant).unwrap();
        let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&script).args(["--engine", engine, "--allow-read"])
            .arg(&s.0).output().unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable).arg("--allow-read").arg(&s.0).output().unwrap();
        assert_eq!(ast.status.success(), vm.status.success(), "{name}");
        assert_eq!(native.status.success(), vm.status.success(), "{name}");
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        if let Some(expected) = expected_output { assert_eq!(vm.stdout, expected.as_bytes(), "{name}"); }
        if let Some(expected) = expected_error {
            assert!(String::from_utf8_lossy(&vm.stderr).contains(expected), "{name}");
            assert_eq!(native.stderr, vm.stderr, "{name}");
        }
    }
    fs::write(&file, &bytes).unwrap();
    let example = s.write("core-instruction.gak", include_str!("../examples/elf_core_instruction.gak"));
    let built = s.compile(&example);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&example).args(["--engine", engine, "--allow-read"])
        .arg(&s.0).arg("--").arg(&file).output().unwrap();
    let ast = run("ast");
    let vm = run("vm");
    let native = Command::new(&executable).arg("--allow-read").arg(&s.0)
        .arg("--").arg(&file).output().unwrap();
    assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(ast.stdout, native.stdout);
    let output = String::from_utf8(ast.stdout).unwrap();
    assert!(output.contains("nop\n"), "{output}");
    assert!(output.contains("instruction bytes unavailable\n"), "{output}");

    let backtrace = s.write("core-backtrace.gak", include_str!("../examples/elf_core_backtrace.gak"));
    let built = s.compile(&backtrace);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&backtrace).args(["--engine", engine, "--allow-read"])
        .arg(&s.0).arg("--").arg(&file).output().unwrap();
    let ast = run("ast");
    let vm = run("vm");
    let native = Command::new(&executable).arg("--allow-read").arg(&s.0)
        .arg("--").arg(&file).output().unwrap();
    assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(ast.stdout, native.stdout);
    assert_eq!(ast.stdout, b"Saved frame-pointer backtraces\n1234\n4194368\n4194432\n1235\n4194432\n");
    for (name, variant, expected) in [
        ("cycle", { let mut v = bytes.clone(); v[0x440..0x448].copy_from_slice(&0x7fff0000_u64.to_le_bytes()); v }, "invalid frame chain\n"),
        ("missing bytes", { let mut v = bytes.clone(); v[208..216].copy_from_slice(&8_u64.to_le_bytes()); v }, "frame bytes unavailable\n"),
    ] {
        fs::write(&file, variant).unwrap();
        let ast = run("ast");
        let vm = run("vm");
        let native = Command::new(&executable).arg("--allow-read").arg(&s.0)
            .arg("--").arg(&file).output().unwrap();
        assert!(ast.status.success(), "{name}: {}", String::from_utf8_lossy(&ast.stderr));
        assert_eq!(ast.stdout, vm.stdout, "{name}");
        assert_eq!(ast.stdout, native.stdout, "{name}");
        assert!(String::from_utf8_lossy(&ast.stdout).contains(expected), "{name}");
    }
}

#[test]
fn native_elf_relocations_match_vm_from_sections_and_dynamic_tables() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut bytes = vec![0u8; 0x400];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400100u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&0x200u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&0x200u64.to_le_bytes());
    bytes[120..124].copy_from_slice(&2u32.to_le_bytes());
    bytes[128..136].copy_from_slice(&0x120u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&0x400120u64.to_le_bytes());
    bytes[152..160].copy_from_slice(&128u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&128u64.to_le_bytes());
    for (index, (tag, value)) in [
        (7u64, 0x400200u64),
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
        let at = 0x120 + index * 16;
        bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    for (index, (address, info, addend)) in [
        (0x404000u64, 8u64, 0x1234i64),
        (0x404008, (1u64 << 32) | 6, -1),
        (0x404010, (2u64 << 32) | 7, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x200 + index * 24;
        bytes[at..at + 8].copy_from_slice(&address.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
    }
    let file = s.0.join("relocations.elf");
    let script = s.write(
        "elf_relocations.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, relocation_count, relocation_location, relocation_rva, relocation_address, relocation_address_u64, relocation_type, relocation_kind, relocation_summary, relocation_symbol, relocation_addend\nfrom std.iter import range\nfrom std.result import is_error, message\nlet report: Format = probe(analyze(\"relocations.elf\", 4096))\nfn no_rva() -> Result<i64> = relocation_rva(report, 0)\nprint relocation_count(report)\nprint relocation_location(report)\nfor index in range(relocation_count(report)) {\n    print relocation_summary(report, index)\n    print relocation_address(report, index)\n    print relocation_address_u64(report, index)\n    print relocation_type(report, index)\n    print relocation_kind(report, index)\n    print relocation_symbol(report, index)\n    print relocation_addend(report, index)\n}\nprint is_error(no_rva())\nprint message(no_rva())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    for sections in [false, true] {
        let mut variant = bytes.clone();
        if sections {
            variant[40..48].copy_from_slice(&0x300u64.to_le_bytes());
            variant[58..60].copy_from_slice(&64u16.to_le_bytes());
            variant[60..62].copy_from_slice(&3u16.to_le_bytes());
            for (index, (offset, size)) in [(0x200u64, 48u64), (0x230, 24)].into_iter().enumerate()
            {
                let at = 0x340 + index * 64;
                variant[at + 4..at + 8].copy_from_slice(&4u32.to_le_bytes());
                variant[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
                variant[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
                variant[at + 56..at + 64].copy_from_slice(&24u64.to_le_bytes());
            }
        }
        fs::write(&file, &variant).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(
            vm.status.success(),
            "{}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout);
        let output = String::from_utf8_lossy(&native.stdout);
        assert!(output.starts_with("3\nva\nR_X86_64_RELATIVE @ va 0x404000\n"));
        assert!(output.contains("R_X86_64_GLOB_DAT @ va 0x404008\n"));
        assert!(output.contains("\n-1\n"));
        assert!(output.ends_with("true\nrelocation_rva requires a PE image\n"));
    }
    for (machine, kinds, labels) in [
        (
            183u16,
            [1027u32, 1025, 1026],
            [
                "R_AARCH64_RELATIVE",
                "R_AARCH64_GLOB_DAT",
                "R_AARCH64_JUMP_SLOT",
            ],
        ),
        (
            243u16,
            [3u32, 4, 5],
            ["R_RISCV_RELATIVE", "R_RISCV_COPY", "R_RISCV_JUMP_SLOT"],
        ),
    ] {
        let mut variant = bytes.clone();
        variant[18..20].copy_from_slice(&machine.to_le_bytes());
        for (index, kind) in kinds.into_iter().enumerate() {
            let at = 0x200 + index * 24 + 8;
            let info = ((index as u64) << 32) | u64::from(kind);
            variant[at..at + 8].copy_from_slice(&info.to_le_bytes());
        }
        fs::write(&file, variant).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(
            vm.status.success(),
            "{}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout);
        let output = String::from_utf8_lossy(&native.stdout);
        for label in labels {
            assert!(
                output.contains(label),
                "missing {label} for machine {machine}"
            );
        }
    }
    let high_address = 0x8000_0000_0040_4000u64;
    let mut high = bytes.clone();
    high[0x200..0x208].copy_from_slice(&high_address.to_le_bytes());
    fs::write(&file, high).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains(&high_address.to_string()));
    for (offset, value, error) in [
        (
            0x120 + 2 * 16 + 8,
            8u64,
            "invalid ELF relocation entry size",
        ),
        (0x120 + 3 * 16, 7, "duplicate ELF relocation dynamic tag"),
        (
            0x120 + 2 * 16,
            42,
            "incomplete ELF dynamic relocation table",
        ),
    ] {
        let mut invalid = bytes.clone();
        invalid[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        fs::write(&file, invalid).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success());
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(error));
        assert!(String::from_utf8_lossy(&native.stderr).contains(error));
    }
}

#[test]
fn mutated_elf_and_pe_metadata_match_vm_without_crashing_native() {
    if !gcc_available() {
        return;
    }
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014c_u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xe0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x10b_u16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 92..0x98 + 96].copy_from_slice(&2_u32.to_le_bytes());
    pe[0x98 + 104..0x98 + 108].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&40_u32.to_le_bytes());
    let section = 0x98 + 0xe0;
    pe[section..section + 6].copy_from_slice(b".idata");
    pe[section + 8..section + 12].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x200..0x204].copy_from_slice(&0x1040_u32.to_le_bytes());
    pe[0x20c..0x210].copy_from_slice(&0x1080_u32.to_le_bytes());
    pe[0x210..0x214].copy_from_slice(&0x1060_u32.to_le_bytes());
    pe[0x240..0x244].copy_from_slice(&0x10a0_u32.to_le_bytes());
    pe[0x244..0x248].copy_from_slice(&(1_u32 << 31 | 7).to_le_bytes());
    pe[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
    pe[0x2a2..0x2ae].copy_from_slice(b"CreateFileW\0");

    let mut source = String::from("from std.binary import from_hex, snapshot\nfrom std.formats import probe, symbol_count, import_count\nfrom std.result import is_error, recover\nfn elf_status(data: bytes) -> Result<i64> = symbol_count(probe(snapshot(data)))\nfn pe_status(data: bytes) -> Result<i64> = import_count(probe(snapshot(data)))\n");
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for (function, seed) in [("elf_status", elf_dynamic_symbol_fixture(true, true)), ("pe_status", pe)] {
        source.push_str("for sample in [");
        for case in 0..=32 {
            let mut bytes = seed.clone();
            if case != 0 {
                for _ in 0..1 + case % 3 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let span = if case % 2 == 0 { 256 } else { bytes.len() };
                    let offset = (state as usize) % span;
                    bytes[offset] = (state >> 24) as u8;
                }
            }
            if case != 0 { source.push(','); }
            source.push_str("from_hex(\"");
            for byte in bytes {
                source.push_str(&format!("{byte:02x}"));
            }
            source.push_str("\")");
        }
        source.push_str(&format!("] {{\n    let result = {function}(sample)\n    print is_error(result)\n    print recover(result, -1)\n}}\n"));
    }
    let s = Sandbox::new();
    let script = s.write("mutated-formats.gak", &source);
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output().unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    let lines = vm.stdout.split(|byte| *byte == b'\n').collect::<Vec<_>>();
    assert_eq!(lines.len(), 133);
    assert_eq!(lines[0], b"false");
    assert_ne!(lines[1], b"-1");
    assert_eq!(lines[66], b"false");
    assert_ne!(lines[67], b"-1");
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
}

fn elf_dynamic_symbol_fixture(sections: bool, gnu_hash: bool) -> Vec<u8> {
    let mut bytes = vec![0u8; 0x500];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[2, 1, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x400100u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&0x400u64.to_le_bytes());
    bytes[104..112].copy_from_slice(&0x400u64.to_le_bytes());
    bytes[120..124].copy_from_slice(&2u32.to_le_bytes());
    bytes[128..136].copy_from_slice(&0x120u64.to_le_bytes());
    bytes[136..144].copy_from_slice(&0x400120u64.to_le_bytes());
    bytes[152..160].copy_from_slice(&112u64.to_le_bytes());
    bytes[160..168].copy_from_slice(&112u64.to_le_bytes());
    for (index, (tag, value)) in [
        (6u64, 0x400200u64),
        (11, 24),
        (5, 0x400280),
        (10, 14),
        (
            if gnu_hash { 0x6fff_fef5 } else { 4 },
            if gnu_hash { 0x400320 } else { 0x400300 },
        ),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x120 + index * 16;
        bytes[at..at + 8].copy_from_slice(&tag.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
    }
    for (index, (name, info, section, address, size)) in [
        (0u32, 0u8, 0u16, 0u64, 0u64),
        (1, 0x12, 0, 0, 0),
        (6, 0x12, 1, 0x401000, 12),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x200 + index * 24;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4] = info;
        bytes[at + 6..at + 8].copy_from_slice(&section.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&address.to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
    }
    bytes[0x280..0x28e].copy_from_slice(b"\0puts\0inspect\0");
    bytes[0x300..0x304].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x304..0x308].copy_from_slice(&3u32.to_le_bytes());
    bytes[0x308..0x30c].copy_from_slice(&1u32.to_le_bytes());
    for (index, value) in [1u32, 1, 1, 5].into_iter().enumerate() {
        bytes[0x320 + index * 4..0x324 + index * 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes[0x338..0x33c].copy_from_slice(&1u32.to_le_bytes());
    bytes[0x33c..0x340].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[0x340..0x344].copy_from_slice(&0x101u32.to_le_bytes());
    if sections {
        bytes[40..48].copy_from_slice(&0x380u64.to_le_bytes());
        bytes[58..60].copy_from_slice(&64u16.to_le_bytes());
        bytes[60..62].copy_from_slice(&3u16.to_le_bytes());
        let dynsym = 0x380 + 64;
        bytes[dynsym + 4..dynsym + 8].copy_from_slice(&11u32.to_le_bytes());
        bytes[dynsym + 24..dynsym + 32].copy_from_slice(&0x200u64.to_le_bytes());
        bytes[dynsym + 32..dynsym + 40].copy_from_slice(&72u64.to_le_bytes());
        bytes[dynsym + 40..dynsym + 44].copy_from_slice(&2u32.to_le_bytes());
        bytes[dynsym + 56..dynsym + 64].copy_from_slice(&24u64.to_le_bytes());
        let dynstr = 0x380 + 128;
        bytes[dynstr + 4..dynstr + 8].copy_from_slice(&3u32.to_le_bytes());
        bytes[dynstr + 24..dynstr + 32].copy_from_slice(&0x280u64.to_le_bytes());
        bytes[dynstr + 32..dynstr + 40].copy_from_slice(&14u64.to_le_bytes());
    }
    bytes
}

fn elf32_be_dynamic_symbol_fixture() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x300];
    bytes[..4].copy_from_slice(b"\x7fELF");
    bytes[4..7].copy_from_slice(&[1, 2, 1]);
    bytes[16..18].copy_from_slice(&3u16.to_be_bytes());
    bytes[18..20].copy_from_slice(&3u16.to_be_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_be_bytes());
    bytes[28..32].copy_from_slice(&52u32.to_be_bytes());
    bytes[40..42].copy_from_slice(&52u16.to_be_bytes());
    bytes[42..44].copy_from_slice(&32u16.to_be_bytes());
    bytes[44..46].copy_from_slice(&2u16.to_be_bytes());
    for (index, (kind, offset, va, size)) in [
        (1u32, 0x100u32, 0x1000u32, 0x200u32),
        (2, 0x120, 0x1020, 48),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 52 + index * 32;
        bytes[at..at + 4].copy_from_slice(&kind.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&offset.to_be_bytes());
        bytes[at + 8..at + 12].copy_from_slice(&va.to_be_bytes());
        bytes[at + 16..at + 20].copy_from_slice(&size.to_be_bytes());
        bytes[at + 20..at + 24].copy_from_slice(&size.to_be_bytes());
        bytes[at + 24..at + 28].copy_from_slice(&5u32.to_be_bytes());
    }
    for (index, (tag, value)) in [
        (6u32, 0x1080u32),
        (11, 16),
        (5, 0x10c0),
        (10, 14),
        (4, 0x10e0),
        (0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x120 + index * 8;
        bytes[at..at + 4].copy_from_slice(&tag.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&value.to_be_bytes());
    }
    for (index, (name, section, address)) in [(0u32, 0u16, 0u32), (1, 0, 0), (6, 1, 0x2000)]
        .into_iter()
        .enumerate()
    {
        let at = 0x180 + index * 16;
        bytes[at..at + 4].copy_from_slice(&name.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&address.to_be_bytes());
        bytes[at + 12] = if index == 0 { 0 } else { 0x12 };
        bytes[at + 14..at + 16].copy_from_slice(&section.to_be_bytes());
    }
    bytes[0x1c0..0x1ce].copy_from_slice(b"\0puts\0inspect\0");
    bytes[0x1e0..0x1e4].copy_from_slice(&1u32.to_be_bytes());
    bytes[0x1e4..0x1e8].copy_from_slice(&3u32.to_be_bytes());
    bytes
}

fn elf_static_symbol_fixture() -> Vec<u8> {
    let mut bytes = elf_dynamic_symbol_fixture(true, false);
    bytes.resize(0x600, 0);
    bytes[60..62].copy_from_slice(&5u16.to_le_bytes());
    let symtab = 0x380 + 3 * 64;
    bytes[symtab + 4..symtab + 8].copy_from_slice(&2u32.to_le_bytes());
    bytes[symtab + 24..symtab + 32].copy_from_slice(&0x500u64.to_le_bytes());
    bytes[symtab + 32..symtab + 40].copy_from_slice(&96u64.to_le_bytes());
    bytes[symtab + 40..symtab + 44].copy_from_slice(&4u32.to_le_bytes());
    bytes[symtab + 56..symtab + 64].copy_from_slice(&24u64.to_le_bytes());
    let strtab = 0x380 + 4 * 64;
    bytes[strtab + 4..strtab + 8].copy_from_slice(&3u32.to_le_bytes());
    bytes[strtab + 24..strtab + 32].copy_from_slice(&0x580u64.to_le_bytes());
    bytes[strtab + 32..strtab + 40].copy_from_slice(&21u64.to_le_bytes());
    for (index, (name, info, visibility, section, address, size)) in [
        (0u32, 0u8, 0u8, 0u16, 0u64, 0u64),
        (1, 0x02, 0, 1, 0x401100, 8),
        (8, 0x12, 0, 1, 0x401200, 24),
        (14, 0x11, 2, 1, 0x402000, 4),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x500 + index * 24;
        bytes[at..at + 4].copy_from_slice(&name.to_le_bytes());
        bytes[at + 4] = info;
        bytes[at + 5] = visibility;
        bytes[at + 6..at + 8].copy_from_slice(&section.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&address.to_le_bytes());
        bytes[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
    }
    bytes[0x580..0x595].copy_from_slice(b"\0helper\0entry\0hidden\0");
    bytes
}

fn elf32_be_static_symbol_fixture() -> Vec<u8> {
    let mut bytes = elf32_be_dynamic_symbol_fixture();
    bytes.resize(0x500, 0);
    bytes[32..36].copy_from_slice(&0x300u32.to_be_bytes());
    bytes[46..48].copy_from_slice(&40u16.to_be_bytes());
    bytes[48..50].copy_from_slice(&3u16.to_be_bytes());
    let symtab = 0x300 + 40;
    bytes[symtab + 4..symtab + 8].copy_from_slice(&2u32.to_be_bytes());
    bytes[symtab + 16..symtab + 20].copy_from_slice(&0x380u32.to_be_bytes());
    bytes[symtab + 20..symtab + 24].copy_from_slice(&48u32.to_be_bytes());
    bytes[symtab + 24..symtab + 28].copy_from_slice(&2u32.to_be_bytes());
    bytes[symtab + 36..symtab + 40].copy_from_slice(&16u32.to_be_bytes());
    let strtab = 0x300 + 80;
    bytes[strtab + 4..strtab + 8].copy_from_slice(&3u32.to_be_bytes());
    bytes[strtab + 16..strtab + 20].copy_from_slice(&0x400u32.to_be_bytes());
    bytes[strtab + 20..strtab + 24].copy_from_slice(&14u32.to_be_bytes());
    for (index, (name, address, size, info, section)) in [
        (0u32, 0u32, 0u32, 0u8, 0u16),
        (1, 0x2100, 4, 0x02, 1),
        (7, 0x2200, 8, 0x12, 1),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 0x380 + index * 16;
        bytes[at..at + 4].copy_from_slice(&name.to_be_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&address.to_be_bytes());
        bytes[at + 8..at + 12].copy_from_slice(&size.to_be_bytes());
        bytes[at + 12] = info;
        bytes[at + 14..at + 16].copy_from_slice(&section.to_be_bytes());
    }
    bytes[0x400..0x40e].copy_from_slice(b"\0local\0global\0");
    bytes
}

#[test]
fn native_elf_static_symbols_match_vm_and_are_separate_from_dynamic_symbols() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let file = s.0.join("symbols.elf");
    let script = s.write(
        "static_symbols.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, symbol_count, static_symbol_count, static_symbol_name, static_symbol_binding, static_symbol_type, static_symbol_visibility, static_symbol_role, static_symbol_address, static_symbol_address_u64, static_symbol_at_address, static_symbol_size, static_symbol_section, static_symbol_defined, static_symbol_summary\nfrom std.iter import range\nlet report: Format = probe(analyze(\"symbols.elf\", 4096))\nprint symbol_count(report)\nprint static_symbol_count(report)\nfor index in range(static_symbol_count(report)) {\n    print static_symbol_name(report, index)\n    print static_symbol_binding(report, index)\n    print static_symbol_type(report, index)\n    print static_symbol_visibility(report, index)\n    print static_symbol_role(report, index)\n    print static_symbol_address(report, index)\n    print static_symbol_address_u64(report, index)\n    print static_symbol_size(report, index)\n    print static_symbol_section(report, index)\n    print static_symbol_defined(report, index)\n    if static_symbol_defined(report, index) {\n        print static_symbol_at_address(report, static_symbol_address_u64(report, index))\n    }\n    print static_symbol_summary(report, index)\n}\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let mut bytes = elf_static_symbol_fixture();
    fs::write(&file, &bytes).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"3\n4\n"));
    assert!(String::from_utf8_lossy(&native.stdout).contains("helper [local function] @ 0x401100"));
    assert!(
        String::from_utf8_lossy(&native.stdout).contains("entry [exported function] @ 0x401200")
    );
    assert!(String::from_utf8_lossy(&native.stdout).contains("hidden [local object] @ 0x402000"));

    let high_address = 0x8000_0000_0040_1200u64;
    let mut high = elf_static_symbol_fixture();
    high[0x500 + 2 * 24 + 8..0x500 + 2 * 24 + 16].copy_from_slice(&high_address.to_le_bytes());
    fs::write(&file, high).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains(&high_address.to_string()));

    bytes[0x380 + 3 * 64 + 40..0x380 + 3 * 64 + 44].copy_from_slice(&0u32.to_le_bytes());
    fs::write(&file, &bytes).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("linked SHT_STRTAB"));
    assert!(String::from_utf8_lossy(&native.stderr).contains("linked SHT_STRTAB"));

    fs::write(&file, elf_dynamic_symbol_fixture(true, false)).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(vm.status.success());
    assert!(native.status.success());
    assert_eq!(vm.stdout, b"3\n0\n");
    assert_eq!(native.stdout, vm.stdout);

    fs::write(&file, elf32_be_static_symbol_fixture()).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(vm.stdout, native.stdout);
    assert!(vm.stdout.starts_with(b"3\n3\n"));
    assert!(String::from_utf8_lossy(&native.stdout).contains("global [exported function] @ 0x2200"));
}

#[test]
fn native_elf_biased_symbol_lookup_matches_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    fs::write(s.0.join("symbols.elf"), elf_static_symbol_fixture()).unwrap();
    let script = s.write(
        "biased_symbols.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, symbol_at_address_at, static_symbol_at_address_at\nfrom std.result import message\nlet report: Format = probe(analyze(\"symbols.elf\", 4096))\nlet bias: u64 = 0x8000000000000000u64\nfn below() -> Result<i64> = symbol_at_address_at(report, bias, bias - 1u64)\nprint symbol_at_address_at(report, bias, bias + 0x401005u64)\nprint static_symbol_at_address_at(report, bias, bias + 0x401205u64)\nprint message(below())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"2\n2\nELF VA is below load bias\n");
}

#[test]
fn native_elf_dynamic_symbols_match_vm_for_sections_and_hash_tables() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let file = s.0.join("symbols.elf");
    let script = s.write(
        "symbols.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, symbol_count, symbol_name, symbol_binding, symbol_type, symbol_visibility, symbol_role, symbol_address, symbol_address_u64, symbol_at_address, symbol_size, symbol_section, symbol_defined, symbol_summary\nfrom std.iter import range\nlet report: Format = probe(analyze(\"symbols.elf\", 4096))\nprint symbol_count(report)\nfor index in range(symbol_count(report)) {\n    print symbol_name(report, index)\n    print symbol_binding(report, index)\n    print symbol_type(report, index)\n    print symbol_visibility(report, index)\n    print symbol_role(report, index)\n    print symbol_address(report, index)\n    print symbol_address_u64(report, index)\n    print symbol_size(report, index)\n    print symbol_section(report, index)\n    print symbol_defined(report, index)\n    if symbol_defined(report, index) {\n        print symbol_at_address(report, symbol_address_u64(report, index))\n        if symbol_size(report, index) > 5 {\n            print symbol_at_address(report, symbol_address_u64(report, index) + 5u64)\n        }\n    }\n    print symbol_summary(report, index)\n}\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    for (sections, gnu_hash) in [(true, false), (false, false), (false, true)] {
        let mut bytes = elf_dynamic_symbol_fixture(sections, gnu_hash);
        fs::write(&file, &bytes).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(
            vm.status.success(),
            "{}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout);
        assert!(native
            .stdout
            .starts_with(b"3\n\nlocal\nnotype\ndefault\nundefined\n"));
        assert!(native
            .stdout
            .ends_with(b"inspect [exported function] @ 0x401000\n"));

        bytes[0x200 + 2 * 24..0x204 + 2 * 24].copy_from_slice(&20u32.to_le_bytes());
        fs::write(&file, &bytes).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success());
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr)
            .contains("ELF dynamic symbol name offset out of range"));
        assert!(String::from_utf8_lossy(&native.stderr)
            .contains("ELF dynamic symbol name offset out of range"));
    }

    fs::write(&file, elf32_be_dynamic_symbol_fixture()).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native
        .stdout
        .ends_with(b"inspect [exported function] @ 0x2000\n"));

    let high_address = 0x8000_0000_0040_1000u64;
    let mut high = elf_dynamic_symbol_fixture(true, false);
    high[0x200 + 2 * 24 + 8..0x200 + 2 * 24 + 16].copy_from_slice(&high_address.to_le_bytes());
    fs::write(&file, high).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains(&high_address.to_string()));

    let mut overlapping = elf_dynamic_symbol_fixture(true, false);
    let second = 0x200 + 24;
    overlapping[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    overlapping[second + 8..second + 16].copy_from_slice(&0x401004u64.to_le_bytes());
    overlapping[second + 16..second + 24].copy_from_slice(&4u64.to_le_bytes());
    fs::write(&file, overlapping).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("true\n2\n1\n"));

    let mut zero_size = elf_dynamic_symbol_fixture(true, false);
    zero_size[second + 6..second + 8].copy_from_slice(&1u16.to_le_bytes());
    zero_size[second + 8..second + 16].copy_from_slice(&0x401004u64.to_le_bytes());
    fs::write(&file, zero_size).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);

    let mut relocatable = elf_dynamic_symbol_fixture(true, false);
    relocatable[16..18].copy_from_slice(&1u16.to_le_bytes());
    fs::write(&file, relocatable).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr)
        .contains("symbol address lookup is unavailable for relocatable ELF"));
    assert!(String::from_utf8_lossy(&native.stderr)
        .contains("symbol address lookup is unavailable for relocatable ELF"));

    let mut oversized = elf_dynamic_symbol_fixture(true, false);
    oversized[0x200 + 2 * 24 + 16..0x200 + 2 * 24 + 24]
        .copy_from_slice(&(i64::MAX as u64 + 1).to_le_bytes());
    fs::write(&file, oversized).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("dynamic symbol size outside i64 range"));
    assert!(
        String::from_utf8_lossy(&native.stderr).contains("dynamic symbol size outside i64 range")
    );
}

#[test]
fn native_elf_symbol_views_match_vm_and_reject_unmapped_bytes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let file = s.0.join("symbols.elf");
    let script = s.write(
        "symbol_views.gak",
        "requires { file.read }\nfrom std.binary import analyze, size, deep, value\nfrom std.formats import probe, symbol_view, static_symbol_view\nlet report: Format = probe(analyze(\"symbols.elf\", 4096))\nlet dynamic: Source = symbol_view(report, 2)\nlet local: Source = static_symbol_view(report, 1)\nprint size(dynamic)\nprint value(deep(dynamic, 0, \"u8\"))\nprint size(local)\nprint value(deep(local, 0, \"u8\"))\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };

    let mut bytes = elf_static_symbol_fixture();
    bytes[0x200 + 2 * 24 + 8..0x200 + 2 * 24 + 16].copy_from_slice(&0x400340_u64.to_le_bytes());
    bytes[0x500 + 24 + 8..0x500 + 24 + 16].copy_from_slice(&0x400350_u64.to_le_bytes());
    bytes[0x340] = 0x90;
    bytes[0x350] = 0xcc;
    fs::write(&file, &bytes).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"12\n144\n8\n204\n");

    for (section, size, expected) in [
        (
            1_u16,
            0x1000_u64,
            "VA range crosses ELF load segment boundary",
        ),
        (0, 8, "ELF symbol is undefined"),
        (1, 0, "ELF symbol size is zero"),
    ] {
        let mut invalid = bytes.clone();
        invalid[0x500 + 24 + 6..0x500 + 24 + 8].copy_from_slice(&section.to_le_bytes());
        invalid[0x500 + 24 + 16..0x500 + 24 + 24].copy_from_slice(&size.to_le_bytes());
        fs::write(&file, invalid).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success());
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(expected));
        assert!(String::from_utf8_lossy(&native.stderr).contains(expected));
    }
}

#[test]
fn pe_coff_symbols_skip_auxiliary_rows_and_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    pe[section + 8..section + 12].copy_from_slice(&0x100_u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x100_u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x8c..0x90].copy_from_slice(&0x300_u32.to_le_bytes());
    pe[0x90..0x94].copy_from_slice(&3_u32.to_le_bytes());
    pe[0x300..0x308].copy_from_slice(b"entry\0\0\0");
    pe[0x308..0x30c].copy_from_slice(&0x20_u32.to_le_bytes());
    pe[0x30c..0x30e].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x30e..0x310].copy_from_slice(&0x20_u16.to_le_bytes());
    pe[0x310..0x312].copy_from_slice(&[2, 1]);
    pe[0x312..0x324].fill(0xff);
    pe[0x328..0x32c].copy_from_slice(&4_u32.to_le_bytes());
    pe[0x32c..0x330].copy_from_slice(&0x77_u32.to_le_bytes());
    pe[0x330..0x332].copy_from_slice(&(-1_i16).to_le_bytes());
    pe[0x334..0x336].copy_from_slice(&[3, 0]);
    pe[0x336..0x33a].copy_from_slice(&16_u32.to_le_bytes());
    pe[0x33a..0x346].copy_from_slice(b"long_symbol\0");
    let mut bad_aux = pe.clone();
    bad_aux[0x311] = 3;
    let mut bad_offset = pe.clone();
    bad_offset[0x328..0x32c].copy_from_slice(&16_u32.to_le_bytes());
    let mut bad_pointer = pe.clone();
    bad_pointer[0x8c..0x90].fill(0);
    let mut no_symbols = pe.clone();
    no_symbols[0x8c..0x94].fill(0);
    let mut bad_utf8 = pe.clone();
    bad_utf8[0x33a] = 0xff;
    let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let script = s.write(
        "coff_symbols.gak",
        &format!(r#"from std.binary import from_hex, snapshot
from std.formats import probe, coff_symbol_count, coff_symbol_name, coff_symbol_field
from std.result import is_error
fn count(report: Format) -> Result<i64> = coff_symbol_count(report)
fn name(report: Format, index: i64) -> Result<str> = coff_symbol_name(report, index)
fn field(report: Format, index: i64, key: str) -> Result<i64> = coff_symbol_field(report, index, key)
let report = probe(snapshot(from_hex("{}")))
let bad_aux = probe(snapshot(from_hex("{}")))
let bad_offset = probe(snapshot(from_hex("{}")))
let bad_pointer = probe(snapshot(from_hex("{}")))
let no_symbols = probe(snapshot(from_hex("{}")))
let bad_utf8 = probe(snapshot(from_hex("{}")))
print coff_symbol_count(report)
print coff_symbol_count(no_symbols)
print coff_symbol_name(report, 0)
print coff_symbol_name(report, 1)
print coff_symbol_field(report, 0, "value")
print coff_symbol_field(report, 0, "section")
print coff_symbol_field(report, 0, "type")
print coff_symbol_field(report, 0, "storage")
print coff_symbol_field(report, 0, "aux_count")
print coff_symbol_field(report, 1, "section")
print is_error(count(bad_aux))
print is_error(name(bad_offset, 1))
print is_error(name(bad_utf8, 1))
print is_error(count(bad_pointer))
print is_error(name(report, 2))
print is_error(field(report, -1, "value"))
print is_error(field(report, 0, "unknown"))
"#, hex(&pe), hex(&bad_aux), hex(&bad_offset), hex(&bad_pointer), hex(&no_symbols), hex(&bad_utf8)),
    );
    let expected = b"2\n0\nentry\nlong_symbol\n32\n1\n32\n2\n1\n-1\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb")).output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(bundled.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let native = Command::new(PathBuf::from(String::from_utf8(built.stdout).unwrap().trim()))
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_pe_relocations_match_vm_and_reject_malformed_blocks() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let optional = 0x98;
    let section = optional + 0xf0;
    let mut bytes = vec![0u8; 0x400];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 108..optional + 112].copy_from_slice(&6u32.to_le_bytes());
    bytes[optional + 152..optional + 156].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 156..optional + 160].copy_from_slice(&12u32.to_le_bytes());
    bytes[section..section + 6].copy_from_slice(b".reloc");
    bytes[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x200..0x204].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[0x204..0x208].copy_from_slice(&12u32.to_le_bytes());
    bytes[0x208..0x20a].copy_from_slice(&0xa020u16.to_le_bytes());
    let file = s.0.join("relocations.pe");
    fs::write(&file, &bytes).unwrap();
    let script = s.write(
        "relocations.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, relocation_count, relocation_location, relocation_rva, relocation_address, relocation_address_u64, relocation_type, relocation_kind, relocation_summary, relocation_symbol, relocation_addend\nfrom std.iter import range\nfrom std.result import is_error, message\nlet report: Format = probe(analyze(\"relocations.pe\", 4096))\nfn missing_symbol() -> Result<i64> = relocation_symbol(report, 0)\nfn missing_addend() -> Result<i64> = relocation_addend(report, 0)\nprint relocation_count(report)\nprint relocation_location(report)\nfor index in range(relocation_count(report)) {\n    print relocation_summary(report, index)\n    print relocation_rva(report, index)\n    print relocation_address(report, index)\n    print relocation_address_u64(report, index)\n    print relocation_type(report, index)\n    print relocation_kind(report, index)\n}\nprint is_error(missing_symbol())\nprint message(missing_symbol())\nprint is_error(missing_addend())\nprint message(missing_addend())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"1\nrva\nDIR64 @ 0x1020\n4128\n0x1020\n4128\n10\nDIR64\ntrue\nELF relocation expected\ntrue\nrelocation has no explicit addend\n");

    for (offset, replacement, error) in [
        (
            0x204,
            7u32.to_le_bytes(),
            "invalid PE base relocation block size",
        ),
        (
            0x200,
            0xfffff001u32.to_le_bytes(),
            "PE base relocation RVA outside address space",
        ),
    ] {
        let mut invalid = bytes.clone();
        invalid[offset..offset + 4].copy_from_slice(&replacement);
        if offset == 0x200 {
            invalid[0x208..0x20a].copy_from_slice(&0xafffu16.to_le_bytes());
        }
        fs::write(&file, invalid).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success());
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(error));
        assert!(String::from_utf8_lossy(&native.stderr).contains(error));
    }
}

#[test]
fn native_pe_debug_entries_match_vm_and_reject_malformed_directories() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut bytes = vec![0u8; 0x500];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x98 + 108..0x98 + 112].copy_from_slice(&7u32.to_le_bytes());
    bytes[0x98 + 160..0x98 + 164].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[0x98 + 164..0x98 + 168].copy_from_slice(&28u32.to_le_bytes());
    let section = 0x98 + 0xf0;
    bytes[section..section + 6].copy_from_slice(b".rdata");
    bytes[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x204..0x208].copy_from_slice(&0x12345678u32.to_le_bytes());
    bytes[0x20c..0x210].copy_from_slice(&2u32.to_le_bytes());
    bytes[0x210..0x214].copy_from_slice(&39u32.to_le_bytes());
    bytes[0x218..0x21c].copy_from_slice(&0x480u32.to_le_bytes());
    bytes[0x480..0x484].copy_from_slice(b"RSDS");
    bytes[0x484..0x494].copy_from_slice(&[
        0x33, 0x22, 0x11, 0x00, 0x55, 0x44, 0x77, 0x66, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ]);
    bytes[0x494..0x498].copy_from_slice(&2u32.to_le_bytes());
    bytes[0x498..0x4a7].copy_from_slice(b"build\\demo.pdb\0");
    let file = s.0.join("sample.pe");
    fs::write(&file, &bytes).unwrap();
    let script = s.write(
        "debug.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, debug_count, debug_size, debug_timestamp, debug_kind, debug_type, debug_pdb_path, debug_pdb_guid, debug_pdb_age\nlet report: Format = probe(analyze(\"sample.pe\", 4096))\nprint debug_count(report)\nprint debug_size(report, 0)\nprint debug_timestamp(report, 0)\nprint debug_kind(report, 0)\nprint debug_type(report, 0)\nprint debug_pdb_path(report, 0)\nprint debug_pdb_guid(report, 0)\nprint debug_pdb_age(report, 0)\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"1\n39\n305419896\n2\ncodeview\nbuild\\demo.pdb\n00112233-4455-6677-8899-aabbccddeeff\n2\n");

    let mut invalid = bytes;
    invalid[0x98 + 164..0x98 + 168].copy_from_slice(&27u32.to_le_bytes());
    fs::write(&file, invalid).unwrap();
    let vm = run_vm();
    let native = run_native();
    assert!(!vm.status.success());
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&vm.stderr).contains("PE debug directory has a partial entry"));
    assert!(
        String::from_utf8_lossy(&native.stderr).contains("PE debug directory has a partial entry")
    );
}

#[test]
fn native_pe_certificates_match_vm_and_reject_malformed_tables() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut bytes = vec![0u8; 0x22c];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    bytes[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x98 + 108..0x98 + 112].copy_from_slice(&5u32.to_le_bytes());
    bytes[0x98 + 144..0x98 + 148].copy_from_slice(&0x208u32.to_le_bytes());
    bytes[0x98 + 148..0x98 + 152].copy_from_slice(&32u32.to_le_bytes());
    let section = 0x80 + 4 + 20 + 0xf0;
    bytes[section + 16..section + 20].copy_from_slice(&4u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x200..0x204].copy_from_slice(b"CODE");
    bytes[0x208..0x20c].copy_from_slice(&11u32.to_le_bytes());
    bytes[0x20c..0x20e].copy_from_slice(&0x200u16.to_le_bytes());
    bytes[0x20e..0x210].copy_from_slice(&2u16.to_le_bytes());
    bytes[0x210..0x213].copy_from_slice(b"ABC");
    bytes[0x218..0x21c].copy_from_slice(&12u32.to_le_bytes());
    bytes[0x21c..0x21e].copy_from_slice(&0x100u16.to_le_bytes());
    bytes[0x21e..0x220].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x220..0x224].copy_from_slice(b"DATA");
    let file = s.0.join("sample.pe");
    fs::write(&file, &bytes).unwrap();
    let script = s.write(
        "certificates.gak",
        "requires { file.read }\nfrom std.binary import analyze, extract, size\nfrom std.bytes import to_hex\nfrom std.formats import probe, certificate_count, certificate_data, certificate_offset, certificate_size, certificate_revision, certificate_type\nfrom std.iter import range\nlet report: Format = probe(analyze(\"sample.pe\", 4096))\nprint certificate_count(report)\nfor index in range(certificate_count(report)) {\n    let payload: Source = certificate_data(report, index)\n    print certificate_offset(report, index)\n    print certificate_size(report, index)\n    print certificate_revision(report, index)\n    print certificate_type(report, index)\n    print to_hex(extract(payload, 0, size(payload)))\n}\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        native.stdout,
        b"2\n528\n3\n512\n2\n414243\n544\n4\n256\n1\n44415441\n"
    );

    for (offset, replacement, error) in [
        (
            0x98 + 144,
            0x209u32.to_le_bytes(),
            "PE certificate table is not 8-byte aligned",
        ),
        (
            0x98 + 144,
            0x200u32.to_le_bytes(),
            "PE certificate table overlaps headers or sections",
        ),
        (
            0x208,
            7u32.to_le_bytes(),
            "PE certificate entry is shorter than its header",
        ),
    ] {
        let mut invalid = bytes.clone();
        invalid[offset..offset + 4].copy_from_slice(&replacement);
        fs::write(&file, invalid).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success());
        assert!(!native.status.success());
        assert!(String::from_utf8_lossy(&vm.stderr).contains(error));
        assert!(String::from_utf8_lossy(&native.stderr).contains(error));
    }
}

#[test]
fn native_pe_exports_match_vm_for_names_ordinals_and_forwarders() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let optional = 0x98;
    let section = optional + 0xf0;
    let mut bytes = vec![0u8; 0x600];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[optional + 108..optional + 112].copy_from_slice(&1u32.to_le_bytes());
    bytes[optional + 112..optional + 116].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[optional + 116..optional + 120].copy_from_slice(&0x100u32.to_le_bytes());
    bytes[section..section + 6].copy_from_slice(b".edata");
    bytes[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    let text = section + 40;
    bytes[text..text + 5].copy_from_slice(b".text");
    bytes[text + 8..text + 12].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[text + 12..text + 16].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[text + 16..text + 20].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[text + 20..text + 24].copy_from_slice(&0x400u32.to_le_bytes());
    bytes[0x210..0x214].copy_from_slice(&5u32.to_le_bytes());
    bytes[0x214..0x218].copy_from_slice(&3u32.to_le_bytes());
    bytes[0x218..0x21c].copy_from_slice(&2u32.to_le_bytes());
    bytes[0x21c..0x220].copy_from_slice(&0x1040u32.to_le_bytes());
    bytes[0x220..0x224].copy_from_slice(&0x1060u32.to_le_bytes());
    bytes[0x224..0x228].copy_from_slice(&0x1070u32.to_le_bytes());
    bytes[0x240..0x244].copy_from_slice(&0x2000u32.to_le_bytes());
    bytes[0x244..0x248].copy_from_slice(&0x1080u32.to_le_bytes());
    bytes[0x248..0x24c].copy_from_slice(&0x3000u32.to_le_bytes());
    bytes[0x260..0x264].copy_from_slice(&0x10a0u32.to_le_bytes());
    bytes[0x264..0x268].copy_from_slice(&0x10a8u32.to_le_bytes());
    bytes[0x272..0x274].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x280..0x28d].copy_from_slice(b"OTHER.Target\0");
    bytes[0x2a0..0x2a6].copy_from_slice(b"Alpha\0");
    bytes[0x2a8..0x2ad].copy_from_slice(b"Beta\0");
    bytes[0x400..0x402].copy_from_slice(&[0x90, 0xc3]);
    let file = s.0.join("exports.pe");
    fs::write(&file, &bytes).unwrap();
    let script = s.write(
        "exports.gak",
        "requires { file.read }\nfrom std.binary import analyze, size, deep, value\nfrom std.formats import probe, export_count, export_name, export_ordinal, export_address, export_target, export_kind, export_summary, export_view\nfrom std.iter import range\nfrom std.result import is_error, message\nlet report: Format = probe(analyze(\"exports.pe\", 4096))\nlet body: Source = export_view(report, 0, 2)\nfn forwarded() -> Result<i64> = export_address(report, 1)\nfn forwarded_view() -> Result<Source> = export_view(report, 1, 2)\nfn unmapped_view() -> Result<Source> = export_view(report, 2, 2)\nfn negative_view() -> Result<Source> = export_view(report, 1, -1)\nprint export_count(report)\nprint export_address(report, 0)\nprint size(body)\nprint value(deep(body, 0, \"u8\"))\nfor index in range(export_count(report)) {\n    print export_summary(report, index)\n    print export_name(report, index)\n    print export_ordinal(report, index)\n    print export_target(report, index)\n    print export_kind(report, index)\n}\nprint is_error(forwarded())\nprint message(forwarded())\nprint message(forwarded_view())\nprint message(unmapped_view())\nprint message(negative_view())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run_vm = || {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let run_native = || {
        Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run_vm();
    let native = run_native();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    let output = String::from_utf8_lossy(&vm.stdout);
    assert!(output.contains("Alpha (#5) @ 0x2000"));
    assert!(output.contains("Beta (#6) -> OTHER.Target"));
    assert!(output.contains("#7 @ 0x3000"));
    assert!(output.contains("forwarded export has no direct address"));
    assert!(output.contains("2\n144\n"));
    assert!(output.contains("RVA is not mapped to PE file bytes"));
    assert!(output.contains("RVA view length must not be negative"));

    for (label, offset, replacement, error) in [
        (
            "invalid ordinal index",
            0x270,
            3u16.to_le_bytes().to_vec(),
            "PE export name ordinal index out of range",
        ),
        (
            "named empty address",
            0x240,
            0u32.to_le_bytes().to_vec(),
            "PE export name points to an empty address",
        ),
    ] {
        let mut invalid = bytes.clone();
        invalid[offset..offset + replacement.len()].copy_from_slice(&replacement);
        fs::write(&file, invalid).unwrap();
        let vm = run_vm();
        let native = run_native();
        assert!(!vm.status.success(), "{label}");
        assert!(!native.status.success(), "{label}");
        assert!(
            String::from_utf8_lossy(&vm.stderr).contains(error),
            "{label}"
        );
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(error),
            "{label}"
        );
    }
}

#[test]
fn native_pe_and_elf_dependencies_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut pe = vec![0u8; 0x400];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x014cu16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xe0u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x10bu16.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
    pe[0x98 + 92..0x98 + 96].copy_from_slice(&2u32.to_le_bytes());
    pe[0x98 + 104..0x98 + 108].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&40u32.to_le_bytes());
    let section = 0x98 + 0xe0;
    pe[section..section + 6].copy_from_slice(b".idata");
    pe[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    pe[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    pe[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
    pe[0x20c..0x210].copy_from_slice(&0x1080u32.to_le_bytes());
    pe[0x210..0x214].copy_from_slice(&0x1060u32.to_le_bytes());
    pe[0x240..0x244].copy_from_slice(&0x10a0u32.to_le_bytes());
    pe[0x244..0x248].copy_from_slice(&(1u32 << 31 | 7).to_le_bytes());
    pe[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
    pe[0x2a2..0x2ae].copy_from_slice(b"CreateFileW\0");

    let mut elf = vec![0u8; 0x300];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[1, 1, 1]);
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&3u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
    elf[28..32].copy_from_slice(&52u32.to_le_bytes());
    elf[40..42].copy_from_slice(&52u16.to_le_bytes());
    elf[42..44].copy_from_slice(&32u16.to_le_bytes());
    elf[44..46].copy_from_slice(&2u16.to_le_bytes());
    elf[52..56].copy_from_slice(&1u32.to_le_bytes());
    elf[60..64].copy_from_slice(&0x1000u32.to_le_bytes());
    elf[68..72].copy_from_slice(&0x300u32.to_le_bytes());
    elf[72..76].copy_from_slice(&0x300u32.to_le_bytes());
    elf[76..80].copy_from_slice(&5u32.to_le_bytes());
    elf[84..88].copy_from_slice(&2u32.to_le_bytes());
    elf[88..92].copy_from_slice(&0x100u32.to_le_bytes());
    elf[92..96].copy_from_slice(&0x1100u32.to_le_bytes());
    elf[100..104].copy_from_slice(&32u32.to_le_bytes());
    elf[104..108].copy_from_slice(&32u32.to_le_bytes());
    elf[0x100..0x108].copy_from_slice(&[1, 0, 0, 0, 1, 0, 0, 0]);
    elf[0x108..0x110].copy_from_slice(&[5, 0, 0, 0, 0, 0x12, 0, 0]);
    elf[0x110..0x118].copy_from_slice(&[10, 0, 0, 0, 32, 0, 0, 0]);
    elf[0x200..0x20e].copy_from_slice(b"\0libsample.so\0");
    let mut delay = vec![0u8; 0x400];
    delay[..2].copy_from_slice(b"MZ");
    delay[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    delay[0x80..0x84].copy_from_slice(b"PE\0\0");
    delay[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    delay[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    delay[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    let optional = 0x98;
    delay[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    delay[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
    delay[optional + 108..optional + 112].copy_from_slice(&14u32.to_le_bytes());
    delay[optional + 120..optional + 124].copy_from_slice(&0x1000u32.to_le_bytes());
    delay[optional + 124..optional + 128].copy_from_slice(&40u32.to_le_bytes());
    delay[optional + 216..optional + 220].copy_from_slice(&0x1100u32.to_le_bytes());
    delay[optional + 220..optional + 224].copy_from_slice(&64u32.to_le_bytes());
    let section = optional + 0xf0;
    delay[section..section + 6].copy_from_slice(b".idata");
    delay[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes());
    delay[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    delay[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
    delay[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    delay[0x200..0x204].copy_from_slice(&0x1040u32.to_le_bytes());
    delay[0x20c..0x210].copy_from_slice(&0x1080u32.to_le_bytes());
    delay[0x210..0x214].copy_from_slice(&0x1060u32.to_le_bytes());
    delay[0x240..0x248].copy_from_slice(&0x10a0u64.to_le_bytes());
    delay[0x248..0x250].copy_from_slice(&(1u64 << 63 | 7).to_le_bytes());
    delay[0x280..0x28d].copy_from_slice(b"KERNEL32.dll\0");
    delay[0x2a2..0x2ae].copy_from_slice(b"CreateFileW\0");
    delay[0x300..0x304].copy_from_slice(&1u32.to_le_bytes());
    delay[0x304..0x308].copy_from_slice(&0x1160u32.to_le_bytes());
    delay[0x30c..0x310].copy_from_slice(&0x1150u32.to_le_bytes());
    delay[0x310..0x314].copy_from_slice(&0x1140u32.to_le_bytes());
    delay[0x340..0x348].copy_from_slice(&0x1180u64.to_le_bytes());
    delay[0x348..0x350].copy_from_slice(&(1u64 << 63 | 9).to_le_bytes());
    delay[0x360..0x36b].copy_from_slice(b"USER32.dll\0");
    delay[0x382..0x38e].copy_from_slice(b"MessageBoxA\0");
    let mut delay_va = delay.clone();
    let image_base = 0x1000_0000u64;
    delay_va[optional + 24..optional + 32].copy_from_slice(&image_base.to_le_bytes());
    delay_va[0x300..0x304].fill(0);
    delay_va[0x304..0x308].copy_from_slice(&((image_base + 0x1160) as u32).to_le_bytes());
    delay_va[0x30c..0x310].copy_from_slice(&((image_base + 0x1150) as u32).to_le_bytes());
    delay_va[0x310..0x314].copy_from_slice(&((image_base + 0x1140) as u32).to_le_bytes());
    delay_va[0x340..0x348].copy_from_slice(&(image_base + 0x1180).to_le_bytes());
    fs::write(s.0.join("sample.pe"), &pe).unwrap();
    fs::write(s.0.join("sample.elf"), &elf).unwrap();
    fs::write(s.0.join("sample-delay.pe"), &delay).unwrap();
    fs::write(s.0.join("sample-delay-va.pe"), &delay_va).unwrap();
    let fingerprint_script = s.write(
        "import-fingerprint.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, import_fingerprint\nfrom std.cli import arg\nprint import_fingerprint(probe(analyze(arg(0), 4096)))\n",
    );
    let built_fingerprint = s.compile(&fingerprint_script);
    assert!(built_fingerprint.status.success(), "{}", String::from_utf8_lossy(&built_fingerprint.stderr));
    let fingerprint_executable = PathBuf::from(String::from_utf8(built_fingerprint.stdout).unwrap().trim());
    let mut fingerprints = Vec::new();
    for fixture in ["sample.pe", "sample-delay.pe", "sample-delay-va.pe"] {
        let ast = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&fingerprint_script)
            .args(["--engine", "ast", "--allow-read"]).arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&fingerprint_script)
            .args(["--engine", "vm", "--allow-read"]).arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        let native = Command::new(&fingerprint_executable)
            .arg("--allow-read").arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        assert!(ast.status.success(), "{fixture}: {}", String::from_utf8_lossy(&ast.stderr));
        assert!(vm.status.success(), "{fixture}: {}", String::from_utf8_lossy(&vm.stderr));
        assert!(native.status.success(), "{fixture}: {}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(ast.stdout, vm.stdout, "{fixture}");
        assert_eq!(native.stdout, vm.stdout, "{fixture}");
        assert_eq!(vm.stdout.len(), 65);
        fingerprints.push(vm.stdout);
    }
    assert_ne!(fingerprints[0], fingerprints[1]);
    assert_eq!(fingerprints[1], fingerprints[2]);
    for engine in ["ast", "vm"] {
        let rejected = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&fingerprint_script)
            .args(["--engine", engine, "--allow-read"]).arg(&s.0)
            .args(["--", "sample.elf"]).output().unwrap();
        assert!(!rejected.status.success());
        assert!(String::from_utf8_lossy(&rejected.stderr).contains("PE imports require a PE image"));
    }
    let native_rejected = Command::new(&fingerprint_executable)
        .arg("--allow-read").arg(&s.0)
        .args(["--", "sample.elf"]).output().unwrap();
    assert!(!native_rejected.status.success());
    assert!(String::from_utf8_lossy(&native_rejected.stderr).contains("PE imports require a PE image"));
    let dependency_fingerprint_script = s.write(
        "dependency-fingerprint.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, dependency_fingerprint\nfrom std.cli import arg\nprint dependency_fingerprint(probe(analyze(arg(0), 4096)))\n",
    );
    let built_dependency_fingerprint = s.compile(&dependency_fingerprint_script);
    assert!(built_dependency_fingerprint.status.success(), "{}", String::from_utf8_lossy(&built_dependency_fingerprint.stderr));
    let dependency_fingerprint_executable = PathBuf::from(String::from_utf8(built_dependency_fingerprint.stdout).unwrap().trim());
    let mut dependency_fingerprints = Vec::new();
    for fixture in ["sample.pe", "sample-delay.pe", "sample-delay-va.pe", "sample.elf"] {
        let ast = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&dependency_fingerprint_script)
            .args(["--engine", "ast", "--allow-read"]).arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run").arg(&dependency_fingerprint_script)
            .args(["--engine", "vm", "--allow-read"]).arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        let native = Command::new(&dependency_fingerprint_executable)
            .arg("--allow-read").arg(&s.0)
            .args(["--", fixture]).output().unwrap();
        assert!(ast.status.success(), "{fixture}: {}", String::from_utf8_lossy(&ast.stderr));
        assert!(vm.status.success(), "{fixture}: {}", String::from_utf8_lossy(&vm.stderr));
        assert!(native.status.success(), "{fixture}: {}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(ast.stdout, vm.stdout, "{fixture}");
        assert_eq!(native.stdout, vm.stdout, "{fixture}");
        assert_eq!(vm.stdout.len(), 65);
        dependency_fingerprints.push(vm.stdout);
    }
    assert_ne!(dependency_fingerprints[0], dependency_fingerprints[1]);
    assert_eq!(dependency_fingerprints[1], dependency_fingerprints[2]);
    assert_ne!(dependency_fingerprints[0], dependency_fingerprints[3]);
    let script = s.write(
        "dependencies.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, kind, dependency_count, dependency_name, needed_count, needed_name, import_count, import_library, import_symbol, import_kind, import_summary, delay_dependency_count, delay_dependency_name, delay_import_count, delay_import_library, delay_import_symbol, delay_import_kind, delay_import_summary\nfrom std.iter import range\nfrom std.cli import arg\nfrom std.result import is_error, message\nlet report: Format = probe(analyze(arg(0), 4096))\nfn missing() -> Result<str> = dependency_name(report, 1)\nprint kind(report)\nprint dependency_count(report)\nprint dependency_name(report, 0)\nif kind(report) == \"elf\" {\n    print needed_count(report)\n    print needed_name(report, 0)\n} else {\n    print import_count(report)\n    for index in range(import_count(report)) {\n        print import_summary(report, index)\n        print import_library(report, index)\n        print import_symbol(report, index)\n        print import_kind(report, index)\n    }\n    print delay_dependency_count(report)\n    for index in range(delay_dependency_count(report)) {\n        print delay_dependency_name(report, index)\n    }\n    print delay_import_count(report)\n    for index in range(delay_import_count(report)) {\n        print delay_import_summary(report, index)\n        print delay_import_library(report, index)\n        print delay_import_symbol(report, index)\n        print delay_import_kind(report, index)\n    }\n}\nprint is_error(missing())\nprint message(missing())\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for fixture in [
        "sample.pe",
        "sample.elf",
        "sample-delay.pe",
        "sample-delay-va.pe",
    ] {
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        assert!(
            vm.status.success(),
            "{fixture}: {}",
            String::from_utf8_lossy(&vm.stderr)
        );
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        assert!(
            native.status.success(),
            "{fixture}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout, "{fixture}");
        if fixture == "sample.pe" {
            assert!(String::from_utf8_lossy(&vm.stdout).contains("KERNEL32.dll!CreateFileW"));
            assert!(String::from_utf8_lossy(&vm.stdout).contains("KERNEL32.dll!#7"));
        }
        if fixture.starts_with("sample-delay") {
            assert!(String::from_utf8_lossy(&vm.stdout).contains("USER32.dll!MessageBoxA"));
            assert!(String::from_utf8_lossy(&vm.stdout).contains("USER32.dll!#9"));
        }
    }

    let iat_script = s.write(
        "import-addresses.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.formats import probe, import_iat_rva, delay_import_iat_rva, delay_import_count\nfrom std.cli import arg\nlet report = probe(analyze(arg(0), 4096))\nprint import_iat_rva(report, 0)\nprint import_iat_rva(report, 1)\nif delay_import_count(report) > 0 {\n    print delay_import_iat_rva(report, 0)\n    print delay_import_iat_rva(report, 1)\n}\n",
    );
    let built = s.compile(&iat_script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let iat_executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    for (fixture, expected) in [
        ("sample.pe", "4192\n4196\n"),
        ("sample-delay.pe", "4192\n4200\n4432\n4440\n"),
        ("sample-delay-va.pe", "4192\n4200\n4432\n4440\n"),
    ] {
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&iat_script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        let native = Command::new(&iat_executable)
            .arg("--allow-read")
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        assert!(
            vm.status.success(),
            "{fixture}: {}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{fixture}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&vm.stdout), expected, "{fixture}");
        assert_eq!(native.stdout, vm.stdout, "{fixture}");
    }
    let mut missing_iat = pe.clone();
    missing_iat[0x210..0x214].fill(0);
    fs::write(s.0.join("missing-iat.pe"), missing_iat).unwrap();
    let missing_vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&iat_script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .args(["--", "missing-iat.pe"])
        .output()
        .unwrap();
    let missing_native = Command::new(&iat_executable)
        .arg("--allow-read")
        .arg(&s.0)
        .args(["--", "missing-iat.pe"])
        .output()
        .unwrap();
    assert!(!missing_vm.status.success());
    assert!(!missing_native.status.success());
    assert!(String::from_utf8_lossy(&missing_vm.stderr).contains("import has no address table"));
    assert!(String::from_utf8_lossy(&missing_native.stderr).contains("import has no address table"));

    let mut invalid_ordinal = pe.clone();
    invalid_ordinal[0x244..0x248].copy_from_slice(&(1u32 << 31 | 1u32 << 16 | 7).to_le_bytes());
    let mut invalid_iat = pe.clone();
    invalid_iat[0x210..0x214].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut invalid_delay = delay.clone();
    invalid_delay[0x300..0x304].copy_from_slice(&2u32.to_le_bytes());
    let mut invalid_delay_va = delay_va.clone();
    invalid_delay_va[0x304..0x308].copy_from_slice(&0x1160u32.to_le_bytes());
    let mut invalid_delay_iat_va = delay_va.clone();
    invalid_delay_iat_va[0x30c..0x310].copy_from_slice(&0x1150u32.to_le_bytes());
    pe[0x98 + 108..0x98 + 112].copy_from_slice(&20u32.to_le_bytes());
    elf[100..104].copy_from_slice(&40u32.to_le_bytes());
    elf[104..108].copy_from_slice(&40u32.to_le_bytes());
    elf[0x118..0x120].copy_from_slice(&[5, 0, 0, 0, 0, 0x12, 0, 0]);
    for (fixture, bytes, error) in [
        (
            "invalid.pe",
            pe,
            "PE import directory has no null descriptor",
        ),
        ("invalid.elf", elf, "duplicate ELF DT_STRTAB"),
        (
            "invalid-ordinal.pe",
            invalid_ordinal,
            "PE import ordinal has reserved bits set",
        ),
        (
            "invalid-iat.pe",
            invalid_iat,
            "PE import address table RVA outside PE address space",
        ),
        (
            "invalid-delay.pe",
            invalid_delay,
            "PE delay import descriptor has reserved attribute bits",
        ),
        (
            "invalid-delay-va.pe",
            invalid_delay_va,
            "PE delay import VA is below image base",
        ),
        (
            "invalid-delay-iat-va.pe",
            invalid_delay_iat_va,
            "PE delay import VA is below image base",
        ),
    ] {
        fs::write(s.0.join(fixture), bytes).unwrap();
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .args(["--", fixture])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{fixture}");
        assert!(!native.status.success(), "{fixture}");
        assert!(
            String::from_utf8_lossy(&vm.stderr).contains(error),
            "{fixture}"
        );
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(error),
            "{fixture}"
        );
    }
}

#[test]
fn native_format_address_mapping_boundaries_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut pe = vec![0u8; 0x120];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    pe[0x40..0x44].copy_from_slice(b"PE\0\0");
    pe[0x44..0x46].copy_from_slice(&0x014cu16.to_le_bytes());
    pe[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
    pe[0x54..0x56].copy_from_slice(&0x60u16.to_le_bytes());
    pe[0x58..0x5a].copy_from_slice(&0x10bu16.to_le_bytes());
    pe[0x68..0x6c].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0x94..0x98].copy_from_slice(&0x100u32.to_le_bytes());
    pe[0xc0..0xc4].copy_from_slice(&0x20u32.to_le_bytes());
    pe[0xc4..0xc8].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0xc8..0xcc].copy_from_slice(&0x10u32.to_le_bytes());
    pe[0xcc..0xd0].copy_from_slice(&0x100u32.to_le_bytes());
    pe[0x100..0x110].copy_from_slice(b"0123456789abcdef");
    pe[0x110..0x120].copy_from_slice(b"PE-OVERLAY-TEST!");

    let mut elf = vec![0u8; 0x120];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[1, 1, 1]);
    elf[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf[18..20].copy_from_slice(&3u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
    elf[28..32].copy_from_slice(&52u32.to_le_bytes());
    elf[40..42].copy_from_slice(&52u16.to_le_bytes());
    elf[42..44].copy_from_slice(&32u16.to_le_bytes());
    elf[44..46].copy_from_slice(&1u16.to_le_bytes());
    elf[52..56].copy_from_slice(&1u32.to_le_bytes());
    elf[56..60].copy_from_slice(&0x100u32.to_le_bytes());
    elf[60..64].copy_from_slice(&0x1000u32.to_le_bytes());
    elf[68..72].copy_from_slice(&0x10u32.to_le_bytes());
    elf[72..76].copy_from_slice(&0x20u32.to_le_bytes());
    elf[76..80].copy_from_slice(&5u32.to_le_bytes());
    elf[0x100..0x110].copy_from_slice(b"0123456789abcdef");
    elf[0x110..0x120].copy_from_slice(b"ELF-OVERLAY-TST!");

    for (label, bytes, mapper, missing) in [("pe", pe, "rva", 0x2000), ("elf", elf, "va", 0x2000)] {
        let wrong = if mapper == "rva" { "va" } else { "rva" };
        let file = s.0.join(format!("{label}.bin"));
        fs::write(&file, bytes).unwrap();
        let script = s.write(
            &format!("{label}-mapping.gak"),
            &format!("requires {{ file.read }}\nfrom std.binary import analyze, sha256, size\nfrom std.formats import probe, overlay, entry_view, rva, va, rva_offset, va_offset, offset_rva, offset_va\nfrom std.result import is_error\nlet report: Format = probe(analyze(\"{label}.bin\", 1024))\nfn header() -> Result<Source> = {mapper}(report, 0, 4)\nfn virtual_only() -> Result<Source> = {mapper}(report, 0x1010, 1)\nfn crossing() -> Result<Source> = {mapper}(report, 0x100f, 2)\nfn missing() -> Result<Source> = {mapper}(report, {missing}, 1)\nfn empty() -> Result<Source> = {mapper}(report, 0x1000, 0)\nfn missing_offset() -> Result<i64> = {mapper}_offset(report, {missing})\nfn wrong_offset() -> Result<i64> = {wrong}_offset(report, 0x1000)\nfn missing_inverse() -> Result<i64> = offset_{mapper}(report, 0x110)\nfn wrong_inverse() -> Result<i64> = offset_{wrong}(report, 0x100)\nfn negative_inverse() -> Result<i64> = offset_{mapper}(report, -1)\nprint entry_view(report, 8)\nprint sha256({mapper}(report, 0x1000, 16))\nprint size(overlay(report))\nprint is_error(header())\nprint is_error(virtual_only())\nprint is_error(crossing())\nprint is_error(missing())\nprint is_error(empty())\nprint {mapper}_offset(report, 0x1000)\nprint {mapper}_offset(report, 0x100f)\nprint is_error(missing_offset())\nprint is_error(wrong_offset())\nprint offset_{mapper}(report, 0x100)\nprint offset_{mapper}(report, 0x10f)\nprint is_error(missing_inverse())\nprint is_error(wrong_inverse())\nprint is_error(negative_inverse())\n"),
        );
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap();
        assert!(
            vm.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&vm.stderr)
        );
        let ast = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "ast", "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap();
        assert!(
            ast.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&ast.stderr)
        );
        assert_eq!(ast.stdout, vm.stdout, "{label}");
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .output()
            .unwrap();
        assert!(
            native.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, vm.stdout, "{label}");
        assert!(
            vm.stdout
                .ends_with(b"256\n271\ntrue\ntrue\n4096\n4111\ntrue\ntrue\ntrue\n"),
            "{label}"
        );
    }
}

#[test]
fn native_pe_high_image_base_addresses_match_interpreters() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut pe = vec![0u8; 0x220];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    pe[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0xb0..0xb8].copy_from_slice(&0x8000_0000_0000_0000u64.to_le_bytes());
    pe[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
    pe[0x190..0x194].copy_from_slice(&0x20u32.to_le_bytes());
    pe[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
    pe[0x198..0x19c].copy_from_slice(&0x10u32.to_le_bytes());
    pe[0x19c..0x1a0].copy_from_slice(&0x200u32.to_le_bytes());
    pe[0x200..0x210].copy_from_slice(b"0123456789abcdef");
    let mut overflow = pe.clone();
    overflow[0xb0..0xb8].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(s.0.join("high.exe"), pe).unwrap();
    fs::write(s.0.join("overflow.exe"), overflow).unwrap();
    let script = s.write(
        "pe-high-address.gak",
        "requires { file.read }\nfrom std.binary import analyze, size\nfrom std.formats import probe, image_base, pe_va, pe_va_offset, offset_pe_va, pe_va_at, pe_va_offset_at, offset_pe_va_at\nfrom std.result import is_error\nlet report: Format = probe(analyze(\"high.exe\", 1024))\nlet overflow_report: Format = probe(analyze(\"overflow.exe\", 1024))\nfn below_base() -> Result<Source> = pe_va(report, 0x7fffffffffffffffu64, 1)\nfn overflow_va() -> Result<u64> = offset_pe_va(overflow_report, 0x203)\nfn below_loaded() -> Result<Source> = pe_va_at(report, 0x9000000000000000u64, 0x8fffffffffffffffu64, 1)\nfn loaded_overflow() -> Result<u64> = offset_pe_va_at(report, 18446744073709551615u64, 0x203)\nfn range_overflow() -> Result<Source> = pe_va_at(report, 0xffffffffffffefffu64, 0xffffffffffffffffu64, 2)\nfn overlay() -> Result<u64> = offset_pe_va(report, 0x210)\nprint image_base(report)\nprint pe_va_offset(report, 0x8000000000001003u64)\nprint offset_pe_va(report, 0x203)\nprint size(pe_va(report, 0x8000000000001000u64, 4))\nprint is_error(below_base())\nprint is_error(overlay())\nprint is_error(overflow_va())\nprint pe_va(report, 0x8000000000001000u64, 4)\nprint pe_va_at(report, 0x9000000000000000u64, 0x9000000000001000u64, 4)\nprint pe_va_offset_at(report, 0x9000000000000000u64, 0x9000000000001003u64) == 0x203\nprint offset_pe_va_at(report, 0x9000000000000000u64, 0x203) == 0x9000000000001003u64\nprint is_error(below_loaded())\nprint is_error(loaded_overflow())\nprint is_error(range_overflow())\n",
    );
    let run = |engine| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run("vm");
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(vm
        .stdout
        .starts_with(b"9223372036854775808\n515\n9223372036854779907\n4\ntrue\ntrue\ntrue\n"));
    assert!(String::from_utf8_lossy(&vm.stdout).contains("PE VA 0x8000000000001000"));
    assert!(String::from_utf8_lossy(&vm.stdout).contains("PE VA 0x9000000000001000"));
    assert!(vm.stdout.ends_with(b"true\ntrue\ntrue\ntrue\ntrue\n"));
    let ast = run("ast");
    assert!(
        ast.status.success(),
        "{}",
        String::from_utf8_lossy(&ast.stderr)
    );
    assert_eq!(ast.stdout, vm.stdout);
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_elf_high_unsigned_addresses_match_interpreters() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut elf = vec![0u8; 0x120];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]);
    elf[16..18].copy_from_slice(&3u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&0x8000_0000_0000_1000u64.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&1u16.to_le_bytes());
    elf[64..68].copy_from_slice(&1u32.to_le_bytes());
    elf[68..72].copy_from_slice(&5u32.to_le_bytes());
    elf[72..80].copy_from_slice(&0x100u64.to_le_bytes());
    elf[80..88].copy_from_slice(&0x8000_0000_0000_1000u64.to_le_bytes());
    elf[96..104].copy_from_slice(&16u64.to_le_bytes());
    elf[104..112].copy_from_slice(&32u64.to_le_bytes());
    elf[0x100..0x110].copy_from_slice(b"0123456789abcdef");
    fs::write(s.0.join("high.elf"), elf).unwrap();
    let script = s.write(
        "high-address.gak",
        "requires { file.read }\nfrom std.binary import analyze, size\nfrom std.formats import probe, va_u64, va_offset_u64, offset_va, offset_va_u64, elf_va_at, elf_va_offset_at, offset_elf_va_at\nfrom std.result import is_error\nlet report: Format = probe(analyze(\"high.elf\", 1024))\nfn signed_inverse() -> Result<i64> = offset_va(report, 0x100)\nfn unbacked() -> Result<Source> = va_u64(report, 0x8000000000001010u64, 1)\nfn below_bias() -> Result<Source> = elf_va_at(report, 0x1000000000000000u64, 0x0fffffffffffffffu64, 1)\nfn overflow_bias() -> Result<u64> = offset_elf_va_at(report, 0x8000000000000000u64, 0x103)\nfn range_overflow() -> Result<Source> = elf_va_at(report, 0x7fffffffffffefffu64, 0xffffffffffffffffu64, 2)\nprint size(va_u64(report, 0x8000000000001000u64, 4))\nprint va_offset_u64(report, 0x8000000000001003u64)\nprint offset_va_u64(report, 0x103)\nprint is_error(signed_inverse())\nprint is_error(unbacked())\nprint size(elf_va_at(report, 0x1000000000000000u64, 0x9000000000001000u64, 4))\nprint elf_va_offset_at(report, 0x1000000000000000u64, 0x9000000000001003u64) == 0x103\nprint offset_elf_va_at(report, 0x1000000000000000u64, 0x103) == 0x9000000000001003u64\nprint elf_va_at(report, 0x1000000000000000u64, 0x9000000000001000u64, 4)\nprint is_error(below_bias())\nprint is_error(overflow_bias())\nprint is_error(range_overflow())\n",
    );
    let run = |engine| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-read"])
            .arg(&s.0)
            .output()
            .unwrap()
    };
    let vm = run("vm");
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(vm
        .stdout
        .starts_with(b"4\n259\n9223372036854779907\ntrue\ntrue\n4\ntrue\ntrue\n"));
    assert!(String::from_utf8_lossy(&vm.stdout).contains("ELF VA 0x9000000000001000"));
    assert!(vm.stdout.ends_with(b"true\ntrue\ntrue\n"));
    let ast = run("ast");
    assert!(
        ast.status.success(),
        "{}",
        String::from_utf8_lossy(&ast.stderr)
    );
    assert_eq!(ast.stdout, vm.stdout);
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_format_address_views_match_vm_for_pe_and_elf() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let (mapped, wrong) = if cfg!(windows) {
        ("rva", "va")
    } else {
        ("va", "rva")
    };
    let source = format!(
        "requires {{ file.read }}\nfrom std.binary import analyze, sha256, size, value, view\nfrom std.formats import probe, field, overlay, entry_view, rva, va\nfrom std.result import is_error\nfrom std.cli import arg\nlet report: Format = probe(analyze(arg(0), 67108864))\nlet entry: Source = entry_view(report, 8)\nlet mapped: Source = {mapped}(report, value(field(report, \"entry\")), 8)\nlet trailing: Source = overlay(report)\nfn wrong_format() -> Result<Source> = {wrong}(report, 0, 1)\nfn missing_address() -> Result<Source> = {mapped}(report, 9223372036854775807, 1)\nfn empty_entry() -> Result<Source> = entry_view(report, 0)\nprint entry\nprint mapped\nprint view(mapped, 1, 2)\nprint sha256(entry)\nprint size(trailing)\nprint trailing\nprint is_error(wrong_format())\nprint is_error(missing_address())\nprint is_error(empty_entry())\n"
    );
    let script = s.write("address-views.gak", &source);
    let input = if cfg!(windows) {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join("System32/notepad.exe")
    } else {
        PathBuf::from("/usr/bin/true")
    };
    let root = input.parent().unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_format_sections_match_vm_and_keep_data_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let data_index = if cfg!(windows) { 0 } else { 1 };
    let script = s.write(
        "format-sections.gak",
        &format!("requires {{ file.read }}\nfrom std.binary import analyze, sha256, size as binary_size, value_u64\nfrom std.formats import probe, section, section_at_offset, section_at_address, field, name, offset, size, virtual_size, address, address_u64, flags, flags_u64, writable, executable, data\nfrom std.result import is_error\nfrom std.cli import arg\nlet report: Format = probe(analyze(arg(0), 67108864))\nlet first: Section = section(report, 0)\nlet chosen: Section = section(report, {data_index})\nfn invalid_section() -> Result<Section> = section(report, 999999)\nfn invalid_offset() -> Result<Section> = section_at_offset(report, -1)\nfn invalid_address() -> Result<Section> = section_at_address(report, 0xffffffffffffffffu64)\nimpact report\nimpact first\nimpact chosen\nprint name(first)\nprint offset(first)\nprint size(first)\nprint virtual_size(first)\nprint address(first)\nprint address_u64(first)\nprint flags(first)\nprint flags_u64(first)\nprint writable(first)\nprint executable(first)\nprint is_error(invalid_section())\nprint name(chosen)\nprint name(section_at_offset(report, offset(chosen)))\nprint name(section_at_address(report, value_u64(field(report, \"entry\"))))\nprint is_error(invalid_offset())\nprint is_error(invalid_address())\nprint binary_size(data(chosen))\nprint sha256(data(chosen))\n"),
    );
    let input = if cfg!(windows) {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join("System32/notepad.exe")
    } else {
        PathBuf::from("/usr/bin/true")
    };
    let root = input.parent().unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_elf_section_address_lookup_rejects_nonalloc_and_relocatable_sections() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut nonalloc = elf_dynamic_symbol_fixture(true, false);
    nonalloc[0x3c8..0x3d0].fill(0);
    let mut relocatable = elf_dynamic_symbol_fixture(true, false);
    relocatable[16..18].copy_from_slice(&1u16.to_le_bytes());
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let script = s.write(
        "section-address.gak",
        &format!(
            "let nonalloc = std.formats.probe(std.binary.snapshot(std.binary.from_hex(\"{}\")))\nlet relocatable = std.formats.probe(std.binary.snapshot(std.binary.from_hex(\"{}\")))\nfn missing() -> Result<Section> = std.formats.section_at_address(nonalloc, 0u64)\nfn ambiguous() -> Result<Section> = std.formats.section_at_address(relocatable, 0u64)\nprint std.result.message(missing())\nprint std.result.message(ambiguous())\n",
            hex(&nonalloc),
            hex(&relocatable)
        ),
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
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
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        "address is not within a section\nsection address lookup is unavailable for relocatable ELF\n"
    );
}

#[test]
fn native_format_profile_matches_vm_for_executable_and_rejects_bad_header() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut source = String::from(
        "requires { file.read }\nfrom std.binary import analyze, value, offset, width\nfrom std.formats import probe, kind, bits, endian, arch, count, signal, field\nfrom std.result import is_error\nfrom std.cli import arg\nlet report: Format = probe(analyze(arg(0), 67108864))\nfn invalid_signal() -> Result<str> = signal(report, \"invalid.signal\")\nfn invalid_field() -> Result<Observation> = field(report, \"invalid.field\")\nprint kind(report)\nprint bits(report)\nprint endian(report)\nprint arch(report)\nprint count(report)\nprint value(field(report, \"machine\"))\nprint offset(field(report, \"entry\"))\nprint width(field(report, \"entry\"))\nprint value(field(report, \"sections\"))\n",
    );
    for signal in [
        "pe.high_entropy_va",
        "pe.dynamic_base",
        "pe.nx_compat",
        "pe.guard_cf",
        "pe.section_wx",
        "elf.et_dyn",
        "elf.gnu_stack_nx",
        "elf.gnu_relro",
        "elf.bind_now",
        "elf.relro_now",
        "elf.load_rwx",
    ] {
        source.push_str(&format!("print signal(report, \"{signal}\")\n"));
    }
    source.push_str("print is_error(invalid_signal())\nprint is_error(invalid_field())\n");
    let script = s.write("format-profile.gak", &source);
    let input = if cfg!(windows) {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
            .join("System32/notepad.exe")
    } else {
        PathBuf::from("/usr/bin/true")
    };
    let root = input.parent().unwrap();
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(root)
        .arg("--")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(if cfg!(windows) {
        b"pe\n64\nlittle\nx86_64\n"
    } else {
        b"elf\n64\nlittle\nx86_64\n"
    }));

    let damaged = s.0.join("damaged.bin");
    fs::write(&damaged, b"MZ").unwrap();
    for engine in ["vm", "native"] {
        let output = if engine == "vm" {
            Command::new(env!("CARGO_BIN_EXE_galeikan"))
                .arg("run")
                .arg(&script)
                .args(["--engine", "vm", "--allow-read"])
                .arg(&s.0)
                .arg("--")
                .arg(&damaged)
                .output()
                .unwrap()
        } else {
            Command::new(&executable)
                .arg("--allow-read")
                .arg(&s.0)
                .arg("--")
                .arg(&damaged)
                .output()
                .unwrap()
        };
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("truncated binary header"),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let original = fs::read(&input).unwrap();
    let mut mutations = vec![
        ("empty", Vec::new()),
        ("prefix-2", original[..2].to_vec()),
        ("prefix-16", original[..16].to_vec()),
        ("prefix-64", original[..64].to_vec()),
    ];
    let mut invalid_magic = original.clone();
    invalid_magic[0] = 0;
    mutations.push(("magic", invalid_magic));
    if cfg!(windows) {
        let mut bad_pe_offset = original.clone();
        bad_pe_offset[0x3c..0x40].copy_from_slice(&0u32.to_le_bytes());
        mutations.push(("pe-offset", bad_pe_offset));
        let pe_offset = u32::from_le_bytes(original[0x3c..0x40].try_into().unwrap()) as usize;
        let mut bad_optional_magic = original.clone();
        bad_optional_magic[pe_offset + 24..pe_offset + 26].copy_from_slice(&0u16.to_le_bytes());
        mutations.push(("pe-optional-magic", bad_optional_magic));
        let mut bad_sections = original.clone();
        bad_sections[pe_offset + 6..pe_offset + 8].copy_from_slice(&u16::MAX.to_le_bytes());
        mutations.push(("pe-section-table", bad_sections));
    } else {
        let mut bad_class = original.clone();
        bad_class[4] = 0;
        mutations.push(("elf-class", bad_class));
        let mut bad_order = original.clone();
        bad_order[5] = 0;
        mutations.push(("elf-order", bad_order));
        let mut bad_version = original.clone();
        bad_version[6] = 0;
        mutations.push(("elf-version", bad_version));
        let mut bad_header_size = original.clone();
        bad_header_size[52..54].copy_from_slice(&0u16.to_le_bytes());
        mutations.push(("elf-header-size", bad_header_size));
        let mut bad_section_size = original.clone();
        bad_section_size[58..60].copy_from_slice(&0u16.to_le_bytes());
        mutations.push(("elf-section-size", bad_section_size));
        let shoff = u64::from_le_bytes(original[40..48].try_into().unwrap()) as usize;
        let shentsize = u16::from_le_bytes(original[58..60].try_into().unwrap()) as usize;
        let section = shoff + shentsize;
        let mut overflowing_section = original.clone();
        overflowing_section[section + 4..section + 8].copy_from_slice(&1u32.to_le_bytes());
        overflowing_section[section + 24..section + 32].copy_from_slice(&u64::MAX.to_le_bytes());
        overflowing_section[section + 32..section + 40].copy_from_slice(&2u64.to_le_bytes());
        mutations.push(("elf-section-overflow", overflowing_section));
    }
    for (name, bytes) in mutations {
        let path = s.0.join(format!("{name}.bin"));
        fs::write(&path, bytes).unwrap();
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .arg("--")
            .arg(&path)
            .output()
            .unwrap();
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .arg("--")
            .arg(&path)
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name} should be rejected by VM");
        assert!(
            !native.status.success(),
            "{name} accepted natively: {}",
            String::from_utf8_lossy(&native.stdout)
        );
    }

    let mut elf32 = vec![0u8; 52];
    elf32[..4].copy_from_slice(b"\x7fELF");
    elf32[4..7].copy_from_slice(&[1, 1, 1]);
    elf32[16..18].copy_from_slice(&2u16.to_le_bytes());
    elf32[18..20].copy_from_slice(&3u16.to_le_bytes());
    elf32[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf32[40..42].copy_from_slice(&52u16.to_le_bytes());
    let mut elf64_big = vec![0u8; 64];
    elf64_big[..4].copy_from_slice(b"\x7fELF");
    elf64_big[4..7].copy_from_slice(&[2, 2, 1]);
    elf64_big[16..18].copy_from_slice(&2u16.to_be_bytes());
    elf64_big[18..20].copy_from_slice(&183u16.to_be_bytes());
    elf64_big[20..24].copy_from_slice(&1u32.to_be_bytes());
    elf64_big[52..54].copy_from_slice(&64u16.to_be_bytes());
    let mut pe32 = vec![0u8; 108];
    pe32[..2].copy_from_slice(b"MZ");
    pe32[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
    pe32[64..68].copy_from_slice(b"PE\0\0");
    pe32[68..70].copy_from_slice(&0x014cu16.to_le_bytes());
    pe32[84..86].copy_from_slice(&20u16.to_le_bytes());
    pe32[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
    let mut pe64 = pe32.clone();
    pe64[68..70].copy_from_slice(&0xaa64u16.to_le_bytes());
    pe64[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    for (name, bytes, prefix) in [
        ("elf32", elf32, b"elf\n32\nlittle\nx86\n0\n".as_slice()),
        ("elf64-big", elf64_big, b"elf\n64\nbig\naarch64\n0\n"),
        ("pe32", pe32, b"pe\n32\nlittle\nx86\n0\n"),
        ("pe64", pe64, b"pe\n64\nlittle\naarch64\n0\n"),
    ] {
        let path = s.0.join(format!("{name}.bin"));
        fs::write(&path, bytes).unwrap();
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm", "--allow-read"])
            .arg(&s.0)
            .arg("--")
            .arg(&path)
            .output()
            .unwrap();
        let native = Command::new(&executable)
            .arg("--allow-read")
            .arg(&s.0)
            .arg("--")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            vm.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&vm.stderr)
        );
        assert!(
            native.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert!(vm.stdout.starts_with(prefix), "{name}: {:?}", vm.stdout);
        assert_eq!(native.stdout, vm.stdout, "{name}");
    }
}

#[test]
fn pe_forensic_header_fields_match_all_execution_modes() {
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x200];
    pe[0..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    pe[0x88..0x8c].copy_from_slice(&0x5f37_59df_u32.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x96..0x98].copy_from_slice(&0x2021_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000_u32.to_le_bytes());
    pe[0x98 + 36..0x98 + 40].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x3000_u32.to_le_bytes());
    pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x200_u32.to_le_bytes());
    pe[0x98 + 64..0x98 + 68].copy_from_slice(&0x1122_3344_u32.to_le_bytes());
    pe[0x98 + 68..0x98 + 70].copy_from_slice(&3_u16.to_le_bytes());
    let sample = s.0.join("header.exe");
    fs::write(&sample, pe).unwrap();
    let script = s.write(
        "header.gak",
        "requires { file.read }\nfrom std.binary import analyze, value, offset, width\nfrom std.formats import probe, field, signal\nfrom std.audit import signal as audit_signal, passed\nfrom std.cli import arg\nfrom std.result import is_error\nlet report = probe(analyze(arg(0), 4096))\nfn missing() -> Result<Observation> = field(report, \"missing\")\nprint value(field(report, \"time_date_stamp\"))\nprint value(field(report, \"file_characteristics\"))\nprint value(field(report, \"section_alignment\"))\nprint value(field(report, \"file_alignment\"))\nprint value(field(report, \"size_of_image\"))\nprint value(field(report, \"size_of_headers\"))\nprint value(field(report, \"checksum\"))\nprint value(field(report, \"subsystem\"))\nprint offset(field(report, \"subsystem\"))\nprint width(field(report, \"subsystem\"))\nprint signal(report, \"pe.dll\")\nprint signal(report, \"pe.large_address_aware\")\nprint signal(report, \"pe.relocations_stripped\")\nprint passed(audit_signal(report, \"pe.dll\", \"present\", \"header.dll\"))\nprint is_error(missing())\n",
    );
    let expected = b"1597463007\n8225\n4096\n512\n12288\n512\n287454020\n3\n220\n2\npresent\npresent\npresent\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine, "--allow-read"])
            .arg(&s.0)
            .arg("--")
            .arg(&sample)
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable)
            .arg("--allow-read")
            .arg(&s.0)
            .arg("--")
            .arg(&sample)
            .output()
            .unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_bytes_hex_and_index_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes.gak",
        "from std.bytes import from_hex, to_hex, at\nfrom std.result import ok\nlet data: bytes = from_hex(\"00 Ff\\n41\")\nprint data\nprint to_hex(data)\nprint at(data, 0)\nprint at(data, 1)\nprint [data]\nprint ok(data)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        native.stdout,
        b"bytes(3 bytes, hex:00ff41)\n00ff41\n0\n255\n[bytes(3 bytes, hex:00ff41)]\nok(bytes(3 bytes, hex:00ff41))\n"
    );
}

#[test]
fn native_bytes_errors_match_vm_with_source_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("invalid-hex.gak", "from_hex(\"0x\")"),
        ("odd-hex.gak", "from_hex(\"f\")"),
        ("negative-index.gak", "at(from_hex(\"00\"), -1)"),
        ("long-index.gak", "at(from_hex(\"00\"), 1)"),
    ] {
        let source = format!("from std.bytes import from_hex, at\nprint {expression}\n");
        let script = s.write(name, &source);
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn native_bytes_transforms_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes-transforms.gak",
        "from std.bytes import from_hex, from_base64, to_hex, concat, repeat, xor, bit_and, bit_or, at\nlet left = from_hex(\"00 ff\")\nlet right = from_hex(\"41 42 43\")\nprint to_hex(concat(left, right))\nprint to_hex(repeat(right, 3))\nprint to_hex(repeat(left, 0))\nprint to_hex(repeat(from_hex(\"\"), 1048576))\nprint to_hex(xor(right, from_hex(\"ff 0f\")))\nprint to_hex(xor(left, from_hex(\"01\")))\nprint to_hex(bit_and(right, from_hex(\"ff 0f\")))\nprint to_hex(bit_or(right, from_hex(\"ff 0f\")))\nprint to_hex(bit_and(from_hex(\"\"), from_hex(\"01\")))\nprint at(repeat(from_hex(\"7f\"), 1048576), 1048575)\nprint to_hex(from_base64(\"T W\\nFu\"))\nprint to_hex(from_base64(\"Zg==\"))\nprint to_hex(from_base64(\"\"))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        native.stdout,
        b"00ff414243\n414243414243414243\n\n\nbe4dbc\n01fe\n410243\nff4fff\n\n127\n4d616e\n66\n\n"
    );
    let ast = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "ast"])
        .output()
        .unwrap();
    assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
    assert_eq!(ast.stdout, vm.stdout);
    let bundled = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        bundled.status.success(),
        "{}",
        String::from_utf8_lossy(&bundled.stderr)
    );
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, vm.stdout);
}

#[test]
fn native_bytes_transform_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("repeat-negative.gak", "repeat(from_hex(\"00\"), -1)"),
        ("repeat-count.gak", "repeat(from_hex(\"\"), 1048577)"),
        ("repeat-size.gak", "repeat(from_hex(\"00 01\"), 524289)"),
        ("xor-empty.gak", "xor(from_hex(\"00\"), from_hex(\"\"))"),
        ("and-empty.gak", "bit_and(from_hex(\"00\"), from_hex(\"\"))"),
        ("or-empty.gak", "bit_or(from_hex(\"00\"), from_hex(\"\"))"),
        ("rotate-negative.gak", "rotate_left(from_hex(\"81\"), -1)"),
        ("rotate-large.gak", "rotate_right(from_hex(\"81\"), 8)"),
        ("base64-padding.gak", "from_base64(\"Zg=\")"),
        ("base64-bits.gak", "from_base64(\"Zh==\")"),
        ("base64-trailing.gak", "from_base64(\"Zg==A\")"),
    ] {
        let source = format!("from std.bytes import from_hex, from_base64, repeat, xor, bit_and, bit_or, rotate_left, rotate_right\nprint {expression}\n");
        let script = s.write(name, &source);
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn native_base64_error_can_be_caught_as_result() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "base64-result.gaks",
        "from std.bytes import from_base64\nfrom std.result import is_error\nfn decode(input: str) -> Result<bytes> = from_base64(input)\nprint is_error(decode(\"Zg=\"))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let vm = Command::new(galeikan)
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    assert_eq!(vm.stdout, b"true\n");
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn base64_round_trip_matches_all_execution_modes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "base64-round-trip.gaks",
        "from std.bytes import from_hex, from_base64, to_base64, to_hex\nlet sample = from_hex(\"00ff7f8001\")\nprint to_base64(sample)\nprint to_hex(from_base64(to_base64(sample)))\nprint to_base64(from_hex(\"\"))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, b"AP9/gAE=\n00ff7f8001\n\n", "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, b"AP9/gAE=\n00ff7f8001\n\n");
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, bundle.stdout);
}

#[test]
fn base64_url_round_trip_matches_all_execution_modes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "base64-url-round-trip.gak",
        "from std.bytes import from_hex, from_base64_url, to_base64_url, to_hex\nprint to_base64_url(from_hex(\"fbefff\"))\nprint to_base64_url(from_hex(\"66\"))\nprint to_base64_url(from_hex(\"666f\"))\nprint to_hex(from_base64_url(\"--__\"))\nprint to_hex(from_base64_url(\"Zg\"))\nprint to_hex(from_base64_url(\"Zm8=\"))\nprint to_base64_url(from_hex(\"\"))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"--__\nZg\nZm8\nfbefff\n66\n666f\n\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn base64_url_rejects_noncanonical_input_in_vm_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for (name, value) in [
        ("one-digit", "Z"),
        ("bad-bits", "Zh"),
        ("leading-padding-short", "=A"),
        ("leading-padding-long", "=AA"),
        ("partial-padding", "Zg="),
        ("wrong-alphabet", "++//"),
        ("trailing-data", "Zg==A"),
    ] {
        let script = s.write(
            &format!("base64-url-{name}.gaks"),
            &format!("from std.bytes import from_base64_url\nprint from_base64_url(\"{value}\")\n"),
        );
        let vm = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn byte_rotations_match_ast_vm_bundle_and_native() {
    let s = Sandbox::new();
    let script = s.write(
        "byte-rotations.gak",
        "from std.bytes import from_hex, to_hex, rotate_left, rotate_right\nfrom std.result import is_error\nfn invalid_negative(data: bytes) -> Result<bytes> = rotate_left(data, -1)\nfn invalid_large(data: bytes) -> Result<bytes> = rotate_right(data, 8)\nlet data = from_hex(\"81 0f 00 ff\")\nprint to_hex(rotate_left(data, 1))\nprint to_hex(rotate_right(data, 1))\nprint to_hex(rotate_right(rotate_left(data, 7), 7))\nprint to_hex(rotate_left(from_hex(\"\"), 0))\nprint is_error(invalid_negative(data))\nprint is_error(invalid_large(data))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"031e00ff\nc08700ff\n810f00ff\n\ntrue\ntrue\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_leb128_pack_roundtrips_and_matches_vm_at_integer_boundaries() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "leb128-pack.gak",
        r#"from std.bytes import pack, to_hex
from std.binary import snapshot, deep, value, value_u64, width
from std.result import message
fn negative_unsigned() -> Result<bytes> = pack(-1, "uleb128")
fn too_large_signed() -> Result<bytes> = pack(9223372036854775808u64, "sleb128")
let unsigned = deep(snapshot(pack(18446744073709551615u64, "uleb128")), 0, "uleb128")
let signed = deep(snapshot(pack((-9223372036854775807 - 1), "sleb128")), 0, "sleb128")
print to_hex(pack(0, "uleb128"))
print to_hex(pack(127, "uleb128"))
print to_hex(pack(128, "uleb128"))
print to_hex(pack(624485, "uleb128"))
print to_hex(pack(18446744073709551615u64, "uleb128"))
print to_hex(pack(-1, "sleb128"))
print to_hex(pack(-65, "sleb128"))
print to_hex(pack(64, "sleb128"))
print to_hex(pack(127u64, "sleb128"))
print to_hex(pack(9223372036854775807, "sleb128"))
print to_hex(pack((-9223372036854775807 - 1), "sleb128"))
print value_u64(unsigned)
print width(unsigned)
print value(signed)
print width(signed)
print message(negative_unsigned())
print message(too_large_signed())
"#,
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"00\n7f\n8001\ne58e26\nffffffffffffffffff01\n7f\nbf7f\nc000\nff00\nffffffffffffffffff00\n8080808080808080807f\n18446744073709551615\n10\n-9223372036854775808\n10\npack expects a nonnegative value\npack value out of range for sleb128\n");
}

#[test]
fn native_bytes_pack_matches_vm_across_widths_and_endianness() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes-pack.gak",
        "from std.bytes import pack, to_hex\nprint to_hex(pack(0xab, \"u8\"))\nprint to_hex(pack(0x1234, \"u16le\"))\nprint to_hex(pack(0x1234, \"u16be\"))\nprint to_hex(pack(0x12345678, \"u32le\"))\nprint to_hex(pack(0x12345678, \"u32be\"))\nprint to_hex(pack(0x123456789abcdefu64, \"u64le\"))\nprint to_hex(pack(0x123456789abcdefu64, \"u64be\"))\nprint to_hex(pack(18446744073709551615u64, \"u64be\"))\nprint to_hex(pack(-128, \"i8\"))\nprint to_hex(pack(-2, \"i16le\"))\nprint to_hex(pack(-2, \"i16be\"))\nprint to_hex(pack(-2, \"i32le\"))\nprint to_hex(pack(-2, \"i32be\"))\nprint to_hex(pack(-2, \"i64le\"))\nprint to_hex(pack(-2, \"i64be\"))\nprint to_hex(pack((-9223372036854775807 - 1), \"i64be\"))\nprint to_hex(pack(127u64, \"i8\"))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"ab\n3412\n1234\n78563412\n12345678\nefcdab8967452301\n0123456789abcdef\nffffffffffffffff\n80\nfeff\nfffe\nfeffffff\nfffffffe\nfeffffffffffffff\nfffffffffffffffe\n8000000000000000\n7f\n");
}

#[test]
fn native_bytes_pack_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("pack-negative.gak", "pack(-1, \"u8\")"),
        ("pack-u8-range.gak", "pack(256, \"u8\")"),
        ("pack-u16-range.gak", "pack(65536, \"u16be\")"),
        ("pack-u32-range.gak", "pack(4294967296u64, \"u32le\")"),
        ("pack-encoding.gak", "pack(1, \"u128le\")"),
        ("pack-negative-encoding.gak", "pack(-1, \"u128le\")"),
        ("pack-i8-low.gak", "pack(-129, \"i8\")"),
        ("pack-i8-high.gak", "pack(128, \"i8\")"),
        ("pack-i16-high.gak", "pack(32768, \"i16be\")"),
        ("pack-i32-low.gak", "pack(-2147483649, \"i32le\")"),
        (
            "pack-i64-unsigned.gak",
            "pack(18446744073709551615u64, \"i64be\")",
        ),
    ] {
        let script = s.write(
            name,
            &format!("from std.bytes import pack\nprint {expression}\n"),
        );
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn native_binary_bytes_views_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-bytes.gak",
        "from std.binary import from_hex, size, extract\nlet data = from_hex(\"00 ff 01 02\")\nprint size(data)\nprint extract(data, 1, 2)\nprint size(extract(data, 4, 0))\nprint extract(data, 0, 4)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        native.stdout,
        b"4\nbytes(2 bytes, hex:ff01)\n0\nbytes(4 bytes, hex:00ff0102)\n"
    );
}

#[test]
fn native_binary_bytes_view_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("extract-offset.gak", "extract(from_hex(\"00\"), -1, 1)"),
        ("extract-length.gak", "extract(from_hex(\"00\"), 0, -1)"),
        ("extract-bound.gak", "extract(from_hex(\"00\"), 1, 1)"),
        (
            "extract-evaluation.gak",
            "extract(from_hex(\"00\"), -1, 1 / 0)",
        ),
    ] {
        let script = s.write(
            name,
            &format!("from std.binary import from_hex, extract\nprint {expression}\n"),
        );
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn native_sources_keep_nested_view_bounds_across_functions() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-sources.gak",
        "from std.binary import from_hex, snapshot, view, size, extract\nfrom std.bytes import to_hex\nfn inner(source: Source) -> Source = view(source, 1, 2)\nlet root: Source = snapshot(from_hex(\"00 11 22 33 44\"))\nlet first: Source = view(root, 1, 4)\nlet second: Source = inner(first)\nprint size(root)\nprint size(first)\nprint size(second)\nprint to_hex(extract(second, 0, 2))\nprint to_hex(extract(first, 2, 2))\nprint size(view(second, 2, 0))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(native.stdout, b"5\n4\n2\n2233\n3344\n0\n");
}

#[test]
fn native_source_view_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, body) in [
        ("source-offset.gak", "print size(view(snapshot(from_hex(\"00\")), -1, 1))"),
        ("source-bound.gak", "print size(view(snapshot(from_hex(\"00\")), 1, 1))"),
        ("source-depth.gak", "var current: Source = snapshot(from_hex(\"00\"))\nvar i = 0\nwhile i < 65 {\n    current = view(current, 0, 1)\n    i = i + 1\n}\nprint size(current)"),
    ] {
        let script = s.write(
            name,
            &format!("from std.binary import from_hex, snapshot, view, size\n{body}\n"),
        );
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success());
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success());
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn crc32_matches_known_vector_across_all_execution_modes_and_views() {
    let s = Sandbox::new();
    let script = s.write(
        "crc32.gaks",
        "from std.binary import crc32, from_hex, snapshot, view\nfrom std.result import is_error, message\nfn invalid() -> Result<u64> = crc32(from_hex(\"00\"), 4294967296u64)\nlet source = snapshot(from_hex(\"ff 31 32 33 34 35 36 37 38 39 00\"))\nprint crc32(from_hex(\"\"))\nprint crc32(from_hex(\"31 32 33 34 35 36 37 38 39\"))\nprint crc32(view(source, 1, 9))\nprint crc32(snapshot(from_hex(\"31 32 33 34 35 36 37 38 39\")))\nprint crc32(view(source, 1, 9), 0u64) == crc32(view(source, 1, 9))\nprint crc32(view(source, 5, 5), crc32(view(source, 1, 4))) == crc32(view(source, 1, 9))\nprint crc32(from_hex(\"\"), crc32(view(source, 1, 9))) == crc32(view(source, 1, 9))\nprint is_error(invalid())\nprint message(invalid())\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"0\n3421780262\n3421780262\n3421780262\ntrue\ntrue\ntrue\ntrue\ncrc32 previous value exceeds u32\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb")).output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(bundled.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let native = Command::new(PathBuf::from(String::from_utf8(built.stdout).unwrap().trim()))
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_sha256_matches_vm_for_bytes_and_source_views() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-sha256.gak",
        "from std.binary import from_hex, snapshot, view, sha256\nfrom std.bytes import repeat\nprint sha256(from_hex(\"\"))\nprint sha256(from_hex(\"61 62 63\"))\nprint sha256(view(snapshot(from_hex(\"00 61 62 63 ff\")), 1, 3))\nprint sha256(repeat(from_hex(\"61\"), 55))\nprint sha256(repeat(from_hex(\"61\"), 56))\nprint sha256(repeat(from_hex(\"61\"), 64))\nprint sha256(repeat(from_hex(\"61\"), 65))\nprint sha256(repeat(from_hex(\"61\"), 1048576))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\nba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n"));
}

#[test]
fn signed_observations_match_ast_vm_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "signed-observations.gak",
        r#"from std.binary import from_hex, snapshot, deep, value, value_u64, signed_value, entropy
from std.result import is_error, message
fn signed(data: str, decoder: str) -> i64 = signed_value(deep(snapshot(from_hex(data)), 0, decoder))
fn read(data: str, decoder: str) -> i64 = value(deep(snapshot(from_hex(data)), 0, decoder))
fn invalid() -> Result<i64> = signed_value(entropy(snapshot(from_hex("41"))))
print signed("ff", "u8")
print signed("80", "u8")
print signed("00 80", "u16le")
print signed("80 00", "u16be")
print signed("00 00 00 80", "u32le")
print signed("80 00 00 00", "u32be")
print signed("00 00 00 00 00 00 00 80", "u64le")
print signed("80 00 00 00 00 00 00 00", "u64be")
print signed("7f ff ff ff ff ff ff ff", "u64be")
print read("ff", "i8")
print read("00 80", "i16le")
print read("80 00", "i16be")
print read("00 00 00 80", "i32le")
print read("80 00 00 00", "i32be")
print read("00 00 00 00 00 00 00 80", "i64le")
print read("80 00 00 00 00 00 00 00", "i64be")
print signed("ff fe", "i16be")
print value_u64(deep(snapshot(from_hex("ff fe")), 0, "i16be"))
print is_error(invalid())
print message(invalid())
"#,
    );
    let run = |engine: &str| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap()
    };
    let ast = run("ast");
    let vm = run("vm");
    assert!(
        ast.status.success(),
        "{}",
        String::from_utf8_lossy(&ast.stderr)
    );
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(vm.stdout, b"-1\n-128\n-32768\n-32768\n-2147483648\n-2147483648\n-9223372036854775808\n-9223372036854775808\n9223372036854775807\n-1\n-32768\n-32768\n-2147483648\n-2147483648\n-9223372036854775808\n-9223372036854775808\n-2\n65534\ntrue\nObservation is not an integer field\n");

    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn twenty_four_bit_fields_pack_and_decode_across_engines() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "fields24.gaks",
        r#"from std.bytes import pack, to_hex
from std.binary import from_hex, snapshot, view, deep, value, signed_value, width
from std.result import is_error, message
fn unsigned_overflow() -> Result<bytes> = pack(16777216, "u24le")
fn signed_underflow() -> Result<bytes> = pack(-8388609, "i24be")
fn truncated() -> Result<Observation> = deep(snapshot(from_hex("12 34")), 0, "u24be")
let little = snapshot(pack(1193046, "u24le"))
let nested = view(snapshot(from_hex("aa 12 34 56 bb")), 1, 3)
let negative = snapshot(pack(-8388608, "i24be"))
let maximum = snapshot(pack(16777215, "u24be"))
print to_hex(pack(1193046, "u24le"))
print to_hex(pack(1193046, "u24be"))
print to_hex(pack(-2, "i24le"))
print to_hex(pack(-2, "i24be"))
print value(deep(little, 0, "u24le"))
print value(deep(nested, 0, "u24be"))
print value(deep(negative, 0, "i24be"))
print signed_value(deep(maximum, 0, "u24be"))
print width(deep(nested, 0, "u24be"))
print is_error(unsigned_overflow())
print message(unsigned_overflow())
print is_error(signed_underflow())
print message(signed_underflow())
print is_error(truncated())
print message(truncated())
"#,
    );
    let expected = b"563412\n123456\nfeffff\nfffffe\n1193046\n1193046\n-8388608\n-1\n3\ntrue\npack value out of range for u24le\ntrue\npack value out of range for i24be\ntrue\nout of bounds\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_sleb128_fields_match_vm_for_signed_values_audits_and_malformed_input() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "sleb128.gak",
        r#"from std.binary import from_hex, snapshot, view, deep, value, value_u64, signed_value, offset, width
from std.audit import expect, bound, passed, failed
from std.result import message
fn truncated() -> Result<Observation> = deep(snapshot(from_hex("80")), 0, "sleb128")
fn overflowing() -> Result<Observation> = deep(snapshot(from_hex("80 80 80 80 80 80 80 80 80 01")), 0, "sleb128")
fn noncanonical_zero() -> Result<Observation> = deep(snapshot(from_hex("80 00")), 0, "sleb128")
fn noncanonical_negative() -> Result<Observation> = deep(snapshot(from_hex("ff 7f")), 0, "sleb128")
fn missing() -> Result<Observation> = deep(snapshot(from_hex("")), 0, "sleb128")
let zero = deep(snapshot(from_hex("00")), 0, "sleb128")
let negative_one = deep(snapshot(from_hex("7f")), 0, "sleb128")
let positive = deep(snapshot(from_hex("c0 00")), 0, "sleb128")
let negative = deep(view(snapshot(from_hex("aa bf 7f bb")), 1, 2), 0, "sleb128")
let maximum = deep(snapshot(from_hex("ff ff ff ff ff ff ff ff ff 00")), 0, "sleb128")
let minimum = deep(snapshot(from_hex("80 80 80 80 80 80 80 80 80 7f")), 0, "sleb128")
print value(zero)
print value(negative_one)
print value_u64(negative_one)
print value(positive)
print width(positive)
print value(negative)
print signed_value(negative)
print offset(negative)
print negative
print value(maximum)
print value(minimum)
print width(minimum)
print passed(expect(negative, -65, "signed.varint"))
print passed(bound(negative, -70, -60, "signed.range"))
print failed(expect(negative, 65, "signed.mismatch"))
print expect(negative, -65, "signed.evidence")
print message(truncated())
print message(overflowing())
print message(noncanonical_zero())
print message(noncanonical_negative())
print message(missing())
"#,
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native
        .stdout
        .starts_with(b"0\n-1\n127\n64\n2\n-65\n-65\n0\n"));
    assert!(native.stdout.ends_with(
        b"truncated SLEB128\nSLEB128 overflow\nnon-canonical SLEB128\nnon-canonical SLEB128\nout of bounds\n"
    ));
}

#[test]
fn binary_bits_match_across_engines_bundle_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bitfields.gak",
        r#"from std.binary import from_hex, snapshot, view, extract, bits, signed_bits, patch_bits, patch_signed_bits
from std.bytes import to_hex
from std.result import message
fn bad_offset(source: Source) -> Result<u64> = bits(source, -1, 1, "lsb0")
fn bad_count(source: Source) -> Result<u64> = bits(source, 0, 0, "lsb0")
fn bad_bounds(source: Source) -> Result<u64> = bits(source, 15, 2, "lsb0")
fn bad_order(source: Source) -> Result<u64> = bits(source, 0, 1, "middle")
fn bad_value(source: Source) -> Result<Source> = patch_bits(source, 0, 5, 32u64, "lsb0")
fn bad_signed_high(source: Source) -> Result<Source> = patch_signed_bits(source, 0, 5, 16, "lsb0")
fn bad_signed_low(source: Source) -> Result<Source> = patch_signed_bits(source, 0, 5, -17, "lsb0")
let source = snapshot(from_hex("b2 4d"))
let cleared = patch_bits(source, 6, 5, 0u64, "lsb0")
let filled = patch_bits(source, 6, 5, 31u64, "msb0")
let spanning = patch_bits(snapshot(from_hex("00 00 00 00 00 00 00 00 00")), 1, 64, 18446744073709551615u64, "lsb0")
let negative: i64 = signed_bits(snapshot(from_hex("e8")), 0, 5, "msb0")
let signed_patch = patch_signed_bits(snapshot(from_hex("00")), 0, 5, -3, "msb0")
let signed_patch64 = patch_signed_bits(snapshot(from_hex("00 00 00 00 00 00 00 00")), 0, 64, -1, "lsb0")
print bits(source, 1, 4, "lsb0")
print bits(source, 1, 4, "msb0")
print bits(source, 6, 5, "lsb0")
print bits(source, 6, 5, "msb0")
print bits(view(source, 1, 1), 0, 8, "msb0")
print bits(snapshot(from_hex("ff ff ff ff ff ff ff ff")), 0, 64, "lsb0")
print to_hex(extract(cleared, 0, 2))
print to_hex(extract(filled, 0, 2))
print bits(cleared, 6, 5, "lsb0")
print bits(filled, 6, 5, "msb0")
print to_hex(extract(source, 0, 2))
print to_hex(extract(patch_bits(view(source, 1, 1), 0, 8, 255u64, "lsb0"), 0, 1))
print bits(spanning, 1, 64, "lsb0")
print to_hex(extract(spanning, 0, 1))
print to_hex(extract(spanning, 8, 1))
print negative
print signed_bits(snapshot(from_hex("e8")), 3, 5, "lsb0")
print signed_bits(snapshot(from_hex("ff 01")), 0, 9, "lsb0")
print signed_bits(snapshot(from_hex("00 00 00 00 00 00 00 80")), 0, 64, "lsb0")
print signed_bits(source, 1, 1, "lsb0")
print signed_bits(source, 0, 1, "lsb0")
print to_hex(extract(signed_patch, 0, 1))
print signed_bits(signed_patch, 0, 5, "msb0")
print to_hex(extract(signed_patch64, 0, 8))
print message(bad_offset(source))
print message(bad_count(source))
print message(bad_bounds(source))
print message(bad_order(source))
print message(bad_value(source))
print message(bad_signed_high(source))
print message(bad_signed_low(source))
"#,
    );
    let expected = b"9\n6\n22\n18\n77\n18446744073709551615\n3248\nb3ed\n0\n31\nb24d\nff\n18446744073709551615\nfe\n01\n-3\n-3\n-1\n-9223372036854775808\n-1\n0\ne8\n-3\nffffffffffffffff\nbit offset must not be negative\nbit count must be between 1 and 64\nbit range out of bounds\nbit order must be lsb0 or msb0\nbit value does not fit count\nsigned bit value does not fit count\nsigned bit value does not fit count\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected);
    }
    let bundle = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("build")
        .arg(&script)
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let artifact = PathBuf::from(String::from_utf8(bundle.stdout).unwrap().trim());
    let executed = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("exec")
        .arg(artifact)
        .output()
        .unwrap();
    assert!(
        executed.status.success(),
        "{}",
        String::from_utf8_lossy(&executed.stderr)
    );
    assert_eq!(executed.stdout, expected);
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, expected);
}

#[test]
fn native_uleb128_fields_match_vm_for_width_values_views_and_malformed_input() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "uleb128.gak",
        r#"from std.binary import from_hex, snapshot, view, deep, value, value_u64, offset, width
from std.audit import expect, passed
from std.result import message
fn truncated() -> Result<Observation> = deep(snapshot(from_hex("80")), 0, "uleb128")
fn overflowing() -> Result<Observation> = deep(snapshot(from_hex("ff ff ff ff ff ff ff ff ff 02")), 0, "uleb128")
fn noncanonical() -> Result<Observation> = deep(snapshot(from_hex("80 00")), 0, "uleb128")
fn missing() -> Result<Observation> = deep(snapshot(from_hex("")), 0, "uleb128")
let zero = deep(snapshot(from_hex("00")), 0, "uleb128")
let boundary = deep(snapshot(from_hex("7f")), 0, "uleb128")
let nested = deep(view(snapshot(from_hex("aa 80 01 bb")), 1, 2), 0, "uleb128")
let maximum = deep(snapshot(from_hex("ff ff ff ff ff ff ff ff ff 01")), 0, "uleb128")
print value(zero)
print width(zero)
print value(boundary)
print value(nested)
print width(nested)
print offset(nested)
print nested
print value_u64(maximum)
print width(maximum)
print passed(expect(nested, 128, "varint.boundary"))
print message(truncated())
print message(overflowing())
print message(noncanonical())
print message(missing())
"#,
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(native.stdout.starts_with(b"0\n1\n127\n128\n2\n0\n"));
    assert!(native
        .stdout
        .ends_with(b"truncated ULEB128\nULEB128 overflow\nnon-canonical ULEB128\nout of bounds\n"));
}

#[test]
fn native_glibc_chunk_headers_match_ast_and_vm() {
    if !gcc_available() { return; }
    let s = Sandbox::new();
    let mut valid = vec![0_u8; 48];
    let previous_size = 0xf122_3344_5566_7788_u64;
    valid[..8].copy_from_slice(&previous_size.to_le_bytes());
    valid[8..16].copy_from_slice(&0x31_u64.to_le_bytes());
    let mut invalid = valid.clone();
    invalid[8..16].copy_from_slice(&0x29_u64.to_le_bytes());
    let mut truncated = valid.clone();
    truncated[8..16].copy_from_slice(&0x61_u64.to_le_bytes());
    let encode = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let source = format!("import std.binary\nimport std.result\nfn size(source: Source) -> Result<i64> {{\n    return binary.glibc_chunk_size(source, 0)\n}}\nlet valid = binary.snapshot(binary.from_hex(\"{}\"))\nlet invalid = binary.snapshot(binary.from_hex(\"{}\"))\nlet truncated = binary.snapshot(binary.from_hex(\"{}\"))\nprint binary.glibc_chunk_size(valid, 0)\nprint binary.glibc_chunk_flags(valid, 0)\nprint binary.glibc_chunk_prev_size_u64(valid, 0)\nprint result.is_error(size(invalid))\nprint result.message(size(invalid))\nprint result.is_error(size(truncated))\nprint result.message(size(truncated))\n", encode(&valid), encode(&invalid), encode(&truncated));
    let script = s.write("glibc.gak", &source);
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run = |engine: &str| Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run").arg(&script).args(["--engine", engine]).output().unwrap();
    let ast = run("ast");
    let vm = run("vm");
    let native = Command::new(&executable).output().unwrap();
    assert!(ast.status.success(), "{}", String::from_utf8_lossy(&ast.stderr));
    assert!(vm.status.success(), "{}", String::from_utf8_lossy(&vm.stderr));
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(ast.stdout, native.stdout);
    let expected = format!("48\n1\n{previous_size}\ntrue\ninvalid glibc chunk size\ntrue\nglibc chunk is truncated\n");
    assert_eq!(ast.stdout, expected.as_bytes());
}

#[test]
fn native_binary_deep_matches_vm_for_decoders_and_observations() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-deep.gak",
        "from std.binary import from_hex, snapshot, view, deep, value, value_u64, offset, width\nfrom std.result import ok\nstruct Reading { item: Observation }\nfn read(source: Source, at: i64, decoder: str) -> Observation = deep(source, at, decoder)\nlet root = snapshot(from_hex(\"01 02 03 04 05 06 07 08 ff ff ff ff ff ff ff ff\"))\nlet part = view(root, 1, 8)\nlet item: Observation = read(part, 2, \"u16be\")\nprint read(root, 0, \"u8\")\nprint read(part, 0, \"u16le\")\nprint read(part, 0, \"u16be\")\nprint value(read(root, 0, \"u32le\"))\nprint value(read(root, 0, \"u32be\"))\nprint value_u64(read(root, 0, \"u64le\"))\nprint value_u64(read(root, 0, \"u64be\"))\nprint value_u64(read(root, 8, \"u64be\"))\nprint offset(item)\nprint width(item)\nprint [item]\nprint ok(item)\nprint Reading(item)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_numeric_audit_matches_vm_for_signed_fields_and_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "numeric-audit.gak",
        r#"from std.binary import from_hex, snapshot, deep
from std.audit import bound, expect, passed, failed
from std.result import is_error
from std.list import count, append
fn inspect() -> Finding {
    let source = snapshot(from_hex("ff fe"))
    return bound(deep(source, 0, "i16be"), -3, -1, "signed.range")
}

fn invalid_rule() -> Result<Finding> {
    let source = snapshot(from_hex("fe"))
    return expect(deep(source, 0, "i8"), -2, "bad rule")
}
let source = snapshot(from_hex("fe ff ff ff ff ff ff ff"))
let finding: Finding = inspect()
let mismatch: Finding = expect(deep(source, 0, "i8"), -1, "signed.mismatch")
let findings: List<Finding> = [finding, mismatch]
let collected: List<Finding> = append(findings, inspect())
print passed(finding)
print failed(mismatch)
print passed(expect(deep(source, 0, "i64le"), -2, "signed.word"))
print passed(bound(deep(source, 0, "u8"), 200, 255, "unsigned.range"))
print failed(bound(deep(source, 0, "u64le"), 0, 9223372036854775807, "unsigned.high"))
print is_error(invalid_rule())
print count(findings)
print passed(findings[0])
print count(collected)
print passed(collected[2])
impact finding
print mismatch
print findings
"#,
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    let vm_text = String::from_utf8(vm.stdout).unwrap();
    let native_text = String::from_utf8(native.stdout).unwrap();
    assert!(
        vm_text.starts_with("true\ntrue\ntrue\ntrue\ntrue\ntrue\n2\ntrue\n3\ntrue\n"),
        "{vm_text}"
    );
    assert!(
        native_text.starts_with("true\ntrue\ntrue\ntrue\ntrue\ntrue\n2\ntrue\n3\ntrue\n"),
        "{native_text}"
    );
    assert!(
        native_text.contains("expected: \"between -3 and -1\", actual: -2"),
        "{native_text}"
    );
    assert!(
        native_text.contains("expected: equal -1, actual: -2"),
        "{native_text}"
    );
    assert_eq!(native_text, vm_text);

    for (name, body, error) in [
        (
            "unsigned-negative",
            "bound(deep(source, 0, \"u8\"), -1, 2, \"negative\")",
            "minimum must not be negative",
        ),
        (
            "signed-reversed",
            "bound(deep(source, 0, \"i8\"), -1, -2, \"reversed\")",
            "maximum must be at least minimum",
        ),
        (
            "invalid-rule",
            "expect(deep(source, 0, \"i8\"), -2, \"bad rule\")",
            "rule id must be",
        ),
        (
            "unsigned-expected-negative",
            "expect(deep(source, 0, \"u8\"), -2, \"negative\")",
            "expected value must not be negative",
        ),
    ] {
        let case = s.write(&format!("{name}.gak"), &format!("from std.binary import from_hex, snapshot, deep\nfrom std.audit import bound, expect\nlet source = snapshot(from_hex(\"fe\"))\nprint {body}\n"));
        let built = s.compile(&case);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(error),
            "{name}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_signal_audit_matches_vm_for_pe_elf_fields_and_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut pe = vec![0_u8; 0x98 + 0xf0 + 40];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    pe[0x80..0x84].copy_from_slice(b"PE\0\0");
    pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
    pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[0x98 + 0xf0 + 36..0x98 + 0xf0 + 40].copy_from_slice(&0xe000_0020_u32.to_le_bytes());
    let mut elf = vec![0_u8; 0x220];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4..7].copy_from_slice(&[2, 1, 1]);
    elf[16..18].copy_from_slice(&3_u16.to_le_bytes());
    elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
    elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
    elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
    elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
    elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2_u16.to_le_bytes());
    elf[64..68].copy_from_slice(&0x6474_e552_u32.to_le_bytes());
    elf[64 + 40..64 + 48].copy_from_slice(&16_u64.to_le_bytes());
    elf[120..124].copy_from_slice(&2_u32.to_le_bytes());
    elf[120 + 8..120 + 16].copy_from_slice(&0x200_u64.to_le_bytes());
    elf[120 + 32..120 + 40].copy_from_slice(&32_u64.to_le_bytes());
    elf[120 + 40..120 + 48].copy_from_slice(&32_u64.to_le_bytes());
    elf[0x200..0x208].copy_from_slice(&0x6fff_fffb_u64.to_le_bytes());
    elf[0x208..0x210].copy_from_slice(&1_u64.to_le_bytes());
    let hex = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let script = s.write(
        "signal-audit.gak",
        &format!(
            "from std.binary import from_hex, snapshot\nfrom std.formats import probe\nfrom std.audit import signal, passed, failed\nfrom std.result import is_error, message\nlet pe = probe(snapshot(from_hex(\"{}\")))\nlet elf = probe(snapshot(from_hex(\"{}\")))\nfn invalid_expectation() -> Result<Finding> = signal(pe, \"pe.section_wx\", \"unknown\", \"invalid.expected\")\nfn invalid_name() -> Result<Finding> = signal(pe, \"invalid.signal\", \"present\", \"invalid.name\")\nfn invalid_rule() -> Result<Finding> = signal(pe, \"pe.section_wx\", \"present\", \"bad rule\")\nlet wx = signal(pe, \"pe.section_wx\", \"absent\", \"pe.wx\")\nlet bind = signal(elf, \"elf.bind_now\", \"present\", \"elf.bind\")\nprint failed(wx)\nprint passed(bind)\nprint signal(pe, \"pe.guard_cf\", \"absent\", \"pe.guard\")\nprint signal(elf, \"elf.gnu_relro\", \"present\", \"elf.relro\")\nprint is_error(invalid_expectation())\nprint message(invalid_expectation())\nprint is_error(invalid_name())\nprint is_error(invalid_rule())\nprint message(invalid_rule())\nimpact wx\nimpact bind\n",
            hex(&pe), hex(&elf)
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_pattern_audit_matches_vm_for_bytes_text_and_masked_hex() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "pattern-audit.gak",
        r#"from std.binary import from_hex, snapshot, view
from std.audit import hunt, passed, failed
from std.bytes import repeat
from std.result import is_error
fn oversized() -> Result<Finding> {
    let source = snapshot(from_hex("41"))
    return hunt(source, repeat(from_hex("41"), 4097), "limit")
}
let source = view(snapshot(from_hex("41 42 41 42 43")), 1, 4)
let bytes_hit: Finding = hunt(source, from_hex("42"), "bytes.hit")
let text_hit: Finding = hunt(source, "A", "text.hit")
let hex_hit: Finding = hunt(source, "hex:4? 42", "hex.hit")
let missing: Finding = hunt(source, "hex:ff", "hex.missing")
print passed(bytes_hit)
print passed(text_hit)
print passed(hex_hit)
print failed(missing)
print is_error(oversized())
impact hex_hit
print bytes_hit
print text_hit
print missing
"#,
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["run", script.to_str().unwrap(), "--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(native.stdout.starts_with(b"true\ntrue\ntrue\ntrue\ntrue\n"));
    assert_eq!(native.stdout, vm.stdout);

    for (name, pattern, rule, error) in [
        ("empty", "\"\"", "\"valid\"", "empty search pattern"),
        (
            "odd-hex",
            "\"hex:4?f\"",
            "\"valid\"",
            "even number of nibbles",
        ),
        (
            "oversized",
            "repeat(from_hex(\"41\"), 4097)",
            "\"valid\"",
            "search pattern exceeds 4096 bytes",
        ),
        ("invalid-rule", "\"A\"", "\"bad rule\"", "rule id must be"),
    ] {
        let case = s.write(
            &format!("pattern-{name}.gak"),
            &format!("from std.binary import from_hex, snapshot\nfrom std.bytes import repeat\nfrom std.audit import hunt\nlet source = snapshot(from_hex(\"41\"))\nprint hunt(source, {pattern}, {rule})\n"),
        );
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .args(["run", case.to_str().unwrap(), "--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&vm.stderr).contains(error),
            "{name}: {}",
            String::from_utf8_lossy(&vm.stderr)
        );
        let built = s.compile(&case);
        assert!(
            built.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(error),
            "{name}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
}

#[test]
fn native_binary_deep_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("deep-negative.gak", "deep(root, -1, \"u8\")"),
        ("deep-decoder.gak", "deep(root, 0, \"i128le\")"),
        ("deep-bounds.gak", "deep(root, 1, \"u16le\")"),
        ("deep-large.gak", "deep(root, 9223372036854775807, \"u8\")"),
        (
            "deep-value-range.gak",
            "value(deep(snapshot(from_hex(\"ff ff ff ff ff ff ff ff\")), 0, \"u64be\"))",
        ),
    ] {
        let script = s.write(name, &format!("from std.binary import from_hex, snapshot, deep, value\nlet root = snapshot(from_hex(\"ff\"))\nprint {expression}\n"));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn native_binary_deep_errors_can_be_captured_as_result() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-deep-result.gak",
        "from std.binary import from_hex, snapshot, deep, value\nfrom std.result import is_error, message\nfn read(source: Source, decoder: str) -> Result<Observation> = deep(source, 0, decoder)\nfn narrow(source: Source) -> Result<i64> = value(deep(source, 0, \"u64be\"))\nlet tiny = snapshot(from_hex(\"ff\"))\nlet wide = snapshot(from_hex(\"ff ff ff ff ff ff ff ff\"))\nprint is_error(read(tiny, \"u32le\"))\nprint message(read(tiny, \"u32le\"))\nprint is_error(read(wide, \"invalid\"))\nprint message(read(wide, \"invalid\"))\nprint is_error(narrow(wide))\nprint message(narrow(wide))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_hexdump_matches_vm_at_row_and_length_boundaries() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-hexdump.gak",
        "from std.binary import from_hex, snapshot, view, hexdump\nfrom std.bytes import repeat\nlet empty = snapshot(from_hex(\"\"))\nlet root = snapshot(from_hex(\"00 1f 20 41 7e 7f 80 ff 01 02 03 04 05 06 07 08 09\"))\nlet part = view(root, 2, 15)\nlet large = snapshot(repeat(from_hex(\"41\"), 4097))\nprint hexdump(empty)\nprint hexdump(root)\nprint hexdump(part)\nprint hexdump(part, 1, 0)\nprint hexdump(part, 1, 1)\nprint hexdump(part, 1, 7)\nprint hexdump(part, 0, 8)\nprint hexdump(part, 0, 15)\nprint hexdump(root, 0, 16)\nprint hexdump(root, 0, 17)\nprint hexdump(large)\nprint hexdump(large, 1, 4096)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_hexdump_errors_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("hexdump-negative-offset.gak", "hexdump(source, -1, 1)"),
        ("hexdump-negative-length.gak", "hexdump(source, 0, -1)"),
        ("hexdump-out-of-bounds.gak", "hexdump(source, 4097, 1)"),
        ("hexdump-limit.gak", "hexdump(source, 0, 4097)"),
        ("hexdump-bound-first.gak", "hexdump(source, 1, 4097)"),
    ] {
        let script = s.write(name, &format!("from std.binary import from_hex, snapshot, hexdump\nfrom std.bytes import repeat\nlet source = snapshot(repeat(from_hex(\"41\"), 4097))\nprint {expression}\n"));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
}

#[test]
fn utf16be_binary_text_matches_ast_vm_and_native() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "utf16be-text.gak",
        "from std.binary import from_hex, snapshot, read_text, strings\nfrom std.result import is_error\nfn probe(source: Source) -> Result<str> = read_text(source, 0, 1, \"utf16be\")\nlet source = snapshot(from_hex(\"00 41 00 42 00 00 41 00 42 00 00 43\"))\nlet truncated = snapshot(from_hex(\"00\"))\nprint read_text(source, 0, 2, \"utf16be\")\nprint read_text(source, 5, 2, \"utf16be\")\nprint read_text(source, 6, 3, \"utf16le\")\nprint read_text(source, 10, 1, \"utf16be\")\nprint strings(source, 2, \"utf16be\")\nprint strings(source, 2, \"utf16le\")\nprint strings(truncated, 1, \"utf16be\")\nprint is_error(probe(truncated))\n",
    );
    let run = |engine: &str| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap()
    };
    let ast = run("ast");
    let vm = run("vm");
    assert!(
        ast.status.success(),
        "{}",
        String::from_utf8_lossy(&ast.stderr)
    );
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(vm.stdout, "AB\nAB\nAB䌀\nC\n[0, 1, 6]\n[0, 1, 6]\n[]\ntrue\n".as_bytes());

    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn unicode_utf16_binary_text_matches_all_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "unicode-utf16.gak",
        "from std.binary import from_hex, snapshot, view, strings, read_text\nfrom std.result import message\nfn short(source: Source) -> Result<str> = read_text(source, 1, 3, \"utf16le\")\nfn broken(source: Source) -> Result<str> = read_text(source, 0, 4, \"utf16le\")\nlet little = snapshot(from_hex(\"00 41 00 bb 03 3d d8 00 de 5a 00 00 00\"))\nlet big = snapshot(from_hex(\"00 00 41 03 bb d8 3d de 00 00 5a 00 00\"))\nlet part = view(little, 1, 10)\nlet invalid = snapshot(from_hex(\"3d d8 41 00\"))\nprint strings(little, 4, \"utf16le\")\nprint strings(big, 4, \"utf16be\")\nprint read_text(little, 1, 4, \"utf16le\")\nprint read_text(big, 1, 4, \"utf16be\")\nprint read_text(part, 0, 4, \"utf16le\")\nprint message(short(little))\nprint message(broken(invalid))\n",
    );
    let expected = "[0, 1]\n[1]\nAλ😀Z\nAλ😀Z\nAλ😀Z\nLimitExceeded: text exceeds 3 characters\nno printable text at offset\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn utf8_binary_strings_and_text_match_all_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "utf8-text.gak",
        "from std.binary import from_hex, snapshot, view, strings, read_text\nfrom std.result import message\nfn short(source: Source) -> Result<str> = read_text(source, 1, 2, \"utf8\")\nfn control(source: Source) -> Result<str> = read_text(source, 10, 2, \"utf8\")\nlet source = snapshot(from_hex(\"00 41 ce bb f0 9f 98 80 21 00 c2 80 42 43 ff 44\"))\nlet part = view(source, 2, 7)\nprint strings(source, 2, \"utf8\")\nprint strings(source, 1, \"utf8\")\nprint strings(part, 2, \"utf8\")\nprint read_text(source, 1, 4, \"utf8\")\nprint read_text(part, 0, 3, \"utf8\")\nprint read_text(source, 12, 2, \"utf8\")\nprint message(short(source))\nprint message(control(source))\n",
    );
    let expected = "[1, 12]\n[1, 12, 15]\n[0]\nAλ😀!\nλ😀!\nBC\nLimitExceeded: text exceeds 2 characters\nno printable text at offset\n";
    let cli = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected.as_bytes(), "{engine}");
    }
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected.as_bytes());
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected.as_bytes());
    }
}

#[test]
fn generated_utf8_binary_scans_match_all_execution_modes() {
    fn draw(state: &mut u64, limit: u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state % limit) as usize
    }

    let fragments = [
        "41", "42", "00", "ce bb", "f0 9f 98 80", "c2 a0", "c2 80",
        "c0 af", "e0 80 80", "ed a0 80", "f4 90 80 80", "f0 9f", "ff",
    ];
    let mut state = 0x3b72_9a60_d1f4_5c8e_u64;
    let mut source = String::from("from std.binary import from_hex, snapshot, strings, read_text\n");
    let mut actions = String::new();
    for index in 0..48 {
        let bytes = (0..draw(&mut state, 11))
            .map(|_| fragments[draw(&mut state, fragments.len() as u64)])
            .collect::<Vec<_>>()
            .join(" ");
        source.push_str(&format!("let sample{index} = snapshot(from_hex(\"{bytes}\"))\n"));
        actions.push_str(&format!(
            "print strings(sample{index}, 1, \"utf8\")\nfor at in strings(sample{index}, 1, \"utf8\") {{\n    print read_text(sample{index}, at, 4096, \"utf8\")\n}}\n"
        ));
    }
    source.push_str(&actions);
    let s = Sandbox::new();
    let script = s.write("utf8-scans-generated.gaks", &source);
    let cli = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(bytes) = expected.as_ref() {
            assert_eq!(&output.stdout, bytes, "{engine}");
        } else {
            expected = Some(output.stdout);
        }
    }
    let expected = expected.unwrap();
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn generated_utf16_binary_scans_match_all_execution_modes() {
    fn draw(state: &mut u64, limit: u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        (*state % limit) as usize
    }

    let fragments = [
        "41 00", "00 41", "bb 03", "03 bb", "3d d8 00 de",
        "d8 3d de 00", "00 00", "3d d8", "00 de", "d8 3d",
        "de 00", "ff", "20 00", "00 20",
    ];
    let mut state = 0x6c2d_b4e8_19f7_a305_u64;
    let mut source = String::from("from std.binary import from_hex, snapshot, strings, read_text\n");
    let mut actions = String::new();
    for index in 0..40 {
        let bytes = (0..draw(&mut state, 9))
            .map(|_| fragments[draw(&mut state, fragments.len() as u64)])
            .collect::<Vec<_>>()
            .join(" ");
        source.push_str(&format!("let sample{index} = snapshot(from_hex(\"{bytes}\"))\n"));
        for encoding in ["utf16le", "utf16be"] {
            actions.push_str(&format!(
                "print strings(sample{index}, 1, \"{encoding}\")\nfor at in strings(sample{index}, 1, \"{encoding}\") {{\n    print read_text(sample{index}, at, 4096, \"{encoding}\")\n}}\n"
            ));
        }
    }
    source.push_str(&actions);
    let s = Sandbox::new();
    let script = s.write("utf16-scans-generated.gaks", &source);
    let cli = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(cli).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(bytes) = expected.as_ref() {
            assert_eq!(&output.stdout, bytes, "{engine}");
        } else {
            expected = Some(output.stdout);
        }
    }
    let expected = expected.unwrap();
    let built = Command::new(cli).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let executed = Command::new(cli).arg("exec").arg(bundle).output().unwrap();
    assert!(executed.status.success(), "{}", String::from_utf8_lossy(&executed.stderr));
    assert_eq!(executed.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_binary_read_text_matches_vm_for_ascii_utf16le_and_views() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-read-text.gak",
        "from std.binary import from_hex, snapshot, view, read_text\nfrom std.bytes import repeat\nlet source = snapshot(from_hex(\"00 47 41 4b 00 61 62 63 20 31 ff 58 00 59 00 00\"))\nlet part = view(source, 5, 5)\nlet large = snapshot(repeat(from_hex(\"41\"), 4096))\nprint read_text(source, 1, 3, \"ascii\")\nprint read_text(source, 5, 5, \"ascii\")\nprint read_text(source, 11, 2, \"utf16le\")\nprint read_text(part, 0, 5, \"ascii\")\nprint read_text(large, 0, 4096, \"ascii\")\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_read_cstring_matches_vm_and_captures_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-read-cstring.gak",
        "from std.binary import from_hex, snapshot, view, read_cstring\nfrom std.result import message\nfn read(source: Source, offset: i64, limit: i64) -> Result<str> = read_cstring(source, offset, limit)\nlet source = snapshot(from_hex(\"41 00 68 c3 a9 00 00 c0 af 00 42 43\"))\nlet part = view(source, 2, 4)\nprint read_cstring(source, 0, 2)\nprint read_cstring(part, 0, 4)\nprint read_cstring(source, 6, 1)\nprint message(read(source, -1, 1))\nprint message(read(source, 0, -1))\nprint message(read(source, 0, 0))\nprint message(read(source, 0, 4097))\nprint message(read(source, 12, 1))\nprint message(read(source, 10, 2))\nprint message(read(source, 7, 3))\nprint message(read(part, 0, 2))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let output = String::from_utf8_lossy(&vm.stdout);
    assert!(output.starts_with("A\nhé\n\n"), "{output}");
    assert!(
        output.contains("unterminated string within max_bytes"),
        "{output}"
    );
    assert!(output.contains("invalid UTF-8 string"), "{output}");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn latin1_bytes_conversion_matches_all_execution_modes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes-latin1.gak",
        "from std.bytes import from_hex, from_latin1, to_hex, to_latin1\nfrom std.result import message\nfrom std.text import repeat\nfn encode(text: str) -> Result<bytes> = from_latin1(text)\nlet raw = from_hex(\"00 7f 80 9f c0 ff\")\nprint to_hex(from_latin1(\"Aéÿ\\x00\"))\nprint to_hex(from_latin1(to_latin1(raw)))\nprint to_latin1(from_latin1(\"Aéÿ\\x00\")) == \"Aéÿ\\x00\"\nprint message(encode(\"Ā\"))\nprint message(encode(\"😀\"))\nprint len(from_latin1(repeat(\"x\", 1048576)))\nprint message(encode(repeat(\"x\", 1048576) + \"x\"))\n",
    );
    let expected = b"41e9ff00\n007f809fc0ff\ntrue\ncharacter not representable in Latin-1\ncharacter not representable in Latin-1\n1048576\nLimitExceeded: bytes result exceeds 1048576 bytes\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected, "bundle");
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected, "native");
}

#[test]
fn utf16_bytes_conversion_matches_all_execution_modes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes-utf16.gak",
        "from std.bytes import from_hex, from_utf16le, from_utf16be, to_hex, to_utf16le, to_utf16be\nfrom std.result import message\nfrom std.text import repeat\nfn decode_le(data: bytes) -> Result<str> = to_utf16le(data)\nfn decode_be(data: bytes) -> Result<str> = to_utf16be(data)\nfn encode(text: str) -> Result<bytes> = from_utf16le(text)\nlet text = \"Aλ😀\\x00Z\"\nprint to_hex(from_utf16le(text))\nprint to_hex(from_utf16be(text))\nprint to_utf16le(from_utf16le(text)) == text\nprint to_utf16be(from_utf16be(text)) == text\nprint to_utf16le(from_hex(\"\")) == \"\"\nprint message(decode_le(from_hex(\"00\")))\nprint message(decode_le(from_hex(\"00 d8\")))\nprint message(decode_le(from_hex(\"00 dc\")))\nprint message(decode_be(from_hex(\"d8 00 00 41\")))\nprint len(from_utf16le(repeat(\"x\", 524288)))\nprint message(encode(repeat(\"x\", 524288) + \"x\"))\n",
    );
    let expected = b"4100bb033dd800de00005a00\n004103bbd83dde000000005a\ntrue\ntrue\ntrue\ninvalid UTF-16 data\ninvalid UTF-16 data\ninvalid UTF-16 data\ninvalid UTF-16 data\n1048576\nLimitExceeded: bytes result exceeds 1048576 bytes\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected, "bundle");
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected, "native");
}

#[test]
fn utf8_bytes_conversion_matches_all_execution_modes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bytes-utf8.gak",
        "from std.bytes import from_hex, from_utf8, to_hex, to_utf8\nfrom std.result import message\nfrom std.text import repeat\nfn decode(data: bytes) -> Result<str> = to_utf8(data)\nfn encode(text: str) -> Result<bytes> = from_utf8(text)\nlet text = \"Galeikan λ 😀\\x00end\"\nprint to_hex(from_utf8(text))\nprint to_utf8(from_utf8(text)) == text\nprint to_utf8(from_hex(\"\")) == \"\"\nprint message(decode(from_hex(\"ff\")))\nprint message(decode(from_hex(\"c0 af\")))\nprint message(decode(from_hex(\"e2 82\")))\nprint len(from_utf8(repeat(\"x\", 1048576)))\nprint message(encode(repeat(\"x\", 1048576) + \"x\"))\n",
    );
    let expected = b"47616c65696b616e20cebb20f09f988000656e64\ntrue\ntrue\ninvalid UTF-8 string\ninvalid UTF-8 string\ninvalid UTF-8 string\n1048576\nLimitExceeded: bytes result exceeds 1048576 bytes\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected, "bundle");
    let compiled = s.compile(&script);
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected, "native");
}

#[test]
fn native_binary_read_utf8_matches_vm_and_captures_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-read-utf8.gak",
        "from std.binary import from_hex, snapshot, view, read_utf8\nfrom std.result import message\nfn read(source: Source, offset: i64, length: i64) -> Result<str> = read_utf8(source, offset, length)\nlet source = snapshot(from_hex(\"00 68 c3 a9 00 c0 af\"))\nlet part = view(source, 1, 3)\nprint read_utf8(source, 1, 3)\nprint read_utf8(part, 1, 2)\nprint read_utf8(source, 7, 0) == \"\"\nprint message(read(source, -1, 1))\nprint message(read(source, 0, -1))\nprint message(read(source, 0, 4097))\nprint message(read(source, 8, 0))\nprint message(read(source, 6, 2))\nprint message(read(source, 2, 1))\nprint message(read(source, 5, 2))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let output = String::from_utf8_lossy(&vm.stdout);
    assert!(output.starts_with("hé\né\ntrue\n"), "{output}");
    assert!(output.contains("invalid UTF-8 string"), "{output}");
    assert!(output.contains("string range out of bounds"), "{output}");
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_read_wstring_matches_vm_and_captures_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-read-wstring.gak",
        "from std.binary import from_hex, snapshot, view, read_wstring\nfrom std.result import message\nfn read(source: Source, offset: i64, limit: i64, encoding: str) -> Result<str> = read_wstring(source, offset, limit, encoding)\nlet le = snapshot(from_hex(\"48 00 69 00 00 00 3d d8 00 de 00 00 00 d8 00 00\"))\nlet be = snapshot(from_hex(\"00 48 00 69 00 00\"))\nlet part = view(le, 6, 6)\nprint read_wstring(le, 0, 3, \"utf16le\")\nprint read_wstring(be, 0, 3, \"utf16be\")\nprint read_wstring(part, 0, 3, \"utf16le\")\nprint message(read(le, -1, 1, \"utf16le\"))\nprint message(read(le, 0, -1, \"utf16le\"))\nprint message(read(le, 0, 0, \"utf16le\"))\nprint message(read(le, 0, 4097, \"utf16le\"))\nprint message(read(le, 0, 1, \"latin1\"))\nprint message(read(le, 16, 1, \"utf16le\"))\nprint message(read(le, 0, 2, \"utf16le\"))\nprint message(read(le, 12, 2, \"utf16le\"))\nprint message(read(part, 0, 2, \"utf16le\"))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let output = String::from_utf8_lossy(&vm.stdout);
    assert!(output.starts_with("Hi\nHi\n😀\n"), "{output}");
    assert!(output.contains("invalid UTF-16 string"), "{output}");
    assert!(
        output.contains("unterminated string within max_units"),
        "{output}"
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_read_text_errors_match_vm_and_result_capture() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        (
            "text-negative-offset.gak",
            "read_text(source, -1, 1, \"ascii\")",
        ),
        (
            "text-negative-max.gak",
            "read_text(source, 0, -1, \"ascii\")",
        ),
        ("text-zero-max.gak", "read_text(source, 0, 0, \"ascii\")"),
        (
            "text-large-max.gak",
            "read_text(source, 0, 4097, \"ascii\")",
        ),
        ("text-encoding.gak", "read_text(source, 0, 1, \"utf32\")"),
        (
            "text-out-of-bounds.gak",
            "read_text(source, 4097, 1, \"ascii\")",
        ),
        (
            "text-empty.gak",
            "read_text(snapshot(from_hex(\"00\")), 0, 1, \"ascii\")",
        ),
        (
            "text-utf16-trailing.gak",
            "read_text(source, 4096, 1, \"utf16le\")",
        ),
        ("text-limit-1.gak", "read_text(source, 0, 1, \"ascii\")"),
        ("text-limit-3.gak", "read_text(source, 0, 3, \"ascii\")"),
        (
            "text-limit-4096.gak",
            "read_text(source, 0, 4096, \"ascii\")",
        ),
    ] {
        let script = s.write(name, &format!("from std.binary import from_hex, snapshot, read_text\nfrom std.bytes import repeat\nlet source = snapshot(repeat(from_hex(\"41\"), 4097))\nprint {expression}\n"));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
    let script = s.write(
        "text-result.gak",
        "from std.binary import from_hex, snapshot, read_text\nfrom std.result import is_error, message\nfn short(source: Source, limit: i64) -> Result<str> = read_text(source, 0, limit, \"ascii\")\nlet source = snapshot(from_hex(\"41 42 43 44\"))\nprint is_error(short(source, 1))\nprint message(short(source, 1))\nprint is_error(short(source, 3))\nprint message(short(source, 3))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_strings_match_vm_for_offsets_views_and_iteration() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-strings.gak",
        "from std.binary import from_hex, snapshot, view, strings, read_text\nfrom std.bytes import repeat\nfrom std.result import ok\nfn find(source: Source, minimum: i64, encoding: str) -> Offsets = strings(source, minimum, encoding)\nlet source = snapshot(from_hex(\"00 47 41 4b 00 61 62 63 20 31 ff 58 00 59 00 00\"))\nlet part = view(source, 5, 5)\nlet many = snapshot(repeat(from_hex(\"41 00\"), 17))\nlet ascii: Offsets = find(source, 3, \"ascii\")\nlet wide = find(source, 2, \"utf16le\")\nprint ascii\nprint wide\nprint find(part, 3, \"ascii\")\nprint find(source, 4096, \"ascii\")\nprint find(many, 1, \"ascii\")\nprint ok(wide)\nfor at in ascii {\n    print at\n    print read_text(source, at, 5, \"ascii\")\n}\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_strings_errors_and_hit_limit_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    for (name, expression) in [
        ("strings-negative.gak", "strings(source, -1, \"ascii\")"),
        ("strings-zero.gak", "strings(source, 0, \"ascii\")"),
        (
            "strings-large-minimum.gak",
            "strings(source, 4097, \"ascii\")",
        ),
        ("strings-encoding.gak", "strings(source, 1, \"utf32\")"),
        ("strings-too-many.gak", "strings(source, 1, \"ascii\")"),
        ("strings-too-many-utf8.gak", "strings(source, 1, \"utf8\")"),
    ] {
        let script = s.write(name, &format!("from std.binary import from_hex, snapshot, strings\nfrom std.bytes import repeat\nlet source = snapshot(repeat(from_hex(\"41 00\"), 10001))\nprint {expression}\n"));
        let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        let built = s.compile(&script);
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert_eq!(native.stdout, vm.stdout, "{name}");
        assert_eq!(native.stderr, vm.stderr, "{name}");
    }
    let script = s.write(
        "strings-limit.gak",
        "from std.binary import from_hex, snapshot, strings\nfrom std.bytes import repeat\nfrom std.result import is_error, message\nfn scan(source: Source) -> Result<Offsets> = strings(source, 1, \"ascii\")\nlet boundary = snapshot(repeat(from_hex(\"41 00\"), 10000))\nlet overflow = snapshot(repeat(from_hex(\"41 00\"), 10001))\nvar count = 0\nfor at in strings(boundary, 1, \"ascii\") {\n    count = count + 1\n}\nprint count\nprint strings(boundary, 1, \"utf16le\")\nprint is_error(scan(overflow))\nprint message(scan(overflow))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn result_lists_capture_mutation_errors_across_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "result-lists.gaks",
        "from std.binary import from_hex, snapshot\nfrom std.lab import mutate\nfrom std.list import count\nfrom std.result import ok, is_error, recover\nstruct Marker { value: i64 }\nfn variants(source: Source, strategy: str) -> Result<List<Source>> = mutate(source, strategy, 2)\nfn first(source: Source, strategy: str) -> Result<Source> {\n    let cases = variants(source, strategy)?\n    return cases[0]\n}\nfn numbers() -> Result<List<i64>> = ok([1, 2])\nfn markers() -> Result<List<Marker>> = ok([Marker(3)])\nfn empty() -> Result<List<Source>> = ok([])\nlet source = snapshot(from_hex(\"00 7f\"))\nprint is_error(variants(source, \"invalid\"))\nprint is_error(first(source, \"invalid\"))\nprint count(recover(variants(source, \"invalid\"), []))\nprint count(recover(variants(source, \"bitflip\"), []))\nprint first(source, \"bitflip\")\nprint numbers()\nprint markers()\nprint empty()\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(bytes) = &expected {
            assert_eq!(&output.stdout, bytes, "{engine}");
        } else {
            expected = Some(output.stdout);
        }
    }
    let expected = expected.unwrap();
    assert!(expected.starts_with(b"true\ntrue\n0\n2\n"));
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_lab_rejects_invalid_mutation_requests() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for (name, source, expression, error) in [
        (
            "mode",
            "00 00",
            "lab.mutate(source, \"unknown\", 1)",
            "unknown mutation strategy",
        ),
        (
            "negative",
            "00 00",
            "lab.mutate(source, \"bitflip\", -1)",
            "mutation count must not be negative",
        ),
        (
            "count",
            "00 00",
            "lab.mutate(source, \"bitflip\", 257)",
            "mutation count exceeds 256",
        ),
        (
            "span",
            "00 00",
            "lab.mutate(source, 2, 1, \"bitflip\", 1)",
            "out of bounds",
        ),
        (
            "truncate",
            "00 00",
            "lab.mutate(source, 1, 1, \"truncate\", 1)",
            "truncate strategy requires the whole Source",
        ),
        (
            "width",
            "00 00",
            "lab.mutate(source, 0, 1, \"integer-boundary:u16le\", 1)",
            "integer-boundary strategy needs",
        ),
    ] {
        let script = s.write(
            &format!("lab-invalid-{name}.gak"),
            &format!("import std.binary\nimport std.lab\nlet source = binary.snapshot(binary.from_hex(\"{source}\"))\nprint {expression}\n"),
        );
        let vm = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", "vm"])
            .output()
            .unwrap();
        assert!(!vm.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&vm.stderr).contains(error),
            "{name}"
        );
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(!native.status.success(), "{name}");
        assert!(
            String::from_utf8_lossy(&native.stderr).contains(error),
            "{name}: {}",
            String::from_utf8_lossy(&native.stderr)
        );
    }
    let script = s.write(
        "lab-corpus-limit.gaks",
        "import std.binary\nimport std.bytes\nimport std.lab\nlet source = binary.snapshot(bytes.repeat(bytes.from_hex(\"00\"), 1048576))\nprint lab.mutate(source, \"bitflip\", 65)\n",
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(!native.status.success());
    assert!(String::from_utf8_lossy(&native.stderr).contains("mutation corpus exceeds"));
}

#[test]
fn native_lab_mutations_match_interpreter_for_all_strategies() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "lab-mutations.gaks",
        "from std.binary import from_hex, snapshot, extract, size\nfrom std.bytes import to_hex\nfrom std.lab import mutate\nfrom std.list import count\nlet source = snapshot(from_hex(\"00 7f 80 ff 00 00 00 00\"))\nlet bitflip = mutate(source, 0, 1, \"bitflip\", 3)\nlet boundaries = mutate(source, 0, 2, \"byte-boundary\", 5)\nlet truncated = mutate(source, \"truncate\", 3)\nlet inserted = mutate(source, 1, 1, \"insert-boundary\", 5)\nlet deleted = mutate(source, 1, 2, \"delete-byte\", 2)\nlet le16 = mutate(source, 4, 2, \"integer-boundary:u16le\", 5)\nlet be16 = mutate(source, 4, 2, \"integer-boundary:u16be\", 5)\nlet le32 = mutate(source, 4, 4, \"integer-boundary:u32le\", 5)\nlet be64 = mutate(source, 0, 8, \"integer-boundary:u64be\", 5)\nlet empty = mutate(source, \"bitflip\", 0)\nprint count(empty)\nprint bitflip[0]\nprint truncated[0]\nprint inserted[0]\nprint le16[0]\nfor variant in bitflip {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in boundaries {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in truncated {\n    print size(variant)\n}\nfor variant in inserted {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in deleted {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in le16 {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in be16 {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in le32 {\n    print to_hex(extract(variant, 0, size(variant)))\n}\nfor variant in be64 {\n    print to_hex(extract(variant, 0, size(variant)))\n}\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let vm = Command::new(galeikan)
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_lab_mutates_signed_and_unsigned_24_bit_boundaries_like_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "lab-24-bit.gaks",
        r#"from std.binary import from_hex, snapshot, extract, size
from std.bytes import to_hex
from std.lab import mutate
from std.list import count
from std.result import is_error
fn short_span(source: Source) -> Result<List<Source>> = mutate(source, 1, 2, "integer-boundary:u24le", 1)
fn unknown_width(source: Source) -> Result<List<Source>> = mutate(source, 1, 3, "integer-boundary:u40le", 1)
let source = snapshot(from_hex("aa 00 00 00 bb"))
let le = mutate(source, 1, 3, "integer-boundary:u24le", 5)
let be = mutate(source, 1, 3, "integer-boundary:u24be", 5)
let signed = mutate(source, 1, 3, "integer-boundary:i24be", 5)
let signed16 = mutate(source, 1, 2, "integer-boundary:i16be", 1)
print count(le)
print count(signed)
print to_hex(extract(le[0], 0, size(le[0])))
print to_hex(extract(le[3], 0, size(le[3])))
print to_hex(extract(be[2], 0, size(be[2])))
print to_hex(extract(signed[3], 0, size(signed[3])))
print to_hex(extract(signed16[0], 0, size(signed16[0])))
print is_error(short_span(source))
print is_error(unknown_width(source))
"#,
    );
    let expected = b"4\n4\naa010000bb\naaffffffbb\naa800000bb\naaffffffbb\naa000100bb\ntrue\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected);
}

#[test]
fn bytes_iteration_matches_all_execution_modes_and_enforces_limit() {
    let s = Sandbox::new();
    let script = s.write(
        "bytes-iteration.gak",
        r#"from std.bytes import repeat
from std.binary import snapshot, view
from std.result import is_error
fn sum(data: bytes) -> i64 {
    var total = 0
    for byte in data {
        total = total + byte
    }
    return total
}
fn selective(data: bytes) -> i64 {
    var total = 0
    for byte in data {
        if byte == 128 {
            continue
        }
        total = total + byte
        if byte == 255 {
            break
        }
    }
    return total
}
fn count_bytes(data: bytes) -> i64 {
    var count = 0
    for byte in data {
        count = count + 1
    }
    return count
}
fn sum_source(data: Source) -> i64 {
    var total = 0
    for byte in data {
        total = total + byte
    }
    return total
}
fn oversized() -> Result<i64> = count_bytes(repeat(hex"01", 100001))
fn oversized_source() -> Result<i64> = sum_source(snapshot(repeat(hex"01", 100001)))
print sum(hex"00 7f 80 ff")
print selective(hex"00 7f 80 ff")
print sum(hex"")
print count_bytes(repeat(hex"00", 100000))
print is_error(oversized())
print sum_source(view(snapshot(hex"10 20 30 40"), 1, 2))
print sum_source(view(view(snapshot(hex"10 20 30 40"), 1, 3), 1, 2))
print sum_source(view(snapshot(hex"10 20"), 2, 0))
print is_error(oversized_source())
"#,
    );
    let expected = b"510\n382\n0\n100000\ntrue\n80\n112\n0\ntrue\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn bytes_equality_and_match_agree_across_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "bytes-match.gak",
        r#"let header = hex"4d 5a"
print header == hex"4d5a"
print header != hex"7f454c46"
print hex"00 ff" == hex"00ff"
print match header {
    hex"7f454c46" => "ELF",
    hex"4d 5a" => "PE",
    _ => "Unknown"
}
print match hex"" { hex"" => 0, _ => 1 }
"#,
    );
    let expected = b"true\ntrue\ntrue\nPE\n0\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
    for (source, error) in [
        (
            "match hex\"4d5a\" { hex\"4d 5a\" => 1, hex\"4d5a\" => 2, _ => 0 }",
            "duplicate match pattern",
        ),
        (
            "match hex\"4d5a\" { \"MZ\" => 1, _ => 0 }",
            "match pattern has type str, expected bytes",
        ),
    ] {
        let invalid = s.write("bytes-match-invalid.gak", &format!("print {source}\n"));
        let checked = Command::new(galeikan)
            .arg("check")
            .arg(invalid)
            .output()
            .unwrap();
        assert!(!checked.status.success());
        assert!(String::from_utf8_lossy(&checked.stderr).contains(error));
    }
}

#[test]
fn hex_bytes_literals_match_all_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "hex-literal.gaks",
        "from std.bytes import to_hex\nfrom std.binary import snapshot, find, size\nfn marker() -> bytes = hex\"00 ff\"\nlet payload = hex\"41 00 ff\"\nprint to_hex(payload)\nprint to_hex(marker())\nprint find(snapshot(payload), hex\"00 ff\")\nprint size(snapshot(hex\"\"))\nprint to_hex(hex\"41\\t42\")\n",
    );
    let expected = b"4100ff\n00ff\n1\n0\n4142\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
    for (literal, error) in [
        ("hex\"0\"", "even number of digits"),
        ("hex\"0g\"", "invalid hex data"),
    ] {
        let invalid = s.write("hex-invalid.gak", &format!("print {literal}\n"));
        let checked = Command::new(galeikan)
            .arg("check")
            .arg(invalid)
            .output()
            .unwrap();
        assert!(!checked.status.success());
        assert!(String::from_utf8_lossy(&checked.stderr).contains(error));
    }
}

#[test]
fn binary_find_and_contains_match_across_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "binary-find.gaks",
        "from std.binary import from_hex, snapshot, view, find, contains\nfrom std.bytes import repeat\nfrom std.result import is_error\nfn outside(source: Source, needle: bytes) -> Result<i64> = find(source, needle, 5)\nfn negative(source: Source, needle: bytes) -> Result<i64> = find(source, needle, -1)\nlet source = snapshot(from_hex(\"41 42 41 42\"))\nlet needle = from_hex(\"41 42\")\nlet long = snapshot(repeat(from_hex(\"41\"), 11000))\nlet unicode = snapshot(from_hex(\"ce bb 41\"))\nprint find(source, needle)\nprint find(source, needle, 1)\nprint find(source, needle, 3)\nprint find(view(source, 1, 3), needle)\nprint find(source, from_hex(\"\"), 4)\nprint contains(source, needle, 2)\nprint contains(source, from_hex(\"ff\"))\nprint find(long, from_hex(\"41\"), 10999)\nprint is_error(outside(source, needle))\nprint is_error(negative(source, needle))\nprint find(source, \"AB\", 1)\nprint contains(source, \"BA\")\nprint find(unicode, \"λ\")\nprint find(source, \"hex:41\")\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let expected = b"0\n2\n-1\n1\n4\ntrue\nfalse\n10999\ntrue\ntrue\n2\ntrue\n0\n-1\n";
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_binary_search_matches_vm_at_stack_table_boundary() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-search-boundary.gak",
        "from std.binary import from_hex, snapshot, find, contains\nfrom std.bytes import concat, repeat\nlet exact = repeat(from_hex(\"41\"), 256)\nlet longer = repeat(from_hex(\"41\"), 257)\nlet source = snapshot(concat(from_hex(\"00\"), longer))\nprint find(source, exact)\nprint find(source, longer)\nprint find(source, longer, 2)\nprint contains(source, longer)\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let vm = Command::new(galeikan)
        .args(["run"])
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert_eq!(vm.stdout, b"1\n1\n-1\ntrue\n");
    let compiled = s.compile(&script);
    assert!(
        compiled.status.success(),
        "{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_hunt_matches_vm_for_patterns_views_and_overlaps() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-hunt.gak",
        "from std.binary import from_hex, snapshot, view, hunt\nfrom std.bytes import repeat, concat\nfrom std.result import ok\nfn locate(source: Source, pattern: str) -> Offsets = hunt(source, pattern)\nlet source = snapshot(from_hex(\"41 42 41 42 41 00 4f 41\"))\nlet overlap = snapshot(repeat(from_hex(\"41\"), 4))\nlet long_source = snapshot(concat(repeat(from_hex(\"41\"), 32768), from_hex(\"43\")))\nlet long_pattern = concat(repeat(from_hex(\"41\"), 16384), from_hex(\"42\"))\nprint locate(source, \"ABA\")\nprint hunt(source, from_hex(\"41 42\"))\nprint hunt(source, \"hex:4? 42\")\nprint hunt(source, \"hex:?? 41\")\nprint locate(view(source, 2, 4), \"A\")\nprint hunt(overlap, \"AA\")\nprint hunt(source, \"hex:41 42\")\nprint ok(hunt(source, \"hex:41 42\"))\nprint hunt(long_source, long_pattern)\nfor at in hunt(source, \"hex:?? 41\") {\n    print at\n}\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(
        String::from_utf8_lossy(&native.stdout),
        "[0, 2]\n[0, 2]\n[0, 2]\n[1, 3, 6]\n[0, 2]\n[0, 1, 2]\n[0, 2]\nok([0, 2])\n[]\n1\n3\n6\n"
    );
}

#[test]
fn native_binary_hunt_errors_and_hit_limit_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-hunt-errors.gak",
        &format!(
            "from std.binary import from_hex, snapshot, hunt\nfrom std.bytes import repeat\nfrom std.result import is_error, message\nfn seek(source: Source, pattern: str) -> Result<Offsets> = hunt(source, pattern)\nlet source = snapshot(from_hex(\"41 42\"))\nlet boundary = snapshot(repeat(from_hex(\"41\"), 10000))\nlet overflow = snapshot(repeat(from_hex(\"41\"), 10001))\nvar count = 0\nfor at in hunt(boundary, \"A\") {{\n    count = count + 1\n}}\nprint count\nprint is_error(seek(overflow, \"A\"))\nprint message(seek(overflow, \"A\"))\nprint message(seek(source, \"\"))\nprint message(seek(source, \"hex:\"))\nprint message(seek(source, \"hex:0g\"))\nprint message(seek(source, \"hex:0\"))\nprint message(seek(source, \"hex:{}\"))\n",
            "??".repeat(65)
        ),
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert_eq!(String::from_utf8_lossy(&native.stdout), "10000\ntrue\ntoo many matches\nempty search pattern\nempty search pattern\ninvalid hex pattern\nhex pattern needs an even number of nibbles\nmasked hex pattern exceeds 64 bytes\n");
}

#[test]
fn binary_histogram_counts_bytes_and_views_across_execution_modes() {
    let s = Sandbox::new();
    let mut program = String::from(
        "from std.binary import from_hex, histogram, snapshot, view\nfn bins(source: Source) -> List<i64> = histogram(source)\nlet raw = from_hex(\"00 41 41 ff\")\nlet direct: List<i64> = histogram(raw)\nlet source = snapshot(from_hex(\"ff 00 41 41 ff 00\"))\nlet selected: List<i64> = bins(view(source, 1, 4))\nlet empty = histogram(from_hex(\"\"))\nvar total = 0\n",
    );
    let all_bytes = (0_u16..=255)
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    program.push_str(&format!(
        "let complete = histogram(from_hex(\"{all_bytes}\"))\n"
    ));
    program.push_str("print len(direct)\nprint direct[0]\nprint direct[65]\nprint direct[255]\nprint selected[0]\nprint selected[65]\nprint selected[255]\nprint empty[65]\nfor count in selected {\n    total = total + count\n}\nprint total\nprint complete[0]\nprint complete[127]\nprint complete[255]\n");
    let script = s.write("histogram.gaks", &program);
    let expected = b"256\n1\n2\n1\n1\n2\n1\n0\n4\n1\n1\n1\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb")).output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(bundled.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let native = Command::new(PathBuf::from(String::from_utf8(built.stdout).unwrap().trim()))
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
    let wrong_type = s.write("invalid-histogram.gak", "from std.binary import histogram\nprint histogram(42)\n");
    let checked = Command::new(galeikan).arg("check").arg(wrong_type).output().unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("expects Source or bytes"));
}

#[test]
fn entropy_windows_track_local_changes_across_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "entropy-windows.gak",
        "from std.binary import entropy_windows, from_hex, offset, snapshot, value, view, width\nfrom std.bytes import repeat\nfrom std.result import message\nfn bad_window() -> Result<List<Observation>> = entropy_windows(snapshot(from_hex(\"41\")), 0, 1)\nfn bad_step() -> Result<List<Observation>> = entropy_windows(snapshot(from_hex(\"41\")), 1, -1)\nfn too_many() -> Result<List<Observation>> = entropy_windows(snapshot(repeat(from_hex(\"41\"), 10001)), 1, 1)\nlet source = snapshot(from_hex(\"ff 41 41 41 41 42 42 42 42 00\"))\nlet windows: List<Observation> = entropy_windows(view(source, 1, 8), 4, 2)\nprint len(windows)\nprint value(windows[0])\nprint value(windows[1])\nprint value(windows[2])\nprint offset(windows[0])\nprint offset(windows[1])\nprint offset(windows[2])\nprint width(windows[1])\nprint len(entropy_windows(view(source, 1, 2), 4, 1))\nprint message(bad_window())\nprint message(bad_step())\nprint message(too_many())\n",
    );
    let expected = b"3\n0\n1000\n0\n0\n2\n4\n4\n0\nentropy window must be between 1 and 4096\nentropy step must be between 1 and 4096\ntoo many entropy windows\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundled = Command::new(galeikan).arg("exec")
        .arg(script.with_extension("gakb")).output().unwrap();
    assert!(bundled.status.success(), "{}", String::from_utf8_lossy(&bundled.stderr));
    assert_eq!(bundled.stdout, expected);
    if gcc_available() {
        let built = s.compile(&script);
        assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
        let native = Command::new(PathBuf::from(String::from_utf8(built.stdout).unwrap().trim()))
            .output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_binary_entropy_matches_vm_fixed_point_values_and_observations() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut program = String::from("from std.binary import from_hex, snapshot, view, entropy, value, width, offset\nfrom std.bytes import repeat\nfrom std.result import ok\nfn measure(source: Source) -> Observation = entropy(source)\nlet source = snapshot(from_hex(\"00 00 00 01\"))\nlet observed = measure(view(source, 0, 4))\nprint value(observed)\nprint width(observed)\nprint offset(observed)\nprint ok(observed)\nprint value(entropy(snapshot(from_hex(\"\"))))\nprint value(entropy(snapshot(from_hex(\"00 01\"))))\nprint value(entropy(snapshot(from_hex(\"00 01 02 03\"))))\n");
    let uniform_hex = (0_u16..=255)
        .map(|value| format!("{value:02x}"))
        .collect::<String>();
    program.push_str(&format!(
        "print value(entropy(snapshot(repeat(from_hex(\"{uniform_hex}\"), 4096))))\n"
    ));
    let mut state = 0x1234_5678_u32;
    for length in [1, 2, 3, 7, 31, 255, 1024, 4096] {
        let mut hex = String::with_capacity(length * 2);
        for _ in 0..length {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            use std::fmt::Write;
            write!(hex, "{:02x}", state >> 24).unwrap();
        }
        program.push_str(&format!(
            "print value(entropy(snapshot(from_hex(\"{hex}\"))))\n"
        ));
    }
    let script = s.write("binary-entropy.gak", &program);
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).starts_with("811\n4\n0\nok("));
    assert!(String::from_utf8_lossy(&native.stdout).contains("\n8000\n"));
}

#[test]
fn native_binary_patch_matches_vm_for_immutable_views_hashes_and_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-patch.gak",
        "from std.binary import from_hex, snapshot, view, patch, extract, size, sha256, deep\nfrom std.bytes import to_hex\nfrom std.result import ok\nfn change(source: Source, offset: i64, data: bytes) -> Source = patch(source, offset, data)\nlet root = snapshot(from_hex(\"00 41 42 43 44\"))\nlet first = view(root, 1, 4)\nlet changed = change(first, 1, from_hex(\"ff 00\"))\nlet nested = patch(view(changed, 1, 2), 0, from_hex(\"7e\"))\nprint to_hex(extract(root, 0, size(root)))\nprint to_hex(extract(first, 0, size(first)))\nprint to_hex(extract(changed, 0, size(changed)))\nprint to_hex(extract(nested, 0, size(nested)))\nprint sha256(changed) == sha256(snapshot(from_hex(\"41 ff 00 44\")))\nprint changed\nprint view(changed, 1, 2)\nprint nested\nprint deep(changed, 1, \"u16le\")\nprint ok(changed)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout)
        .starts_with("0041424344\n41424344\n41ff0044\n7e00\ntrue\n"));
}

#[test]
fn native_binary_patch_errors_and_result_capture_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-patch-errors.gak",
        "from std.binary import from_hex, snapshot, view, patch\nfrom std.result import is_error, message\nfn attempt(source: Source, offset: i64, data: bytes) -> Result<Source> = patch(source, offset, data)\nlet source = snapshot(from_hex(\"00 01\"))\nvar deep = source\nvar index = 0\nwhile index < 64 {\n    deep = view(deep, 0, 2)\n    index = index + 1\n}\nprint message(attempt(source, 0, from_hex(\"\")))\nprint message(attempt(source, -1, from_hex(\"ff\")))\nprint message(attempt(source, 2, from_hex(\"ff\")))\nprint is_error(attempt(deep, 0, from_hex(\"ff\")))\nprint message(attempt(deep, 0, from_hex(\"ff\")))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("patch data must not be empty"));
    assert!(String::from_utf8_lossy(&native.stdout).contains("Source derivation depth exceeds 64"));
}

#[test]
fn native_binary_splice_matches_vm_for_insertion_removal_views_and_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-splice.gak",
        "from std.binary import from_hex, snapshot, view, splice, patch, extract, size, sha256, deep\nfrom std.bytes import to_hex, repeat\nfn edit(source: Source, offset: i64, removed: i64, data: bytes) -> Source = splice(source, offset, removed, data)\nlet root = snapshot(from_hex(\"00 41 42 43 44\"))\nlet inserted = edit(root, 2, 0, from_hex(\"ff\"))\nlet removed = edit(inserted, 1, 2, from_hex(\"\"))\nlet replaced = edit(view(root, 1, 3), 1, 1, from_hex(\"10 20\"))\nlet nested = patch(view(replaced, 1, 2), 0, from_hex(\"7e\"))\nlet large = snapshot(repeat(from_hex(\"41\"), 1048576))\nlet grown = edit(large, 1048576, 0, from_hex(\"ff\"))\nlet changed = patch(grown, 1048576, from_hex(\"42\"))\nprint to_hex(extract(root, 0, size(root)))\nprint to_hex(extract(inserted, 0, size(inserted)))\nprint to_hex(extract(removed, 0, size(removed)))\nprint to_hex(extract(replaced, 0, size(replaced)))\nprint to_hex(extract(nested, 0, size(nested)))\nprint sha256(replaced) == sha256(snapshot(from_hex(\"41 10 20 43\")))\nprint inserted\nprint removed\nprint replaced\nprint view(replaced, 1, 2)\nprint nested\nprint deep(replaced, 1, \"u16le\")\nprint size(grown)\nprint size(changed)\nprint to_hex(extract(grown, 1048575, 2))\nprint to_hex(extract(changed, 1048575, 2))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout)
        .starts_with("0041424344\n0041ff424344\n00424344\n41102043\n7e20\ntrue\n"));
    assert!(String::from_utf8_lossy(&native.stdout).ends_with("1048577\n1048577\n41ff\n4142\n"));
}

#[test]
fn native_binary_splice_errors_and_result_capture_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-splice-errors.gak",
        "from std.binary import from_hex, snapshot, view, splice\nfrom std.result import is_error, message\nfn attempt(source: Source, offset: i64, removed: i64, data: bytes) -> Result<Source> = splice(source, offset, removed, data)\nlet source = snapshot(from_hex(\"00 01\"))\nvar deep = source\nvar index = 0\nwhile index < 64 {\n    deep = view(deep, 0, 2)\n    index = index + 1\n}\nprint message(attempt(source, 0, 0, from_hex(\"\")))\nprint message(attempt(source, -1, 0, from_hex(\"ff\")))\nprint message(attempt(source, 0, -1, from_hex(\"ff\")))\nprint message(attempt(source, 2, 1, from_hex(\"ff\")))\nprint is_error(attempt(deep, 0, 0, from_hex(\"ff\")))\nprint message(attempt(deep, 0, 0, from_hex(\"ff\")))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout)
        .contains("splice must insert or remove at least one byte"));
    assert!(String::from_utf8_lossy(&native.stdout).contains("Source derivation depth exceeds 64"));
}

#[test]
fn native_impact_matches_vm_for_observations_and_diffs() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "native-impact.gaks",
        "from std.binary import from_hex, snapshot, view, splice, deep, diff\nfn report(left: Source, right: Source) -> i64 {\n    impact deep(right, 1, \"u16le\")\n    impact diff(left, right, 3)\n    return 7\n}\nlet root = snapshot(from_hex(\"00 01 02 03\"))\nlet left = view(root, 1, 3)\nlet right = splice(left, 1, 1, from_hex(\"ff\"))\nimpact deep(root, 0, \"u8\")\nprint report(left, right)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("left_origin: \"view of sha256:"));
}

#[test]
fn native_binary_analyze_matches_vm_with_authorized_file_and_provenance() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    fs::write(s.0.join("sample.bin"), [0_u8, 0x41, 0xff, 0x42]).unwrap();
    let script = s.write(
        "binary-analyze.gak",
        "requires { file.read }\nfrom std.binary import analyze, size, deep, sha256, view\nfrom std.cli import arg, count\nlet source = analyze(arg(0), 64)\nprint count()\nprint size(source)\nprint source\nimpact deep(source, 1, \"u16le\")\nprint sha256(view(source, 1, 2))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .args(["--", "sample.bin"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(&executable)
        .arg("--allow-read")
        .arg(&s.0)
        .args(["--", "sample.bin"])
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    let late_grant = Command::new(&executable)
        .arg("sample.bin")
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(late_grant.status.success());
    assert_eq!(late_grant.stdout, vm.stdout);
    let denied = Command::new(executable).arg("sample.bin").output().unwrap();
    assert!(!denied.status.success());
    assert!(String::from_utf8_lossy(&denied.stderr).contains("file access not allowed"));
}

#[test]
#[cfg(target_os = "linux")]
fn native_binary_analyze_rejects_symlink_outside_granted_root() {
    use std::os::unix::fs::symlink;

    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let allowed = s.0.join("allowed");
    let denied = s.0.join("denied");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&denied).unwrap();
    fs::write(denied.join("secret.bin"), b"SECRET").unwrap();
    symlink(denied.join("secret.bin"), allowed.join("link.bin")).unwrap();
    let script = s.write(
        "allowed/link-reader.gak",
        "requires { file.read }\nfrom std.binary import analyze, size\nprint size(analyze(\"link.bin\", 64))\n",
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&allowed)
        .output()
        .unwrap();
    assert!(!native.status.success());
    assert!(native.stdout.is_empty());
    assert!(String::from_utf8_lossy(&native.stderr).contains("file access not allowed"));
}

#[test]
#[cfg(target_os = "linux")]
fn native_binary_analyze_rejects_fifos_without_waiting_for_a_writer() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let fifo = s.0.join("stream.pipe");
    let name = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    let script = s.write(
        "fifo-analyze.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfrom std.result import message\nfn attempt() -> Result<Source> = analyze(\"stream.pipe\", 16)\nprint message(attempt())\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("not a regular file"));
}

#[test]
fn native_binary_analyze_result_errors_match_vm_and_deny_sibling_files() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let allowed = s.0.join("allowed");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(s.0.join("denied")).unwrap();
    fs::write(allowed.join("small.bin"), [1_u8, 2, 3, 4]).unwrap();
    fs::write(allowed.join("empty.bin"), []).unwrap();
    fs::write(s.0.join("denied").join("foreign.bin"), [9_u8]).unwrap();
    let script = s.write(
        "allowed/analyze-errors.gaks",
        "requires { file.read }\nfrom std.binary import analyze, size\nfrom std.result import is_ok, message, recover\nfn attempt(path: str, max: i64) -> Result<Source> = analyze(path, max)\nprint is_ok(attempt(\"empty.bin\", 0))\nprint size(recover(attempt(\"small.bin\", 4), analyze(\"empty.bin\", 0)))\nprint message(attempt(\"small.bin\", -1))\nprint message(attempt(\"small.bin\", 536870913))\nprint message(attempt(\"small.bin\", 1))\nprint message(attempt(\"../denied/foreign.bin\", 4))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&allowed)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&allowed)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&native.stdout),
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("file access not allowed"));
}

#[test]
fn native_binary_analyze_reads_sources_larger_than_one_mib() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    fs::write(s.0.join("large.bin"), vec![0x41_u8; 1_048_577]).unwrap();
    let script = s.write(
        "large-analyze.gak",
        "requires { file.read }\nfrom std.binary import analyze, size, sha256, extract\nfrom std.bytes import to_hex\nlet source = analyze(\"large.bin\", 1048577)\nprint size(source)\nprint sha256(source)\nprint to_hex(extract(source, 1048576, 1))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).ends_with("41\n"));
}

#[test]
fn native_binary_analyze_resolves_imported_module_directory() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    fs::create_dir_all(s.0.join("sub")).unwrap();
    fs::write(s.0.join("sub").join("payload.bin"), b"GAK").unwrap();
    s.write(
        "sub/worker.gak",
        "requires { file.read }\nfrom std.binary import analyze\nfn load() -> Source = analyze(\"payload.bin\", 16)\n",
    );
    let script = s.write(
        "module-analyze.gak",
        "requires { file.read }\nimport \"sub/worker.gak\" as worker\nfrom std.binary import size\nprint size(worker.load())\nprint worker.load()\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn native_binary_analyze_preserves_unicode_file_labels() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    fs::write(s.0.join("prüfung-研究.bin"), [0x41_u8, 0x42]).unwrap();
    let script = s.write(
        "unicode-analyze.gak",
        "requires { file.read }\nfrom std.binary import analyze, size\nlet source = analyze(\"prüfung-研究.bin\", 2)\nprint source\nprint size(source)\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm", "--allow-read"])
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable)
        .arg("--allow-read")
        .arg(&s.0)
        .output()
        .unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn binary_bit_distance_matches_ast_vm_and_native_for_views_and_errors() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "bit-distance.gak",
        "from std.binary import from_hex, snapshot, view, patch, bit_distance\nfrom std.result import message\nfn compare(left: Source, right: Source) -> i64 = bit_distance(left, right)\nfn attempt(left: Source, right: Source) -> Result<i64> = bit_distance(left, right)\nlet left = snapshot(from_hex(\"00 0f f0 ff\"))\nlet right = snapshot(from_hex(\"00 f0 f0 00\"))\nlet empty = snapshot(from_hex(\"\"))\nprint compare(left, right)\nprint compare(view(left, 1, 2), view(right, 1, 2))\nprint compare(left, patch(left, 2, from_hex(\"f1\")))\nprint compare(empty, empty)\nprint compare(left, left)\nprint message(attempt(left, empty))\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut expected = None;
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan).arg("run").arg(&script)
            .args(["--engine", engine]).output().unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        if let Some(prior) = &expected { assert_eq!(&output.stdout, prior); }
        expected = Some(output.stdout);
    }
    let built = s.compile(&script);
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
    assert_eq!(native.stdout, expected.unwrap());
    assert_eq!(native.stdout, b"16\n8\n1\n0\n0\nbit_distance requires equal Source lengths\n");
}

#[test]
fn native_binary_diff_matches_vm_for_views_splices_and_length_changes() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-diff.gak",
        "from std.binary import from_hex, snapshot, view, splice, diff, diff_offsets, diff_count\nfrom std.result import ok\nfn compare(left: Source, right: Source, limit: i64) -> Diff = diff(left, right, limit)\nfn locations(report: Diff) -> Offsets = diff_offsets(report)\nlet left = snapshot(from_hex(\"00 01 02 03\"))\nlet right = snapshot(from_hex(\"00 ff 02 03 04\"))\nlet sliced = view(left, 1, 2)\nlet edited = splice(sliced, 1, 1, from_hex(\"aa bb\"))\nlet report = compare(left, right, 2)\nvar total = 0\nprint report\nprint diff(left, left, 0)\nprint diff(sliced, edited, 2)\nprint ok(diff(edited, edited, 0))\nprint diff_count(report)\nprint locations(report)\nfor at in locations(report) {\n    total = total + at\n}\nprint total\nprint diff_count(diff(left, left, 0))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("offsets: [1, 4]"));
    assert!(String::from_utf8_lossy(&native.stdout).ends_with("2\n[1, 4]\n5\n0\n"));
}

#[test]
fn native_binary_diff_limit_errors_and_result_capture_match_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-diff-errors.gak",
        "from std.binary import from_hex, snapshot, diff\nfrom std.bytes import repeat\nfrom std.result import is_ok, message\nfn attempt(left: Source, right: Source, limit: i64) -> Result<Diff> = diff(left, right, limit)\nlet left = snapshot(from_hex(\"00 01\"))\nlet right = snapshot(from_hex(\"ff ff\"))\nlet boundary = snapshot(repeat(from_hex(\"ff\"), 10000))\nlet long = snapshot(repeat(from_hex(\"ff\"), 10001))\nlet empty = snapshot(from_hex(\"\"))\nprint is_ok(attempt(empty, boundary, 10000))\nprint message(attempt(left, right, 1))\nprint message(attempt(left, right, 0))\nprint message(attempt(left, right, -1))\nprint message(attempt(left, right, 10001))\nprint message(attempt(empty, long, 10000))\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
    assert!(String::from_utf8_lossy(&native.stdout).contains("LimitExceeded: too many differences"));
}

#[test]
fn native_source_display_matches_vm_for_nested_views_and_containers() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let script = s.write(
        "binary-source-display.gak",
        "from std.binary import from_hex, snapshot, view\nfrom std.result import ok\nstruct Tagged { data: Source }\nlet root = snapshot(from_hex(\"00 61 62 63 ff\"))\nlet first = view(root, 1, 3)\nlet second = view(first, 1, 2)\nvar deep: Source = snapshot(from_hex(\"00\"))\nvar index = 0\nwhile index < 64 {\n    deep = view(deep, 0, 1)\n    index = index + 1\n}\nprint root\nprint first\nprint second\nprint [first, second]\nprint ok(second)\nprint Tagged(second)\nprint deep\n",
    );
    let vm = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("run")
        .arg(&script)
        .args(["--engine", "vm"])
        .output()
        .unwrap();
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let native = Command::new(executable).output().unwrap();
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(native.stdout, vm.stdout);
}

#[test]
fn byte_indexing_matches_all_execution_modes_and_checks_view_bounds() {
    let s = Sandbox::new();
    let script = s.write(
        "byte-index.gaks",
        r#"from std.binary import snapshot, view
from std.result import is_error, message
fn byte_end(data: bytes) -> Result<i64> = data[4]
fn byte_negative(data: bytes) -> Result<i64> = data[-1]
fn view_end(data: Source) -> Result<i64> = data[2]
fn view_negative(data: Source) -> Result<i64> = data[-1]
let data = hex"00 7f 80 ff"
let root = snapshot(data)
let first = view(root, 1, 3)
let nested = view(first, 1, 2)
print data[0]
print data[2]
print data[3]
print root[3]
print first[0]
print nested[0]
print nested[1]
print [10, 20][1]
print is_error(byte_end(data))
print is_error(byte_negative(data))
print is_error(view_end(nested))
print is_error(view_negative(nested))
print message(byte_end(data))
print message(view_end(nested))
"#,
    );
    let expected = b"0\n128\n255\n255\n127\n128\n255\n20\ntrue\ntrue\ntrue\ntrue\nbyte index out of range\nbyte index out of range\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn byte_slices_match_all_execution_modes_and_preserve_source_views() {
    let s = Sandbox::new();
    let script = s.write(
        "byte-slices.gaks",
        r#"from std.binary import snapshot, size, extract
from std.bytes import to_hex
from std.result import is_error, message
fn reverse(data: bytes) -> Result<bytes> = data[3:2]
fn negative_start(data: bytes) -> Result<bytes> = data[-1:1]
fn negative_end(data: bytes) -> Result<bytes> = data[0:-1]
fn past_end(data: bytes) -> Result<bytes> = data[0:5]
fn view_past_end(data: Source) -> Result<Source> = data[0:3]
fn too_deep(data: Source) -> Result<Source> = data[0:0]
let data = hex"00 7f 80 ff"
let root = snapshot(data)
let nested = root[1:4][1:3]
var deep = root
var depth = 0
while depth < 64 {
    deep = deep[0:1]
    depth = depth + 1
}
print to_hex(data[1:3])
print to_hex(data[4:4]) == ""
print to_hex(data[0:4])
print size(nested)
print nested[0]
print nested[1]
print to_hex(extract(nested, 0, 2))
print size(root[4:4])
print is_error(reverse(data))
print is_error(negative_start(data))
print is_error(negative_end(data))
print is_error(past_end(data))
print is_error(view_past_end(nested))
print is_error(too_deep(deep))
print message(reverse(data))
print message(negative_start(data))
print message(negative_end(data))
print message(view_past_end(nested))
print message(too_deep(deep))
"#,
    );
    let expected = b"7f80\ntrue\n007f80ff\n2\n128\n255\n80ff\n0\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nslice out of range\nslice start must not be negative\nslice end must not be negative\nslice out of range\nLimitExceeded: Source derivation depth exceeds 64\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn builtin_len_agrees_across_modes_for_text_lists_bytes_and_views() {
    let s = Sandbox::new();
    let script = s.write(
        "builtin-len.gak",
        r#"from std.binary import snapshot, hunt
let data = hex"00 7f 80 ff"
let source = snapshot(data)
print len("")
print len("Aλ😀Z")
print len([])
print len([10, 20, 30])
print len(data)
print len(data[1:3])
print len(source)
print len(source[1:4][1:3])
print len(hunt(snapshot(hex"00 00 00"), hex"00 00"))
"#,
    );
    let expected = b"0\n4\n0\n3\n4\n2\n4\n2\n2\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn list_slices_preserve_types_and_bounds_across_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "list-slices.gaks",
        r#"from std.list import append
from std.bytes import to_hex
from std.result import is_error, message
fn reverse(items: List<i64>) -> Result<List<i64>> = items[3:2]
fn negative(items: List<i64>) -> Result<List<i64>> = items[-1:1]
fn past_end(items: List<i64>) -> Result<List<i64>> = items[0:5]
let items: List<i64> = [10, 20, 30, 40]
let blobs: List<bytes> = [hex"00", hex"ff"]
print items[1:3][0]
print items[1:3][1]
print len(items[4:4])
print append(items[0:0], 9)[0]
print len([][0:0])
print to_hex(blobs[1:2][0])
print items[1]
print is_error(reverse(items))
print is_error(negative(items))
print is_error(past_end(items))
print message(reverse(items))
print message(negative(items))
print message(past_end(items))
"#,
    );
    let expected = b"20\n30\n0\n9\n0\nff\n20\ntrue\ntrue\ntrue\nslice out of range\nslice start must not be negative\nslice out of range\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn text_index_and_slices_use_unicode_characters_across_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "text-slices.gak",
        r#"from std.result import is_error, message
fn reverse(text: str) -> Result<str> = text[3:2]
fn negative_start(text: str) -> Result<str> = text[-1:1]
fn negative_end(text: str) -> Result<str> = text[0:-1]
fn past_end(text: str) -> Result<str> = text[0:5]
fn index_negative(text: str) -> Result<str> = text[-1]
fn index_past_end(text: str) -> Result<str> = text[4]
let text = "Aλ😀Z"
print text[0]
print text[1]
print text[2]
print text[0:1]
print text[1:3]
print text[1:4][1:2]
print text[4:4] == ""
print len(text[1:3])
print "A\0B"[1:2] == "\0"
print "A\0B"[1] == "\0"
print is_error(reverse(text))
print is_error(negative_start(text))
print is_error(negative_end(text))
print is_error(past_end(text))
print is_error(index_negative(text))
print is_error(index_past_end(text))
print message(reverse(text))
print message(negative_start(text))
print message(negative_end(text))
print message(past_end(text))
print message(index_negative(text))
print message(index_past_end(text))
"#,
    );
    let expected = "A\nλ\n😀\nA\nλ😀\n😀\ntrue\n2\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nslice out of range\nslice start must not be negative\nslice end must not be negative\nslice out of range\ntext index out of range\ntext index out of range\n".as_bytes();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn open_slices_evaluate_once_and_match_all_execution_modes() {
    let s = Sandbox::new();
    let script = s.write(
        "open-slices.gaks",
        r#"from std.binary import snapshot
from std.bytes import to_hex
from std.result import is_error, message
var calls = 0
fn produce() -> bytes {
    calls = calls + 1
    return hex"00 7f 80 ff"
}
fn bytes_bad(data: bytes) -> Result<bytes> = data[5:]
fn source_bad(data: Source) -> Result<Source> = data[:5]
fn list_bad(data: List<i64>) -> Result<List<i64>> = data[5:]
fn text_bad(data: str) -> Result<str> = data[:5]
fn negative_start(data: bytes) -> Result<bytes> = data[-1:]
fn negative_end(data: str) -> Result<str> = data[:-1]
let data = hex"00 7f 80 ff"
let source = snapshot(data)
let items: List<i64> = [10, 20, 30, 40]
let text = "Aλ😀Z"
print to_hex(data[:2])
print to_hex(data[2:])
print to_hex(data[:])
print source[:2][1]
print len(source[2:])
print len(source[:])
print items[:2][1]
print items[2:][0]
print len(items[:])
print text[:2]
print text[2:]
print text[:]
print text[4:] == ""
print len([][:])
print len(produce()[:])
print calls
print is_error(bytes_bad(data))
print is_error(source_bad(source))
print is_error(list_bad(items))
print is_error(text_bad(text))
print is_error(negative_start(data))
print is_error(negative_end(text))
print message(bytes_bad(data))
print message(negative_start(data))
print message(negative_end(text))
"#,
    );
    let expected = "007f\n80ff\n007f80ff\n127\n2\n4\n20\n30\n4\nAλ\n😀Z\nAλ😀Z\ntrue\n0\n4\n1\ntrue\ntrue\ntrue\ntrue\ntrue\ntrue\nslice out of range\nslice start must not be negative\nslice end must not be negative\n".as_bytes();
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn native_iter_range_is_a_first_class_offsets_value() {
    let s = Sandbox::new();
    let script = s.write(
        "range-values.gaks",
        r#"from std.iter import range
from std.result import is_error, message
var calls = 0
fn lower() -> i64 {
    calls = calls + 1
    return 2
}

fn upper() -> i64 {
    calls = calls + 1
    return 5
}
fn bad_start() -> Result<Offsets> = range(-1, 2)
fn bad_end() -> Result<Offsets> = range(-1)
fn too_many() -> Result<Offsets> = range(0, 100001)
let values: Offsets = range(lower(), upper())
var total = 0
let high = range(9223372036854775806, 9223372036854775807)
for value in values {
    total = total + value
}
print len(values)
print total
print calls
print len(range(5, 2))
print len(range(100000))
for value in high {
    print value
}
print is_error(bad_start())
print is_error(bad_end())
print is_error(too_many())
print message(bad_start())
print message(bad_end())
print message(too_many())
"#,
    );
    let expected = b"3\n9\n2\n0\n100000\n9223372036854775806\ntrue\ntrue\ntrue\nrange start must not be negative\nrange end must not be negative\nrange exceeds 100000 items\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn iter_range_step_matches_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "range-step.gaks",
        r#"from std.iter import range
from std.result import is_error, message
var calls = 0
fn stride() -> i64 {
    calls = calls + 1
    return 3
}
fn zero() -> Result<Offsets> = range(0, 10, 0)
fn too_many() -> Result<Offsets> = range(0, 200001, 2)
fn too_many_reverse() -> Result<Offsets> = range(200001, 0, -2)
let values: Offsets = range(1, 11, stride())
let reverse: Offsets = range(10, 1, -3)
var total = 0
var reverse_total = 0
print len(values)
print values[0]
print values[3]
print calls
for index in range(0, 10, 3) {
    total = total + index
}
print total
print len(range(9, 2, 5))
print len(range(0, 9223372036854775807, 9223372036854775807))
for index in reverse {
    reverse_total = reverse_total + index
}
print len(reverse)
print reverse[2]
print reverse_total
print len(range(0, 10, -1))
print len(range(10, 0, -9223372036854775807 - 1))
print is_error(zero())
print is_error(too_many())
print is_error(too_many_reverse())
print message(zero())
print message(too_many_reverse())
"#,
    );
    let expected = b"4\n1\n10\n1\n18\n0\n1\n3\n4\n21\n0\n1\ntrue\ntrue\ntrue\nrange step must not be zero\nrange exceeds 100000 items\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(output.status.success(), "{engine}: {}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(output.stdout, expected, "{engine}");
    }
    let built = Command::new(galeikan).arg("build").arg(&script).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let bundle = Command::new(galeikan)
        .arg("exec")
        .arg(script.with_extension("gakb"))
        .output()
        .unwrap();
    assert!(bundle.status.success(), "{}", String::from_utf8_lossy(&bundle.stderr));
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(native.status.success(), "{}", String::from_utf8_lossy(&native.stderr));
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn offsets_indexing_matches_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "offset-index.gaks",
        r#"from std.iter import range
from std.binary import snapshot, hunt
from std.result import is_error, message
fn negative(values: Offsets) -> Result<i64> = values[-1]
fn past(values: Offsets) -> Result<i64> = values[len(values)]
fn past_slice(values: Offsets) -> Result<Offsets> = values[1:len(values) + 1]
let values: Offsets = range(2, 5)
let hits = hunt(snapshot(hex"41 42 41 42"), hex"41 42")
print values[0]
print values[2]
print hits[1]
print values[1:][0]
print hits[:1][0]
print len(values[:])
print len(values[3:3])
print is_error(negative(values))
print is_error(past(values))
print is_error(past(range(0)))
print is_error(past_slice(values))
print message(negative(values))
print message(past(values))
print message(past_slice(values))
"#,
    );
    let expected =
        b"2\n4\n2\n3\n0\n3\n0\ntrue\ntrue\ntrue\ntrue\noffset index out of range\noffset index out of range\nslice out of range\n";
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(output.stdout, expected, "{engine}");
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(bundle.stdout, expected);
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, expected);
    }
}

#[test]
fn assertions_match_all_engines() {
    let s = Sandbox::new();
    let script = s.write(
        "assertions.gaks",
        "from std.result import is_error, message\nfn passing() -> bool = assert(2 + 2 == 4)\nfn failing() -> Result<bool> = assert(false)\nfn custom() -> Result<bool> = assert(false, \"invalid marker\")\nprint passing()\nprint assert(true, \"unused\")\nprint is_error(failing())\nprint message(failing())\nprint is_error(custom())\nprint message(custom())\n",
    );
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let mut outputs = Vec::new();
    for engine in ["ast", "vm"] {
        let output = Command::new(galeikan)
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{engine}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        outputs.push(output.stdout);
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
        .output()
        .unwrap();
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    assert_eq!(outputs[0], outputs[1]);
    assert_eq!(outputs[0], bundle.stdout);
    assert!(outputs[0].starts_with(b"true\ntrue\ntrue\n"));
    assert!(String::from_utf8_lossy(&outputs[0]).contains("assertion failed\ntrue\n"));
    assert!(outputs[0].ends_with(b"invalid marker\n"));
    if gcc_available() {
        let compiled = s.compile(&script);
        assert!(
            compiled.status.success(),
            "{}",
            String::from_utf8_lossy(&compiled.stderr)
        );
        let executable = PathBuf::from(String::from_utf8(compiled.stdout).unwrap().trim());
        let native = Command::new(executable).output().unwrap();
        assert!(
            native.status.success(),
            "{}",
            String::from_utf8_lossy(&native.stderr)
        );
        assert_eq!(native.stdout, outputs[0]);
    }

    let wrong_type = s.write("assert-type.gak", "print assert(1)\n");
    let checked = Command::new(galeikan)
        .arg("check")
        .arg(wrong_type)
        .output()
        .unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("assert expects bool"));
    let wrong_message = s.write("assert-message-type.gak", "print assert(true, 1)\n");
    let checked = Command::new(galeikan)
        .arg("check")
        .arg(wrong_message)
        .output()
        .unwrap();
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("assert message must be str"));
}

#[test]
fn native_glibc_chunk_walk_matches_ast_and_vm() {
    if !gcc_available() {
        return;
    }
    let s = Sandbox::new();
    let mut data = vec![0_u8; 112];
    for (offset, size) in [(0, 0x21_u64), (32, 0x31), (80, 0x21)] {
        data[offset + 8..offset + 16].copy_from_slice(&size.to_le_bytes());
    }
    let encode = |bytes: &[u8]| {
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let mut bad = data.clone();
    bad[40..48].copy_from_slice(&0x29_u64.to_le_bytes());
    let mut data32 = vec![0_u8; 48];
    data32[4..8].copy_from_slice(&0x11_u32.to_le_bytes());
    data32[20..24].copy_from_slice(&0x21_u32.to_le_bytes());
    let mut bad32 = data32.clone();
    bad32[20..24].copy_from_slice(&0x31_u32.to_le_bytes());
    let source = format!("import std.binary\nimport std.result\nfn walk(source: Source) -> Result<Offsets> = binary.glibc_chunk_offsets(source, 0, 4096)\nfn walk32(source: Source) -> Result<Offsets> = binary.glibc_chunk_offsets(source, 0, 4096, 32)\nfn invalid_bits(source: Source) -> Result<Offsets> = binary.glibc_chunk_offsets(source, 0, 4096, 16)\nlet valid = binary.snapshot(binary.from_hex(\"{}\"))\nlet invalid = binary.snapshot(binary.from_hex(\"{}\"))\nlet small = binary.snapshot(binary.from_hex(\"{}\"))\nlet invalid_small = binary.snapshot(binary.from_hex(\"{}\"))\nprint binary.glibc_chunk_offsets(valid, 0, 4096)\nprint binary.glibc_chunk_offsets(valid, 32, 2)\nprint binary.glibc_chunk_offsets(binary.view(valid, 32, 80), 0, 4096)\nprint binary.glibc_chunk_offsets(valid, 112, 4096)\nprint result.message(walk(invalid))\nprint binary.glibc_chunk_offsets(small, 0, 4096, 32)\nprint binary.glibc_chunk_offsets(binary.view(small, 16, 32), 0, 4096, 32)\nprint result.message(walk32(invalid_small))\nprint result.message(invalid_bits(small))\n", encode(&data), encode(&bad), encode(&data32), encode(&bad32));
    let script = s.write("glibc-walk.gak", &source);
    let built = s.compile(&script);
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let executable = PathBuf::from(String::from_utf8(built.stdout).unwrap().trim());
    let run = |engine: &str| {
        Command::new(env!("CARGO_BIN_EXE_galeikan"))
            .arg("run")
            .arg(&script)
            .args(["--engine", engine])
            .output()
            .unwrap()
    };
    let ast = run("ast");
    let vm = run("vm");
    let native = Command::new(&executable).output().unwrap();
    assert!(
        ast.status.success(),
        "{}",
        String::from_utf8_lossy(&ast.stderr)
    );
    assert!(
        vm.status.success(),
        "{}",
        String::from_utf8_lossy(&vm.stderr)
    );
    assert!(
        native.status.success(),
        "{}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert_eq!(ast.stdout, vm.stdout);
    assert_eq!(ast.stdout, native.stdout);
    assert_eq!(
        ast.stdout,
        b"[0, 32, 80]\n[32, 80]\n[0, 48]\n[]\ninvalid glibc chunk size\n[0, 16]\n[0]\nglibc chunk is truncated\nglibc chunk bitness must be 32 or 64\n"
    );
}
