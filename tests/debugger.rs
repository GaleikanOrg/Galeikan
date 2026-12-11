use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn debug_cli_single_steps_a_child_and_enforces_limit() {
    let galeikan = env!("CARGO_BIN_EXE_galeikan");
    let traced = Command::new(galeikan)
        .args(["debug", "/bin/true", "--max-steps", "4"])
        .output()
        .unwrap();
    assert!(
        traced.status.success(),
        "{}",
        String::from_utf8_lossy(&traced.stderr)
    );
    let output = String::from_utf8(traced.stdout).unwrap();
    let pid: i32 = output
        .lines()
        .next()
        .unwrap()
        .strip_prefix("Target PID: ")
        .unwrap()
        .parse()
        .unwrap();
    assert!(output.contains("STEP  RIP"), "{output}");
    assert_eq!(output.lines().count(), 7, "{output}");
    assert!(
        output.ends_with("step limit reached; target terminated\n"),
        "{output}"
    );
    // The bounded trace must reap its child before returning to the caller.
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );

    let invalid = Command::new(galeikan)
        .args(["debug", "/bin/true", "--max-steps", "0"])
        .output()
        .unwrap();
    assert!(!invalid.status.success());
    assert!(String::from_utf8_lossy(&invalid.stderr)
        .contains("debug step limit must be between 1 and 10000"));

    let invalid_memory = Command::new(galeikan)
        .args(["debug", "/bin/true", "--memory", "0x1000:257"])
        .output()
        .unwrap();
    assert!(!invalid_memory.status.success());
    assert!(String::from_utf8_lossy(&invalid_memory.stderr)
        .contains("debug memory range must have 1 to 256 bytes"));

    let conflicting_start = Command::new(galeikan)
        .args(["debug", "/bin/true", "--at-entry", "--break-at", "0x401000"])
        .output()
        .unwrap();
    assert!(!conflicting_start.status.success());
    assert!(String::from_utf8_lossy(&conflicting_start.stderr)
        .contains("--at-entry and --break-at cannot be combined"));

    let at_entry = Command::new(galeikan)
        .args(["debug", "/bin/true", "--at-entry", "--max-steps", "4"])
        .output()
        .unwrap();
    assert!(
        at_entry.status.success(),
        "{}",
        String::from_utf8_lossy(&at_entry.stderr)
    );
    let output = String::from_utf8(at_entry.stdout).unwrap();
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines.len(), 8, "{output}");
    let entry = lines[1].strip_prefix("Entry RIP: ").unwrap();
    let first_ip = lines[3].split_whitespace().nth(1).unwrap();
    assert_eq!(first_ip, entry, "{output}");
    assert!(!lines[3].contains("int3"), "{output}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn debug_cli_reports_natural_target_exit() {
    if Command::new("cc").arg("--version").output().is_err()
        || Command::new("nm").arg("--version").output().is_err()
    {
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "galeikan-debug-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("exit.s");
    let executable = dir.join("exit");
    std::fs::write(
        &source,
        ".global _start\n_start:\n    movb $0x41, probe(%rip)\n    movb $0x42, probe+1(%rip)\n.global trace_here\ntrace_here:\n    mov $60, %rax\n    xor %rdi, %rdi\n    syscall\n.bss\n.global probe\nprobe: .zero 4\n",
    )
    .unwrap();
    let built = Command::new("cc")
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(&executable)
        .arg(&source)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let symbols = Command::new("nm").arg(&executable).output().unwrap();
    assert!(symbols.status.success());
    let symbol_text = String::from_utf8(symbols.stdout).unwrap();
    let probe = symbol_text
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            let kind = fields.next()?;
            let name = fields.next()?;
            (kind == "B" && name == "probe").then(|| u64::from_str_radix(address, 16).unwrap())
        })
        .unwrap();
    let breakpoint = symbol_text
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            let kind = fields.next()?;
            let name = fields.next()?;
            (kind == "T" && name == "trace_here")
                .then(|| u64::from_str_radix(address, 16).unwrap())
        })
        .unwrap();
    let traced = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("debug")
        .arg(&executable)
        .args(["--max-steps", "16"])
        .output()
        .unwrap();
    let at_entry = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("debug")
        .arg(&executable)
        .args(["--at-entry", "--registers", "--memory"])
        .arg(format!("0x{probe:x}:4"))
        .args(["--max-steps", "16"])
        .output()
        .unwrap();
    let at_breakpoint = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("debug")
        .arg(&executable)
        .arg("--break-at")
        .arg(format!("0x{breakpoint:x}"))
        .args(["--memory", &format!("0x{probe:x}:4"), "--max-steps", "16"])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&executable);
    let _ = std::fs::remove_file(&source);
    let _ = std::fs::remove_dir(&dir);
    assert!(
        traced.status.success(),
        "{}",
        String::from_utf8_lossy(&traced.stderr)
    );
    let output = String::from_utf8(traced.stdout).unwrap();
    assert!(
        output.ends_with("target exited with status 0\n"),
        "{output}"
    );
    assert!(output.contains("syscall"), "{output}");
    assert!(
        at_entry.status.success(),
        "{}",
        String::from_utf8_lossy(&at_entry.stderr)
    );
    let at_entry_output = String::from_utf8(at_entry.stdout).unwrap();
    assert!(at_entry_output.contains("Entry RIP: "), "{at_entry_output}");
    assert!(
        at_entry_output.contains("RAX=000000000000003c"),
        "{at_entry_output}"
    );
    assert!(at_entry_output.contains("RFLAGS="), "{at_entry_output}");
    assert!(
        at_entry_output.contains(&format!("MEM[{probe:016x}]: 00000000")),
        "{at_entry_output}"
    );
    assert!(
        at_entry_output.contains(&format!("MEM[{probe:016x}]: 41000000")),
        "{at_entry_output}"
    );
    assert!(
        at_entry_output.contains(&format!("MEM[{probe:016x}]: 41420000")),
        "{at_entry_output}"
    );
    assert!(
        at_entry_output.ends_with("target exited with status 0\n"),
        "{at_entry_output}"
    );
    assert!(at_breakpoint.status.success(), "{}", String::from_utf8_lossy(&at_breakpoint.stderr));
    let breakpoint_output = String::from_utf8(at_breakpoint.stdout).unwrap();
    assert!(breakpoint_output.contains(&format!("Breakpoint RIP: {breakpoint:016x}")), "{breakpoint_output}");
    let first_step = breakpoint_output.lines().nth(3).unwrap();
    assert!(first_step.contains(&format!("{breakpoint:016x}")), "{breakpoint_output}");
    assert!(!first_step.contains("int3"), "{breakpoint_output}");
    assert!(breakpoint_output.contains(&format!("MEM[{probe:016x}]: 41420000")), "{breakpoint_output}");
    assert!(breakpoint_output.ends_with("target exited with status 0\n"), "{breakpoint_output}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn debug_cli_keeps_trace_when_target_hits_a_signal() {
    if Command::new("cc").arg("--version").output().is_err() {
        return;
    }
    let dir = std::env::temp_dir().join(format!(
        "galeikan-debug-signal-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&dir).unwrap();
    let source = dir.join("signal.s");
    let executable = dir.join("signal");
    std::fs::write(&source, ".global _start\n_start:\n    ud2\n").unwrap();
    let built = Command::new("cc")
        .args(["-nostdlib", "-static", "-no-pie", "-o"])
        .arg(&executable)
        .arg(&source)
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let traced = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .arg("debug")
        .arg(&executable)
        .args(["--at-entry", "--max-steps", "4"])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&executable);
    let _ = std::fs::remove_file(&source);
    let _ = std::fs::remove_dir(&dir);
    assert!(traced.status.success(), "{}", String::from_utf8_lossy(&traced.stderr));
    let output = String::from_utf8(traced.stdout).unwrap();
    assert!(output.contains("ud2"), "{output}");
    assert!(output.ends_with("target stopped by signal 4; target terminated\n"), "{output}");
    let pid: i32 = output.lines().next().unwrap().strip_prefix("Target PID: ").unwrap().parse().unwrap();
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
#[test]
fn debug_cli_reports_unsupported_platform() {
    let output = Command::new(env!("CARGO_BIN_EXE_galeikan"))
        .args(["debug", "sample", "--max-steps", "4"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("live single-step debugging is available only on Linux x86-64"));
}
