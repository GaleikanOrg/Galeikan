use std::path::Path;

pub struct TraceStep {
    pub index: usize,
    pub ip: u64,
    pub sp: u64,
    pub bytes: Vec<u8>,
    pub instruction: String,
    pub registers: Option<TraceRegisters>,
    pub memory: Option<Result<Vec<u8>, String>>,
}

pub struct TraceRegisters {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rflags: u64,
}

pub struct TraceReport {
    pub target_pid: u32,
    pub start_ip: Option<u64>,
    pub start_is_entry: bool,
    pub memory_address: Option<u64>,
    pub steps: Vec<TraceStep>,
    pub stop_reason: String,
}

pub fn trace(
    path: &Path,
    args: &[String],
    max_steps: usize,
    at_entry: bool,
    break_at: Option<u64>,
    show_registers: bool,
    memory: Option<(u64, usize)>,
) -> Result<TraceReport, String> {
    if !(1..=10_000).contains(&max_steps) {
        return Err("debug step limit must be between 1 and 10000".into());
    }
    if at_entry && break_at.is_some() {
        return Err("--at-entry and --break-at cannot be combined".into());
    }
    if break_at == Some(u64::MAX) {
        return Err("debug breakpoint address is out of range".into());
    }
    if let Some((address, length)) = memory {
        if !(1..=256).contains(&length) || address.checked_add(length as u64).is_none() {
            return Err("debug memory range must have 1 to 256 bytes and a valid address".into());
        }
    }
    trace_platform(path, args, max_steps, at_entry, break_at, show_registers, memory)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn trace_platform(
    path: &Path,
    args: &[String],
    max_steps: usize,
    at_entry: bool,
    break_at: Option<u64>,
    show_registers: bool,
    memory: Option<(u64, usize)>,
) -> Result<TraceReport, String> {
    use std::io::{self, Read};
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    struct Tracee {
        child: Child,
        reaped: bool,
    }

    impl Drop for Tracee {
        fn drop(&mut self) {
            if !self.reaped {
                let _ = self.child.kill();
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if self.child.try_wait().ok().flatten().is_some() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    fn event(pid: libc::pid_t) -> Result<i32, String> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut status = 0;
            // SAFETY: status is writable and pid names the child tracee.
            let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
            if result == pid {
                return Ok(status);
            }
            if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("cannot wait for debug target: {error}"));
            }
            if Instant::now() >= deadline {
                return Err("debug target did not stop within 5 seconds".into());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn registers(pid: libc::pid_t) -> Result<libc::user_regs_struct, String> {
        // SAFETY: zero is a valid initial state for GETREGS to fill.
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        // SAFETY: the tracee is ptrace-stopped and regs is writable.
        if unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) } == -1 {
            return Err(format!(
                "cannot read debug registers: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(regs)
    }

    fn entry_address(pid: libc::pid_t) -> Result<u64, String> {
        let path = format!("/proc/{pid}/auxv");
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|error| format!("cannot read target auxiliary vector: {error}"))?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cannot read target auxiliary vector: {error}"))?;
        if bytes.len() > 4096 || bytes.len() % 16 != 0 {
            return Err("invalid target auxiliary vector".into());
        }
        for pair in bytes.chunks_exact(16) {
            let kind = u64::from_ne_bytes(pair[..8].try_into().unwrap());
            let value = u64::from_ne_bytes(pair[8..].try_into().unwrap());
            if kind == libc::AT_ENTRY as u64 && value != 0 {
                return Ok(value);
            }
            if kind == 0 {
                break;
            }
        }
        Err("target auxiliary vector has no executable entry".into())
    }

    let mut command = Command::new(path);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: pre_exec only makes the async-signal-safe ptrace system call.
    unsafe {
        command.pre_exec(|| {
            if libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command
        .spawn()
        .map_err(|error| format!("cannot start debug target: {error}"))?;
    let mut target = Tracee {
        child,
        reaped: false,
    };
    let pid = target.child.id() as libc::pid_t;
    let first = event(pid)?;
    if !libc::WIFSTOPPED(first) || libc::WSTOPSIG(first) != libc::SIGTRAP {
        return Err("debug target did not stop after exec".into());
    }
    // SAFETY: the tracee is stopped after exec. Exit-kill prevents an orphan
    // target if the debugger itself terminates unexpectedly.
    if unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            0,
            libc::PTRACE_O_EXITKILL as usize,
        )
    } == -1
    {
        return Err(format!(
            "cannot configure debug target: {}",
            io::Error::last_os_error()
        ));
    }

    let start_ip = if at_entry || break_at.is_some() {
        let start = if at_entry { entry_address(pid)? } else { break_at.unwrap() };
        if registers(pid)?.rip != start {
            let word_address = start & !7;
            let shift = ((start - word_address) * 8) as u32;
            // SAFETY: errno is thread-local; PEEKTEXT may legitimately return -1.
            unsafe { *libc::__errno_location() = 0 };
            // SAFETY: the tracee is stopped; the kernel checks its address.
            let original =
                unsafe { libc::ptrace(libc::PTRACE_PEEKTEXT, pid, word_address as usize, 0) };
            let read_error = io::Error::last_os_error();
            if original == -1 && read_error.raw_os_error().unwrap_or(0) != 0 {
                return Err(format!("cannot read debug breakpoint instruction: {read_error}"));
            }
            let patched = ((original as u64 & !(0xff_u64 << shift)) | (0xcc_u64 << shift)) as usize;
            // SAFETY: the tracee is stopped; replace one byte with INT3.
            if unsafe { libc::ptrace(libc::PTRACE_POKETEXT, pid, word_address as usize, patched) }
                == -1
            {
                return Err(format!(
                    "cannot set debug breakpoint: {}",
                    io::Error::last_os_error()
                ));
            }
            // SAFETY: the tracee is stopped and resumes until the breakpoint.
            if unsafe { libc::ptrace(libc::PTRACE_CONT, pid, 0, 0) } == -1 {
                return Err(format!(
                    "cannot continue to debug breakpoint: {}",
                    io::Error::last_os_error()
                ));
            }
            let status = event(pid)?;
            if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
                target.reaped = true;
                return Ok(TraceReport {
                    target_pid: pid as u32,
                    start_ip: Some(start),
                    start_is_entry: at_entry,
                    memory_address: memory.map(|(address, _)| address),
                    steps: Vec::new(),
                    stop_reason: if libc::WIFEXITED(status) {
                        format!(
                            "target exited with status {} before debug breakpoint",
                            libc::WEXITSTATUS(status)
                        )
                    } else {
                        format!(
                            "target terminated by signal {} before debug breakpoint",
                            libc::WTERMSIG(status)
                        )
                    },
                });
            }
            if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
                return Err(format!(
                    "debug target stopped by signal {} before debug breakpoint",
                    libc::WSTOPSIG(status)
                ));
            }
            let mut regs = registers(pid)?;
            if regs.rip != start.checked_add(1).ok_or("invalid debug breakpoint address")? {
                return Err("debug target stopped before reaching debug breakpoint".into());
            }
            // SAFETY: the tracee is stopped; restore original instruction bytes.
            if unsafe {
                libc::ptrace(
                    libc::PTRACE_POKETEXT,
                    pid,
                    word_address as usize,
                    original as usize,
                )
            } == -1
            {
                return Err(format!(
                    "cannot restore debug breakpoint instruction: {}",
                    io::Error::last_os_error()
                ));
            }
            regs.rip = start;
            // SAFETY: the tracee is stopped; rewind RIP past the temporary INT3.
            if unsafe { libc::ptrace(libc::PTRACE_SETREGS, pid, 0, &regs) } == -1 {
                return Err(format!(
                    "cannot restore debug breakpoint registers: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        Some(start)
    } else {
        None
    };

    let mut steps = Vec::with_capacity(max_steps.min(256));
    for index in 0..max_steps {
        let regs = registers(pid)?;
        let bytes = (1..=15)
            .rev()
            .find_map(|length| crate::process::snapshot(pid as u32, regs.rip as usize, length).ok())
            .unwrap_or_default();
        let decoded = crate::asm::decode(&bytes, 0, regs.rip, 64).ok();
        let (bytes, instruction) = match decoded {
            Some(decoded) => (bytes[..decoded.size].to_vec(), decoded.text),
            None => (bytes, "<unreadable instruction>".to_owned()),
        };
        steps.push(TraceStep {
            index,
            ip: regs.rip,
            sp: regs.rsp,
            bytes,
            instruction,
            registers: show_registers.then_some(TraceRegisters {
                rax: regs.rax,
                rbx: regs.rbx,
                rcx: regs.rcx,
                rdx: regs.rdx,
                rsi: regs.rsi,
                rdi: regs.rdi,
                rbp: regs.rbp,
                r8: regs.r8,
                r9: regs.r9,
                r10: regs.r10,
                r11: regs.r11,
                r12: regs.r12,
                r13: regs.r13,
                r14: regs.r14,
                r15: regs.r15,
                rflags: regs.eflags,
            }),
            memory: memory.map(|(address, length)| {
                crate::process::snapshot(pid as u32, address as usize, length)
            }),
        });

        // SAFETY: target is ptrace-stopped; single-step resumes exactly one thread.
        if unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, pid, 0, 0) } == -1 {
            return Err(format!(
                "cannot single-step debug target: {}",
                io::Error::last_os_error()
            ));
        }
        let status = event(pid)?;
        if libc::WIFEXITED(status) {
            target.reaped = true;
            return Ok(TraceReport {
                target_pid: pid as u32,
                start_ip,
                start_is_entry: at_entry,
                memory_address: memory.map(|(address, _)| address),
                steps,
                stop_reason: format!("target exited with status {}", libc::WEXITSTATUS(status)),
            });
        }
        if libc::WIFSIGNALED(status) {
            target.reaped = true;
            return Ok(TraceReport {
                target_pid: pid as u32,
                start_ip,
                start_is_entry: at_entry,
                memory_address: memory.map(|(address, _)| address),
                steps,
                stop_reason: format!("target terminated by signal {}", libc::WTERMSIG(status)),
            });
        }
        if !libc::WIFSTOPPED(status) {
            return Err("debug target returned an unexpected wait status".into());
        }
        if libc::WSTOPSIG(status) != libc::SIGTRAP {
            return Ok(TraceReport {
                target_pid: pid as u32,
                start_ip,
                start_is_entry: at_entry,
                memory_address: memory.map(|(address, _)| address),
                steps,
                stop_reason: format!(
                    "target stopped by signal {}; target terminated",
                    libc::WSTOPSIG(status)
                ),
            });
        }
    }
    Ok(TraceReport {
        target_pid: pid as u32,
        start_ip,
        start_is_entry: at_entry,
        memory_address: memory.map(|(address, _)| address),
        steps,
        stop_reason: "step limit reached; target terminated".into(),
    })
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn trace_platform(
    _path: &Path,
    _args: &[String],
    _max_steps: usize,
    _at_entry: bool,
    _break_at: Option<u64>,
    _show_registers: bool,
    _memory: Option<(u64, usize)>,
) -> Result<TraceReport, String> {
    Err("live single-step debugging is available only on Linux x86-64".into())
}
