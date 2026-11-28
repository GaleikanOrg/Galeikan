use std::path::Path;

pub struct TraceStep {
    pub index: usize,
    pub ip: u64,
    pub sp: u64,
    pub bytes: Vec<u8>,
    pub instruction: String,
}

pub struct TraceReport {
    pub target_pid: u32,
    pub steps: Vec<TraceStep>,
    pub stop_reason: String,
}

pub fn trace(path: &Path, args: &[String], max_steps: usize) -> Result<TraceReport, String> {
    if !(1..=10_000).contains(&max_steps) {
        return Err("debug step limit must be between 1 and 10000".into());
    }
    trace_platform(path, args, max_steps)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn trace_platform(path: &Path, args: &[String], max_steps: usize) -> Result<TraceReport, String> {
    use std::io;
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

    let mut steps = Vec::with_capacity(max_steps.min(256));
    for index in 0..max_steps {
        // SAFETY: zero is a valid initial state for GETREGS to fill.
        let mut regs: libc::user_regs_struct = unsafe { std::mem::zeroed() };
        // SAFETY: target is ptrace-stopped and regs is writable for the call.
        let read = unsafe { libc::ptrace(libc::PTRACE_GETREGS, pid, 0, &mut regs) };
        if read == -1 {
            return Err(format!(
                "cannot read debug registers: {}",
                io::Error::last_os_error()
            ));
        }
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
                steps,
                stop_reason: format!("target exited with status {}", libc::WEXITSTATUS(status)),
            });
        }
        if libc::WIFSIGNALED(status) {
            target.reaped = true;
            return Ok(TraceReport {
                target_pid: pid as u32,
                steps,
                stop_reason: format!("target terminated by signal {}", libc::WTERMSIG(status)),
            });
        }
        if !libc::WIFSTOPPED(status) || libc::WSTOPSIG(status) != libc::SIGTRAP {
            return Err(format!(
                "debug target stopped by signal {}",
                libc::WSTOPSIG(status)
            ));
        }
    }
    Ok(TraceReport {
        target_pid: pid as u32,
        steps,
        stop_reason: "step limit reached; target terminated".into(),
    })
}

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn trace_platform(
    _path: &Path,
    _args: &[String],
    _max_steps: usize,
) -> Result<TraceReport, String> {
    Err("live single-step debugging is available only on Linux x86-64".into())
}
