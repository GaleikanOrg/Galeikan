mod asm;
mod bytecode;
mod bytes;
mod clr_signature;
mod case;
mod debugger;
mod file_access;
mod formats;
mod native;
mod net;
mod process;
mod project;
mod python_bridge;
mod runtime;
mod syntax;

use std::env;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;

fn usage() -> &'static str {
    concat!(
        "Galeikan ", env!("CARGO_PKG_VERSION"), "\n",
        "A hybrid language for security research. .gak and .gaks use the same syntax.\n",
        "\n",
        "Usage\n",
        "  galeikan <command> <source-or-file> [options] [-- script-args...]\n",
        "\n",
        "Run code\n",
        "  run <source>          Interpret a .gak or .gaks file\n",
        "  build <source>        Create a portable .gakb bytecode bundle\n",
        "  exec <bundle>         Run a .gakb bundle\n",
        "  compile <source>      Build a native executable (--emit-asm for assembly)\n",
        "\n",
        "Inspect and integrate\n",
        "  check <source>        Validate source (--native for native compatibility)\n",
        "  inspect <bundle>      Show bundle information\n",
        "  lock <project-dir>    Lock local project dependencies\n",
        "  call <file> <name>    Call a function with one JSON request on stdin\n",
        "  serve <file>          Exchange JSON-line function calls on stdin/stdout\n",
        "  verify-case <file>   Verify a saved research case\n",
        "  debug <executable>    Single-step a Linux x86-64 target (--at-entry, --break-at ADDRESS, --registers, --memory ADDRESS:LENGTH)\n",
        "\n",
        "Run options\n",
        "  --engine ast|vm               Select interpreter (default: ast for source)\n",
        "  --case <output.json>         Save a research case\n",
        "  --allow-read <dir>           Allow reads from a directory\n",
        "  --allow-write <dir>          Allow writes to a directory\n",
        "  --allow-connect <host:port>  Allow a network destination\n",
        "  --allow-process <pid|self>   Allow process inspection\n",
        "  --allow-python <exe>         Enable Python interoperability\n",
        "  --allow-syscall              Allow Linux x86-64 syscalls\n",
        "  Permissions can be repeated where applicable.\n",
        "\n",
        "Examples\n",
        "  galeikan run examples/inspect_script.gaks --allow-read ./samples -- sample.bin\n",
        "  galeikan check examples/inspect_script.gaks --native\n",
        "  galeikan debug ./sample --at-entry --max-steps 64 -- arg1\n",
        "\n",
        "Use galeikan --version for the installed version."
    )
}

fn print_cli_info(value: &str) {
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    if let Err(error) = writeln!(output, "{value}") {
        if error.kind() != std::io::ErrorKind::BrokenPipe {
            eprintln!("cannot write CLI output: {error}");
            std::process::exit(1);
        }
    }
}

fn serve(mut session: runtime::CallSession) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = BufReader::new(stdin.lock());
    let mut output = stdout.lock();
    output
        .write_all(b"{\"version\":1,\"ready\":true}\n")
        .and_then(|_| output.flush())
        .map_err(|e| format!("cannot write serve ready message: {e}"))?;
    loop {
        let mut request = Vec::new();
        let count = (&mut input)
            .take((runtime::MAX_CALL_MESSAGE + 2) as u64)
            .read_until(b'\n', &mut request)
            .map_err(|e| format!("cannot read serve request: {e}"))?;
        if count == 0 {
            return Ok(());
        }
        if request.len() > runtime::MAX_CALL_MESSAGE || !request.ends_with(b"\n") {
            return Err("serve request exceeds 1 MiB or has no newline".into());
        }
        let response = session.serve_request(&request);
        output
            .write_all(response.as_bytes())
            .and_then(|_| output.write_all(b"\n"))
            .and_then(|_| output.flush())
            .map_err(|e| format!("cannot write serve response: {e}"))?;
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_cli_info(usage());
        return;
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        print_cli_info(usage());
        return;
    }
    if args.len() == 1 && matches!(args[0].as_str(), "--version" | "-V") {
        print_cli_info(concat!("Galeikan ", env!("CARGO_PKG_VERSION")));
        return;
    }
    if args.first().is_some_and(|arg| arg == "debug") {
        if args.len() < 2 {
            eprintln!("debug needs an executable path");
            std::process::exit(2);
        }
        let mut max_steps = 256;
        let mut at_entry = false;
        let mut break_at = None;
        let mut show_registers = false;
        let mut memory = None;
        let mut target_args = Vec::new();
        let mut index = 2;
        while index < args.len() {
            if args[index] == "--" {
                target_args.extend_from_slice(&args[index + 1..]);
                break;
            }
            if args[index] == "--at-entry" && !at_entry {
                at_entry = true;
                index += 1;
                continue;
            }
            if args[index] == "--break-at" && break_at.is_none() && index + 1 < args.len() {
                let address = if let Some(hex) = args[index + 1].strip_prefix("0x") {
                    u64::from_str_radix(hex, 16)
                } else {
                    args[index + 1].parse::<u64>()
                };
                let Ok(address) = address else {
                    eprintln!("debug breakpoint must be a decimal or 0x-prefixed address");
                    std::process::exit(2);
                };
                break_at = Some(address);
                index += 2;
                continue;
            }
            if args[index] == "--registers" && !show_registers {
                show_registers = true;
                index += 1;
                continue;
            }
            if args[index] == "--memory" && memory.is_none() && index + 1 < args.len() {
                let Some((address_text, length_text)) = args[index + 1].split_once(':') else {
                    eprintln!("debug memory range must be ADDRESS:LENGTH");
                    std::process::exit(2);
                };
                let address = if let Some(hex) = address_text.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16)
                } else {
                    address_text.parse::<u64>()
                };
                let (Ok(address), Ok(length)) = (address, length_text.parse::<usize>()) else {
                    eprintln!("debug memory range must be ADDRESS:LENGTH");
                    std::process::exit(2);
                };
                memory = Some((address, length));
                index += 2;
                continue;
            }
            if args[index] == "--max-steps" && index + 1 < args.len() {
                max_steps = match args[index + 1].parse::<usize>() {
                    Ok(value) => value,
                    Err(_) => {
                        eprintln!("debug step limit must be between 1 and 10000");
                        std::process::exit(2);
                    }
                };
                index += 2;
                continue;
            }
            eprintln!("unknown debug option: {}", args[index]);
            std::process::exit(2);
        }
        match debugger::trace(&PathBuf::from(&args[1]), &target_args, max_steps, at_entry, break_at, show_registers, memory) {
            Ok(report) => {
                println!("Target PID: {}", report.target_pid);
                if let Some(start) = report.start_ip {
                    if report.start_is_entry {
                        println!("Entry RIP: {start:016x}");
                    } else {
                        println!("Breakpoint RIP: {start:016x}");
                    }
                }
                println!("STEP  RIP                RSP                BYTES                            INSTRUCTION");
                for step in report.steps {
                    println!("{:>4}  {:016x}  {:016x}  {:<32} {}", step.index, step.ip,
                        step.sp, bytes::hex_bytes(&step.bytes), step.instruction);
                    if let Some(regs) = step.registers {
                        println!("      RAX={:016x} RBX={:016x} RCX={:016x} RDX={:016x}", regs.rax, regs.rbx, regs.rcx, regs.rdx);
                        println!("      RSI={:016x} RDI={:016x} RBP={:016x} RFLAGS={:016x}", regs.rsi, regs.rdi, regs.rbp, regs.rflags);
                        println!("      R8 ={:016x} R9 ={:016x} R10={:016x} R11={:016x}", regs.r8, regs.r9, regs.r10, regs.r11);
                        println!("      R12={:016x} R13={:016x} R14={:016x} R15={:016x}", regs.r12, regs.r13, regs.r14, regs.r15);
                    }
                    if let (Some(address), Some(memory)) = (report.memory_address, step.memory) {
                        match memory {
                            Ok(bytes) => println!("      MEM[{address:016x}]: {}", bytes::hex_bytes(&bytes)),
                            Err(error) => println!("      MEM[{address:016x}]: <unreadable: {error}>"),
                        }
                    }
                }
                println!("{}", report.stop_reason);
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() == 2 && args[0] == "lock" {
        match project::lock(&PathBuf::from(&args[1])) {
            Ok(path) => println!("{}", path.display()),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if (args.len() == 2 || args.len() == 3 && args[2] == "--native") && args[0] == "check" {
        let script = PathBuf::from(&args[1]);
        let result = if args.len() == 3 {
            native::check(&script)
        } else {
            runtime::check(&script)
        };
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    if args.len() == 2 && args[0] == "verify-case" {
        match case::verify(&PathBuf::from(&args[1])) {
            Ok((events, blobs)) => println!("Case verified: {events} events, {blobs} blobs"),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() == 2 && args[0] == "build" {
        match runtime::build(&PathBuf::from(&args[1])) {
            Ok(path) => println!("{}", path.display()),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() == 2 && args[0] == "inspect" {
        match runtime::inspect_bundle(&PathBuf::from(&args[1])) {
            Ok(info) => print_cli_info(&info),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "compile")
        && (args.len() == 2 || (args.len() == 3 && args[2] == "--emit-asm"))
    {
        match native::compile(&PathBuf::from(&args[1]), args.len() == 3) {
            Ok(path) => println!("{}", path.display()),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args.len() < 2
        || (args[0] != "run" && args[0] != "exec" && args[0] != "call" && args[0] != "serve")
        || (args[0] == "call" && args.len() < 3)
    {
        eprintln!("{}", usage());
        std::process::exit(2);
    }
    let script = PathBuf::from(&args[1]);
    let mut roots = Vec::new();
    let mut write_roots = Vec::new();
    let mut allowed_connections = Vec::new();
    let mut allowed_processes = Vec::new();
    let mut allow_syscall = false;
    let mut python_executable = None;
    let mut case_output = None;
    let mut script_args = Vec::new();
    let is_bundle_call = (args[0] == "call" || args[0] == "serve")
        && script
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("gakb"));
    let mut engine = if is_bundle_call {
        runtime::Engine::Vm
    } else {
        runtime::Engine::Ast
    };
    let mut engine_selected = false;
    let mut i = if args[0] == "call" { 3 } else { 2 };
    while i < args.len() {
        if args[i] == "--" {
            script_args.extend_from_slice(&args[i + 1..]);
            break;
        }
        if (args[0] == "run" || args[0] == "exec")
            && args[i] == "--case"
            && i + 1 < args.len()
            && case_output.is_none()
            && !args[i + 1].is_empty()
        {
            case_output = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[0] != "exec" && args[i] == "--engine" && i + 1 < args.len() && !engine_selected {
            engine = match args[i + 1].as_str() {
                "ast" => runtime::Engine::Ast,
                "vm" => runtime::Engine::Vm,
                _ => {
                    eprintln!("{}", usage());
                    std::process::exit(2);
                }
            };
            engine_selected = true;
            i += 2;
            continue;
        }
        if args[i] == "--allow-python" && i + 1 < args.len() && python_executable.is_none() {
            python_executable = Some(PathBuf::from(&args[i + 1]));
            i += 2;
            continue;
        }
        if args[i] == "--allow-syscall" && !allow_syscall {
            allow_syscall = true;
            i += 1;
            continue;
        }
        if args[i] == "--allow-connect" && i + 1 < args.len() && !args[i + 1].is_empty() {
            allowed_connections.push(args[i + 1].clone());
            i += 2;
            continue;
        }
        if args[i] == "--allow-process" && i + 1 < args.len() {
            if args[i + 1] == "self" {
                allowed_processes.push(std::process::id());
                i += 2;
                continue;
            }
            match args[i + 1].parse::<u32>() {
                Ok(pid) if process::valid_pid(pid) => {
                    allowed_processes.push(pid);
                    i += 2;
                    continue;
                }
                _ => {
                    eprintln!("invalid process id: {}", args[i + 1]);
                    std::process::exit(2);
                }
            }
        }
        if args[i] == "--allow-write" && i + 1 < args.len() {
            match PathBuf::from(&args[i + 1]).canonicalize() {
                Ok(path) if path.is_dir() => write_roots.push(path),
                _ => {
                    eprintln!("invalid write directory: {}", args[i + 1]);
                    std::process::exit(2);
                }
            }
            i += 2;
            continue;
        }
        if args[i] != "--allow-read" || i + 1 >= args.len() {
            eprintln!("{}", usage());
            std::process::exit(2);
        }
        match PathBuf::from(&args[i + 1]).canonicalize() {
            Ok(path) if path.is_dir() => roots.push(path),
            _ => {
                eprintln!("invalid read directory: {}", args[i + 1]);
                std::process::exit(2);
            }
        }
        i += 2;
    }
    if args[0] == "call" {
        let mut request = Vec::new();
        if let Err(error) = std::io::stdin()
            .take((runtime::MAX_CALL_MESSAGE + 1) as u64)
            .read_to_end(&mut request)
        {
            eprintln!("cannot read call request: {error}");
            std::process::exit(1);
        }
        match runtime::call(
            &script,
            &args[2],
            &request,
            runtime::CallOptions {
                read_roots: roots,
                write_roots,
                allowed_connections,
                allowed_processes,
                allow_syscall,
                python_executable,
                script_args,
                engine,
            },
        ) {
            Ok(response) => println!("{response}"),
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if args[0] == "serve" {
        let session = runtime::CallSession::new(
            &script,
            runtime::CallOptions {
                read_roots: roots,
                write_roots,
                allowed_connections,
                allowed_processes,
                allow_syscall,
                python_executable,
                script_args,
                engine,
            },
        );
        let result = session.and_then(serve);
        if let Err(error) = result {
            eprintln!("{error}");
            std::process::exit(1);
        }
        return;
    }
    let options = runtime::RunOptions {
        read_roots: roots,
        write_roots,
        allowed_connections,
        allowed_processes,
        allow_syscall,
        python_executable,
        script_args,
        engine,
        case_output,
    };
    let result = if args[0] == "exec" {
        runtime::exec(&script, options)
    } else {
        runtime::run(&script, options)
    };
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
