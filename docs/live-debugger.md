# Live debugger preview

The development CLI can launch an x86-64 Linux executable under `ptrace`, single-step its main thread, and decode each stopped instruction with iced-x86:

```sh
galeikan debug ./sample --max-steps 64 -- input-argument
galeikan debug ./sample --at-entry --max-steps 64
galeikan debug ./sample --at-entry --registers --max-steps 64
galeikan debug ./sample --at-entry --memory 0x401000:32 --max-steps 64
galeikan debug ./sample --break-at 0x401050 --max-steps 64
```

The step limit is 1–10,000; the default is 256. `--` separates debugger options from target arguments. Output starts with the target PID. Each row contains a step index, instruction pointer (`RIP`), stack pointer (`RSP`), captured instruction bytes, and disassembly text. `--registers` adds the x86-64 general-purpose registers and `RFLAGS` at each stop, before the listed instruction executes. `--memory ADDRESS:LENGTH` reads a fixed absolute address at each stop and displays up to 256 bytes in hex; the address can be decimal or prefixed with `0x`, and the length is decimal. An inaccessible or unmapped range is marked unreadable for that stop. This can observe a known heap address, but it does not identify heap objects or track allocations. By default, the trace begins at the post-`exec` stop, so a dynamically linked program usually shows loader instructions first. `--at-entry` reads the relocated executable entry from `/proc/<pid>/auxv`, runs through the loader with a temporary breakpoint, restores the original instruction byte and `RIP`, then begins stepping at the executable entry. `--break-at ADDRESS` uses the same one-time breakpoint at a known absolute runtime address and begins stepping there. The options cannot be combined. For position-independent executables, account for relocation before choosing a runtime address. The selected address is printed before the trace.

The command starts the selected executable with the caller's OS authority. It is **not a sandbox**: spawned descendants and other threads are not traced or contained. Use an isolated environment for untrusted binaries. Its standard input, output, and error are disconnected. Galeikan waits at most five seconds for each stop. When the target exits, the trace reports its exit status. If it stops on a signal such as `SIGILL` or `SIGSEGV`, the trace keeps the recorded steps, reports the signal number, and terminates the stopped target. When the step limit is reached or a debugger error occurs, Galeikan also terminates the traced target. Linux `PTRACE_O_EXITKILL` terminates it if the debugger process exits unexpectedly. Reading an instruction may fail even when stepping succeeds; such a row displays `<unreadable instruction>`.

This is an initial live debugger, not the complete `std.debug` language API. It does not attach to an existing PID, control other threads, set persistent breakpoints, continue freely, interactively change memory selections, handle target signals, or run on Windows. Those require a stateful session, explicit debug effect and grant, and OS-specific lifecycle tests. `process.inspect` and `--allow-process` remain read-only inspection permissions; they do not authorize stopping another process. A program compiled from Galeikan source does not yet get this CLI command as a callable function.

The implementation uses Linux `PTRACE_TRACEME`, `PTRACE_SINGLESTEP`, `PTRACE_GETREGS`, `PTRACE_O_EXITKILL`, and temporary `PTRACE_PEEKTEXT`/`PTRACE_POKETEXT` breakpoints for `--at-entry`. See the [Linux ptrace manual](https://man7.org/linux/man-pages/man2/ptrace.2.html) and [AT_ENTRY documentation](https://man7.org/linux/man-pages/man3/getauxval.3.html) for stop, permission, and entry semantics.
