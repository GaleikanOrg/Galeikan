# Galeikan 0.1.0 Preview 5

Preview 5 is a development release for Windows x64 and Debian 13 amd64. `.gak` and `.gaks` still have identical semantics: run them in the AST interpreter or bytecode VM, save a `.gakb` bundle, or compile supported code to a host-native executable. The native backend is not yet feature-complete, so this is not Galeikan 1.0.

## Language and execution

- Interpreter, VM, and native compiler share the source syntax for functions, typed values, records, classes, methods, loops, matches, modules, results, and explicit effects. The parity suite now includes independently checked class and loop programs and more cross-engine example runs.
- The native compiler accepts more Python-provided values in arithmetic, conditions, lists, results, record constructors, file writes, network calls, process snapshots and searches, and Linux raw-syscall calls. Dynamic values are checked at typed boundaries. Python remains a separate process and module files must be shipped beside a native executable that imports them.
- The interpreted Python bridge now times out a worker that answers without reading the full request, rather than waiting indefinitely on a blocked writer. The worker protocol remains bounded to documented scalar and flat-list types.
- `galeikan check <file> --native` checks native code generation without linking or executing. It is a preflight, not a parity guarantee.

## Research tools

- PE resource views and extraction, ELF load segments, notes, core-file mappings, auxiliary vectors, thread registers, and bounded frame-pointer backtraces extend static and saved-state inspection.
- `std.formats` adds bounded readers for PCAP, PCAPNG, Ethernet, IPv4, IPv6, TCP, UDP, DNS messages, TLS ClientHello, `ar` archives, and known glibc chunk headers. These readers report captured data; they do not prove live behavior or automatically enumerate heap allocations.
- `std.process` adds region comparisons, bounded search and pointer operations, and named references tied to observed mappings. Access still needs explicit grants and operating-system permission.
- On Linux x86-64, `galeikan debug` can single-step a launched target with a step limit, optionally starting at entry or a specified address and recording register or bounded memory snapshots. It is an early debugger, not kernel debugging.
- Network utilities include bounded endpoint resolution and TCP reachability; `net.cidr_contains` checks IPv4 or IPv6 membership across the execution engines.
- Version 3 case archives bind effects, program identity, source or bundle artifacts, Python module artifacts, and event blobs. The verifier rejects mismatched or mixed program artifacts. Native executables still cannot export cases.

## Start with a real binary

The [quickstart](quickstart.md#inspect-patch-compile-and-run-a-real-executable) builds a harmless C executable, uses Galeikan to inspect and patch one fixed-length string, saves a separate binary, runs the patched binary, compiles the Galeikan script, and repeats the patch with the native output. The [example source](../examples/patch_and_run/) and a Linux four-mode smoke test are included. `file.write` never replaces an existing path; on Linux, set the new file's executable bit before running it.

## Documentation and limits

The [technical reference](technical.md) catalogs current commands, language constructs, modules, functions, effects, and bounds. The [native coverage audit](native-coverage.md) describes the tested subset and remaining gaps. The [FAQ](faq.md) covers maturity and security boundaries. These English documents and runnable examples are included in both installer packages.

Galeikan still lacks full native compiler parity, automatic allocator-object discovery, kernel debugging, symbolic execution, a hosted package registry, and a stable 1.0 API. Effect declarations are not an operating-system sandbox. Python modules, native executables, and raw syscalls retain their normal OS authority. Windows binaries are unsigned; verify the release checksums.
