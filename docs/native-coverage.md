# Native compiler coverage audit

This is a development snapshot, not a release compatibility promise. Run from the repository root:

```sh
galeikan check path/to/example.gak --native
```

On the current tree, 112 of 113 `.gak`/`.gaks` files under `examples/` pass this native code-generation preflight. One does not. A successful `check --native` does not prove linking, runtime behavior, or AST/VM parity.

| Gap | Examples | Work needed |
| --- | --- | --- |
| Package dependency cannot resolve when checked as a standalone file | `package_demo/vendor/signatures/main.gak` | Check this module in its package/project context; it is not evidence of a code-generation failure. |

For each implementation change, rerun the affected example with AST, VM, and a compiled binary on Windows and Linux where supported. Preserve bounded reads, declared effects, and runtime grants. The full 113-file scan should be repeated before claiming complete native example coverage.

The `standalone_language_examples_match_ast_vm_bundle_and_native` test runs 26 checked-in examples through AST, VM, a saved GAKB bundle, and a native executable, then compares their output. The examples cover core control flow, results, binary views and patches, bounded x86 disassembly, CFG queries, and byte operations. The `local_module_examples_match_ast_vm_bundle_and_native` test applies the same four-mode comparison to three examples with local imports, including mutable module state and imported values. Three Python-bridge examples also run through all four modes. The `Core parity` workflow runs the full Rust test suite on Linux and Windows when repository changes are pushed or proposed. These are regression gates, not proof that every possible Galeikan program is semantically identical across engines.

The PCAP and PCAPNG inventory examples pass native preflight. PCAP packet accessors have matching AST, VM, and native behavior on Windows and Linux for both byte orders and timestamp resolutions. PCAPNG section and packet accessors have the same cross-engine behavior for both byte orders, Enhanced and Simple Packet Blocks, multiple sections, and interface-defined timestamp resolution and offset.
The DNS inventory passes native preflight. Indexed questions, compressed answer names, raw RDATA views, and malformed-message rejection have matching AST, VM, and native behavior on Windows and Linux.
The TLS ClientHello example passes native preflight. Record and handshake versions, cipher suites, extensions, SNI, ALPN, and malformed-message rejection have matching AST, VM, and native behavior on Windows and Linux for complete single-record ClientHello messages.

The Ethernet/IPv4/TCP/UDP packet walkthrough passes native preflight. Its header and payload accessors have matching AST, VM, and native behavior on Windows and Linux for checked VLAN, IPv4 total-length, TCP header-length, and UDP declared-length paths.
IPv6 address, next-header, hop-limit, fragmentation metadata, and bounded extension-header payload views also compile natively. The IPv6 packet test checks AST, VM, and native parity, including malformed declared lengths.
The glibc chunk-header accessors and bounded chunk-body view compile natively. They are format readers for known snapshot offsets; they do not identify allocator objects automatically.
`formats.glibc_chunk_next_prev_inuse` also compiles natively. It checks the next captured chunk header, but a set bit does not establish that the current chunk is allocated.
`process.compare_region` compares a saved baseline with a fresh, authorized region read. Its native compiler checks and unwraps a baseline `Source` recovered from a mixed Python/Galeikan `Result`. A live child-process test checks unchanged and changed bytes, bounds, and difference limits in AST, VM, saved bytecode, and native execution on Windows and Linux.
The six process snapshot forms now accept Python-provided scalar arguments in native builds, including offsets, lengths, references, and unsigned addresses. A self-process test exercises `snapshot_region`, `snapshot_ref`, `snapshot_at_u64`, and `snapshot_u64` through AST, VM, and native execution on Windows and Linux.
The existing `binary.glibc_chunk_offsets` walker now accepts an optional 32-bit layout argument in AST, VM, and native builds; the three-argument 64-bit call remains unchanged.

Typed arithmetic propagates its expected result type into imported Python values and calls. For example, `let score: i64 = baseline + 2` can compile when `baseline` comes from `from py.helper import threshold as baseline`. Direct Python calls and module values can be printed, stored in untyped bindings, reassigned from Python or Galeikan values of the same runtime type, and passed back to Python without a declared Galeikan type. Empty lists remain compatible with every homogeneous list type. An untyped Python binding can be assigned to a typed Galeikan binding with a runtime type check. Binary expressions between two untyped Python values dispatch by their runtime types in native builds, including checked integer arithmetic, bitwise operations, shifts, scalar comparisons, string concatenation, and string/byte equality. `len`, indexed access, slicing, and `for` loops work on untyped Python lists, strings, and bytes; text indices and slice bounds count Unicode characters. Dynamic `for` loops enforce the same 100,000-item limit as the interpreters. Native `assert` and `std.iter.range` accept Python-provided arguments with runtime type checks. Native `i64(value)` and `u64(value)` accept untyped Python integers and enforce the same signed and unsigned boundaries as AST and VM. Native `file.write` and `file.write_text` accept Python-provided paths and payloads, with runtime type and write-grant checks. The Python bridge still accepts only its documented scalar and homogeneous-list wire types.

Native struct and class constructors now propagate each field's declared type into direct Python calls and check stored dynamic Python values when the object is created. Four-mode tests cover integer, flat-list, and `Result<i64>` fields, plus a rejected text value for an integer field. `file.write` now accepts an internally dynamic `Source` recovered from a mixed Python/Galeikan `Result`, including a patched Source. The four-mode file test compares the saved bytes and confirms that Python byte and text payloads still work.

The eight examples that declare `case.write` now compile and link natively. Four standalone examples have been run against AST and VM with matching output on Windows and Linux. This does **not** mean native case export is implemented: a compiled program rejects `--case` with an explicit error, while AST and VM can write the full case archive. Native case export remains a separate parity gap.

Untyped Python results now support unary `-`, `~`, and `not` in native builds, with runtime type and overflow checks matching AST and VM. Python-provided booleans can control `if`, `while`, and short-circuit `and`/`or` expressions. Skipped operands are not evaluated. Tests compare these paths across AST, VM, saved bundles, and native executables.

An `if` expression can return a Python-provided value in one branch and a compatible Galeikan value in the other. The native compiler boxes the static branch only when it is selected, preserving the result type and branch side effects seen in AST and VM. The parity test covers integers, text, lists, and booleans.

`match` result branches may mix Python-provided and Galeikan values in native builds; only the selected static branch is boxed. Statically typed subjects still require same-type literal patterns. An untyped Python subject can be matched against literals of different scalar types; mismatched patterns are skipped, while a list subject is rejected at runtime. Four-mode tests cover selected and skipped arms, default branches, scalar types, and the non-scalar error.

List literals may now combine untyped Python results and Galeikan scalar values in native builds. Their elements are checked at runtime for one homogeneous scalar type, and nested Python lists are rejected. The result can be indexed, printed, assigned to a compatible typed list, or passed back to Python. AST, VM, bundle, and native tests cover success and type errors.

Native `std.list.count`, `append`, `concat`, `contains`, and `index_of` now accept untyped Python lists and compatible mixed Galeikan/Python arguments. Four-mode tests on Windows and Linux check successful values and mismatched element-type errors; the existing static-list test remains green.

Native `std.result.ok` now preserves untyped Python scalar and flat-list values. `result.fail` accepts a Python-provided text message, and `recover` handles compatible Python/Galeikan fallback values. A dynamic successful Result can be copied into a typed `Result<T>` with a runtime type check; the source Result stays unchanged. A return-type mismatch at a function boundary remains uncaught, while a failed local typed binding inside a Result-returning function is captured. Four-mode tests cover these paths.

`if` and `match` may combine `result.ok` values from Python and Galeikan branches. The native compiler converts only a selected successful static `Result` payload into the bridge representation; failed Results keep their error message. The four-mode branch test checks both branch choices and `result.recover`.

A typed `Result<Source>` can join a Python-backed `Result` branch in `if` or `match`, preserving either its error message or its successful Source. The native compiler uses an internal Source tag for that mixed result; it does not add Source to the Python worker protocol. Source-only binary, format, disassembly, hunt, and lab mutation operations check and unwrap this tag before use. Four-mode tests cover binary transformations, ELF and PCAP inspection, x86 decoding, bounded linear disassembly, pattern search, and mutation from a recovered Source. A wrong dynamic integer is rejected before the format readers run. Dual-input binary functions also accept untyped Python bytes with runtime checks. Other non-bridge success payloads remain a parity gap.

A mutable variable initialized with a Python-backed `Result` can later receive a Galeikan `result.ok` or `result.fail` value. Native assignment boxes a successful static payload and leaves an error message intact. An untyped `Result` binding may change its successful payload from `i64` to `str`; its outer runtime type remains `Result`. The four-mode test also checks typed function returns and `?` propagation through these branches.

A mutable, unannotated `Result` that starts with `result.fail` has no success type yet. Native builds now permit later bridge-supported scalar or flat-list success payloads without requiring a Python import or runtime grant. A failed value can still pass through a typed `Result<Source>` binding or return; an incompatible successful value is rejected at that typed boundary.
