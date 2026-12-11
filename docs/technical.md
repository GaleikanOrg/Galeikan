# Galeikan technical reference

This reference describes the **current Galeikan development tree after 0.1.0 Preview 4**. New functions here are not necessarily present in the downloadable Preview 4 packages. The [Preview 4 reference](../packaging/docs/technical-preview4.md) records that release; the [Preview 3 technical review](technical-review-preview3.md) is retained as an earlier archive. This remains a development API rather than a stable contract.

Use this page to find current functions by module, learn what each group returns, and identify permission requirements. Each function group below gives its present purpose; a name in this reference does not imply that every execution engine supports every argument form. Test the exact source on the intended engine and platform.

**Navigate:** [Commands](#command-line-reference) · [Language and types](#language-and-data-types) · [Bytes and text](#stdbytes) · [Binary data](#stdbinary) · [File output](#stdfile) · [Formats and CLR](#stdformats) · [Disassembly](#stdasm) · [Processes](#stdprocess) · [Network](#stdnet) · [Utilities](#stdaudit-stdlab-stditer-stdlist-stdresult-stdcli-stdsyscall) · [Effects](#effects-and-grants-reference).

## Availability and conventions

Preview 4 introduced `binary.histogram`, `process.heap_candidates`, `process.pointer_refs_u64`, and `process.read_pointer_u64`. The current development tree additionally has ELF load-segment, note, and core-file mapping accessors, `file.write_text`, `asm.block_predecessors`, `asm.block_scc`, and `check <source> --native`. The latter runs native code generation without creating an executable; it does not check toolchain availability, linking, or runtime behavior. The AST interpreter and VM cover more language constructs than the native compiler; see the [native coverage audit](native-coverage.md) and compile and test a program before relying on native delivery. All byte counts and offsets are bounded; invalid ranges return errors. Functions that access files, processes, networks, Python, or raw syscalls require the corresponding declared effect and runtime grant.

Functions are written below without the `std.` prefix for readability: `binary.deep` means `std.binary.deep` after importing `std.binary`. A vertical bar in a table groups related calls; it does not indicate that they all take the same arguments or return the same type.

## Command-line reference

| Command | Purpose |
| --- | --- |
| `galeikan check <source>` | Parse and check a `.gak` or `.gaks` file without executing its effects. |
| `galeikan check <source> --native` | Development tree: check the native compiler's supported subset and generate code in memory; do not link or write an executable. |
| `galeikan run <source> [--engine ast\|vm]` | Execute source in the AST interpreter (default) or bytecode VM. |
| `galeikan build <source>` | Write a versioned `.gakb` bytecode bundle. |
| `galeikan inspect <bundle.gakb>` | Validate and describe a bytecode bundle without executing it. |
| `galeikan exec <bundle.gakb>` | Run a bundle with the bytecode VM. |
| `galeikan compile <source>` | Build a host x86-64 native program for supported language constructs. |
| `galeikan call <source\|bundle> <function>` | Call an exported function through a JSON request on standard input. |
| `galeikan serve <source\|bundle>` | Keep a JSON-lines function-call session alive for clients such as the Python bridge. |
| `galeikan lock <project-dir>` | Resolve project-local packages and write their lock data. |
| `galeikan verify-case <case.json>` | Check a recorded case's hashes and lineage without rerunning its source. |
| `galeikan debug <executable> [--at-entry \| --break-at ADDRESS] [--registers] [--memory ADDRESS:LENGTH] --max-steps <n> [-- args...]` | Development tree: launch and single-step an x86-64 Linux target with bounded iced-x86 trace output; optionally start at its executable entry or a known absolute runtime address and show register values or up to 256 bytes from a fixed address at each stop. See the [live debugger preview](live-debugger.md). |
| `galeikan --help`, `--version` | Show command usage or the core package version. |

`run`, `exec`, `call`, and `serve` accept applicable permission flags. `run` and `exec` can write a case with `--case <output.json>`. Native executables can run programs declaring `case.write`, but currently reject `--case` because native case archive export is not implemented. Arguments after `--` are passed to the Galeikan program and read with `std.cli`. The compiler's generated file uses `.exe` on Windows and `.native` on Linux. The CLI package version is currently `0.1.0`. Distribution builds have their own preview label.

`--allow-write <directory>` grants creation of new files under an existing directory. Repeat it for several roots. It does not imply `--allow-read` and never authorizes overwriting an existing file.

## Language and data types

```galeikan
requires { file.read }
import std.binary
from std.result import is_error

fn header_byte(source: Source) -> Result<Observation> = binary.deep(source, 0, "u8")

let sample: Source = binary.analyze("sample.bin", 4096)
let first = header_byte(sample)
if is_error(first) {
    print "No first byte"
} else {
    print first
}
```

`.gak` and `.gaks` are interchangeable source extensions. `let` is immutable, `var` is mutable, `fn` declares a function, typed parameters/returns are supported, and `requires` declares intended effects. The preview has conditionals, `while`/`for`, matching, records and classes, methods, `return`, `break`, and `continue`. Imports can name a standard module, a local source module, an offline `pkg.*` package, or a project-local `py.*` Python module. `import helper as h` and `from helper import name` are supported. File-scoped modules live beside the importing source under the project boundary.

| Type or value | Meaning |
| --- | --- |
| `i64`, `u64`, `bool`, `str`, `bytes` | Signed and unsigned 64-bit integers, Boolean, UTF-8 text, and raw bytes. Checked integer arithmetic reports overflow; bitwise and shift operators are available. |
| `List<T>`, `Offsets` | Homogeneous lists and bounded offset sequences. Indexing and iteration are supported in the appropriate execution paths. |
| `Result<T>` | Success or an error message; `std.result` constructs, tests, and recovers values. |
| `Source` | Bounded byte snapshot or derived view with origin and lineage. |
| `Observation`, `Diff`, `Finding` | Source-linked decoded value, byte comparison, and audit result. |
| `Format`, `Section` | Parsed PE/ELF report and a selected section. |
| `Instruction`, `Disassembly` | Decoded x86 instruction and bounded instruction collection. |
| `Regions`, `Region` | Process mapping collection and one mapping. |
| `HttpResponse` | Bounded HTTP result with status, body, and headers. |
| records and classes | User-defined structured values and associated methods. |

Built-ins include `print` for output, `len` for supported collections/text/bytes, `assert` for runtime checks, and `i64`/`u64` for checked integer conversion. String escapes include newline/tab/carriage return, NUL, quote, backslash, two-digit `\xNN`, and Unicode scalar `\u{N}`. `\xNN` creates text; use `bytes.from_hex` for exact raw byte values. An `Observation` is always tied to a range in a `Source`; errors and `Result` values should be checked before relying on decoded content.

## Standard-library reference

### `std.bytes`

| Function | Current purpose |
| --- | --- |
| `from_hex`, `to_hex` | Decode hex text into bytes; encode bytes as hex text. |
| `from_utf8`, `to_utf8` | Encode text as UTF-8 bytes (up to 1 MiB); decode bytes to text with strict UTF-8 validation. |
| `from_utf16le`, `from_utf16be`, `to_utf16le`, `to_utf16be` | Convert text and bytes using UTF-16 little or big endian, rejecting odd-length input and invalid surrogate pairs. Encoded bytes are limited to 1 MiB. |
| `from_latin1`, `to_latin1` | Convert ISO-8859-1 text and bytes without replacement; encoding rejects characters above U+00FF. This is not Windows-1252. |
| `pack` | Pack a checked integer or field into bytes using the requested representation. |
| `concat`, `repeat`, `xor` | Concatenate, repeat, or XOR byte buffers with size checks. |
| `at`, `find`, `contains` | Read a byte by index, locate a byte sequence, or test membership. |

### `std.text`

| Function | Current purpose |
| --- | --- |
| `length`, `byte_length` | Count Unicode characters or UTF-8 bytes. |
| `repeat`, `replace` | Repeat text within the result-size limit, or replace all non-overlapping substring matches. |
| `split` | Split text on a nonempty separator into `List<str>`, retaining empty leading, trailing, and adjacent fields; at most 100,000 fields. |
| `join` | Join a `List<str>` with a separator into bounded text; an empty list produces empty text. |
| `find`, `contains` | Find a substring or test whether it occurs. |
| `starts_with`, `ends_with` | Test a text prefix or suffix. |
| `slice` | Take a checked character-indexed substring. |

### `std.binary`

| Function family | Current purpose |
| --- | --- |
| `analyze`, `from_hex`, `snapshot` | Read an authorized file into a bounded `Source`, decode hex bytes, or capture in-memory bytes as a `Source`. |
| `view`, `extract`, `patch`, `splice` | Create bounded source views, extract bytes, replace a span immutably, or insert/remove bytes while keeping lineage. |
| `deep`, `value`, `signed_value`, `value_u64`, `offset`, `width` | Decode a typed integer observation and read its value, signed value, unsigned value, byte offset, or width. `deep` accepts `u8`, signed/unsigned 16/32/64-bit little/big-endian fields, and canonical `uleb128`/`sleb128`. |
| `glibc_chunk_size`, `glibc_chunk_flags`, `glibc_chunk_prev_size_u64` | Parse a complete 64-bit little-endian glibc chunk at a Source-relative header offset. Return the aligned declared size, low three metadata bits, or the previous-size word. |
| `glibc_chunk_offsets(source, start, max_chunks[, bitness])` | Follow complete glibc chunks from a known header and return Source-relative header offsets. The optional `bitness` is `32` or `64` (default `64`). At most 4096 chunks are visited; malformed or truncated chunks fail. |
| `bits`, `signed_bits`, `patch_bits`, `patch_signed_bits` | Read or immutably change 1–64 bits with explicit `lsb0`/`msb0` ordering and signedness checks. |
| `read_text`, `read_cstring`, `read_utf8`, `read_wstring` | Decode bounded fixed-length or terminated ASCII/UTF-8/UTF-16 text. `read_text` and `strings` accept `ascii`, `utf8`, `utf16le`, and `utf16be`; UTF-8 scans count Unicode scalars and skip malformed sequences. |
| `size`, `sha256`, `crc32`, `entropy`, `entropy_windows`, `histogram` | Get size, SHA-256, CRC32 (including an optional previous CRC for chunking), global entropy, source-span-aware window entropy, or a 256-count byte-frequency list. `histogram` accepts bytes or a `Source`. |
| `find`, `contains`, `hunt`, `strings` | Search bounded source bytes, match a byte pattern, or enumerate candidate strings. |
| `hexdump`, `diff`, `diff_offsets`, `diff_count`, `bit_distance` | Produce a bounded hex view; compare sources and inspect changed byte offsets/count or count differing bits. `bit_distance` requires equal visible Source lengths and includes source views. |

`crc32` is a conventional checksum; use SHA-256 when cryptographic collision resistance matters. Entropy and pattern hits are evidence for investigation, not automatic classification. Source size, string count, mutation count, and entropy-window count have implementation limits that return errors rather than silently truncating results.

Use [`examples/bit_distance.gak`](../examples/bit_distance.gak) to compare an immutable patched Source with its original. It prints `1` because the patch flips one bit. This measures bit changes, not semantic equivalence or executable behavior.

`strings` scans UTF-16LE/BE on both byte alignments and reports sorted candidate offsets. `read_text` decodes valid Unicode scalars, including surrogate pairs; malformed pairs end a printable run. As with any binary string scan, candidate offsets can include false positives.

The [glibc chunk inventory](../examples/glibc_chunk_inventory.gak) starts at a caller-supplied chunk header in a bounded memory dump and follows at most 4096 declared chunk sizes. Each chunk must be fully captured. For 64-bit dumps the minimum size is 32 bytes with 16-byte size alignment; for 32-bit dumps it is 16 bytes with 8-byte size alignment. The three-argument call uses 64-bit layout; pass `32` as the fourth argument for 32-bit layout. The separate `glibc_chunk_size`, `glibc_chunk_flags`, and `glibc_chunk_prev_size_u64` accessors remain 64-bit only; the bitness-aware header fields are in `std.formats`. `PREV_INUSE` describes the preceding chunk, so these bits alone do not prove whether the current chunk is allocated. The parser does not discover arenas, identify allocator ownership, or support non-glibc layouts. Layout reference: [glibc malloc source](https://github.com/bminor/glibc/blob/master/malloc/malloc.c).

### `std.file`

| Function | Current purpose |
| --- | --- |
| `write(path: str, data: Source\|bytes) -> i64` | Create a new binary file and return the number of bytes written. The path resolves relative to the importing module; absolute paths are also accepted when granted. The parent directory must exist. Output is limited to 512 MiB. Existing files are never overwritten. |
| `write_text(path: str, text: str) -> i64` | Create a new UTF-8 text file and return its byte count. It writes the exact text bytes without adding a BOM or newline. It uses the same path, grant, size, and no-overwrite rules as `write`. |

Declare `requires { file.write }` and run with `--allow-write <directory>`. Reading input still needs `file.read` and `--allow-read`. `binary.patch`, `binary.splice`, and bit mutations return a new `Source`; pass that value to `file.write` to save a modified binary. A `Source` recovered from a mixed Python/Galeikan `Result` can also be written directly in a native executable; its runtime type is checked before any file is created. Python module values and calls may supply a path, byte payload, or UTF-8 text in all execution modes; native builds check these types at runtime. A failed write may leave a partial new file if the operating system reports an I/O error after creation. This API is a bounded export, not an atomic replacement operation.

Use [`examples/write_text.gak`](../examples/write_text.gak) for a runnable UTF-8 text export. `write_text` uses the same `file.write` effect and `--allow-write` grant; a string containing `\n` writes an actual newline.

```galeikan
requires { file.read, file.write }
from std.binary import analyze, patch
from std.bytes import from_hex
from std.file import write

let original = analyze("input.bin", 1048576)
let modified = patch(original, 0, from_hex("47414b"))
print write("output.bin", modified)
```

### `std.formats`

`probe(source)` produces a `Format` for supported PE or ELF data. Format accessors inspect file structures; they do not execute the file. The following is the current public accessor catalog, grouped by the object returned.

An `ar` archive (including a conventional static library or the outer container of a Debian `.deb`) can be read directly from a `Source` without calling `probe`. `archive_count(source)` counts ordinary members; `archive_index(source, name)` finds the first member with an exact, case-sensitive name and errors if absent; `archive_name(source, index)`, `archive_offset_u64(source, index)`, `archive_size(source, index)`, and `archive_data(source, index)` inspect one member. `archive_data` returns a checked `Source` view, so binary inspection and `iced-x86` decoding can operate on its bytes when the member contains a known x86 code range. GNU/SVR4 and BSD long names are supported; archive symbol indexes and the GNU name table are not counted as ordinary members. Thin archives, which refer to external files, are rejected. Parsing is bounded to 10,000 members, 4,096 bytes per name, and a 16 MiB GNU name table. This API does not yet parse object-file sections inside a member or decompress Debian package payloads. See the [archive inventory example](../examples/archive_inventory.gak), which needs `--allow-read <archive-directory>` and an archive path after `--`.

For Linux glibc heap snapshots, `glibc_chunk_prev_size_u64(source, offset, bitness)`, `glibc_chunk_size_u64(source, offset, bitness)`, and `glibc_chunk_flags_u64(source, offset, bitness)` read a bounded little-endian chunk header at a `Source`-relative byte offset. `bitness` is 32 or 64. The size excludes the three low flag bits; flags are `1` for **previous** chunk in use, `2` for mmap, and `4` for a non-main arena. The previous-size word is meaningful only when flag `1` is clear. `glibc_chunk_next_prev_inuse(source, offset, bitness)` reads that bit from the adjacent next chunk; `false` indicates the current chunk is free in the boundary-tag chain, but `true` does not prove allocation because glibc may retain the bit for tcache and fastbin entries. It requires both headers in the captured source and rejects mmap chunks, which have no adjacent heap chunk. `glibc_chunk_body` returns a checked `Source` view from after the two-word header to the end of the declared chunk and requires those bytes to be captured. The body can include allocator data and is not proof of a live user allocation. These readers reject truncated headers, implausible sizes, and out-of-range bodies; they do not discover chunk boundaries, validate a whole arena, or freeze a changing process. Use them with a file/core view or an authorized `process.snapshot` of a known header address. The layout and flags follow [glibc malloc.c](https://codebrowser.dev/glibc/glibc/malloc/malloc.c.html).

Classic PCAP 2.4 captures can also be inspected directly as a `Source`: `pcap_count(source)` counts records, `pcap_link_type_u64(source)` returns the low 16-bit link-layer type, and `pcap_timestamp_ns_u64(source, index)`, `pcap_captured_size(source, index)`, `pcap_original_size(source, index)`, and `pcap_data(source, index)` inspect one packet. Timestamps are normalized to nanoseconds since the Unix epoch; `pcap_data` returns a lineage-preserving `Source` view of captured bytes. Both endiannesses and microsecond/nanosecond magic values are supported. Parsing checks every record, caps the snapshot length at 16 MiB and packet count at 100,000, and rejects uncaptured payload ranges. This is a container reader, not a network protocol decoder. See the [PCAP inventory example](../examples/pcap_inventory.gak), which needs `--allow-read <capture-directory>` and a capture path after `--`. The layout follows the [IETF PCAP format draft](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcap-09).

PCAPNG 1.0 has a separate bounded reader: `pcapng_count(source)` counts Enhanced and Simple Packet Blocks across sections. `pcapng_link_type_u64`, `pcapng_interface_u64`, and `pcapng_section_u64` identify a packet's capture context. `pcapng_captured_size`, `pcapng_original_size`, and `pcapng_data` expose the packet and a checked `Source` view. `pcapng_timestamp_ticks_u64` returns raw 64-bit Enhanced Packet Block ticks. `pcapng_timestamp_ns_u64` converts them to nanoseconds since the Unix epoch using the interface's `if_tsresol` and `if_tsoffset` options (default: decimal 10^-6 and zero offset). Decimal and binary resolutions are supported; fractional nanoseconds are truncated. Both timestamp functions error for a Simple Packet Block, which has no timestamp. The nanosecond function also errors for times before the epoch or beyond `u64`. The reader handles both byte orders, section changes, interface changes, unknown blocks, and packet padding; it validates block trailers, bounds, interface references, and interface option lengths. Limits: 200,000 blocks, 100,000 packets, 1,024 interfaces per section, 16 MiB captured bytes per packet. It does not decode network protocols or deprecated Packet Blocks. See the [PCAPNG inventory example](../examples/pcapng_inventory.gak) and [IETF PCAPNG format draft](https://datatracker.ietf.org/doc/html/draft-ietf-opsawg-pcapng-06).

Packet views compose with either capture reader. `ethernet_type_u64(frame)` reports the Ethernet II EtherType, and `ethernet_payload(frame)` skips the header and up to four 802.1Q-style VLAN tags. `ipv4_source(packet)` and `ipv4_destination(packet)` return dotted addresses; `ipv4_protocol`, `ipv4_fragment_offset` (byte offset), and `ipv4_more_fragments` expose routing metadata; `ipv4_payload` returns only the declared packet bytes, excluding Ethernet padding. `ipv6_source(packet)` and `ipv6_destination(packet)` return full, lowercase, eight-group addresses; `ipv6_next_header`, `ipv6_hop_limit`, `ipv6_fragment_offset` (byte offset), and `ipv6_more_fragments` report metadata after bounded extension-header traversal. `ipv6_payload` skips Hop-by-Hop, Routing, Fragment, Destination Options, and AH headers, checks their declared lengths, and returns a `Source` view limited by the IPv6 payload length. It accepts at most sixteen extension headers; jumbograms are unsupported. Unknown next-header values, including ESP, remain opaque payload. `tcp_source_port`, `tcp_destination_port`, `tcp_flags_u64` (the low eight control bits), and `tcp_payload` inspect a TCP segment. `udp_source_port`, `udp_destination_port`, and `udp_payload` inspect a UDP datagram and enforce its declared length. Every payload is a checked `Source` view with lineage. These functions do not validate checksums, reassemble fragments or streams, or decode 802.3 LLC. Check the EtherType and fragment fields before interpreting a transport header. The [packet walkthrough](../examples/packet_walk.gak) expects an unfragmented Ethernet/IPv4/TCP packet from a classic PCAP capture. Header layouts follow [RFC 791](https://www.rfc-editor.org/rfc/rfc791.html), [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.html), [RFC 4302](https://www.rfc-editor.org/rfc/rfc4302.html), [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html), and [RFC 768](https://www.rfc-editor.org/rfc/rfc768.html).

DNS wire messages can be inspected after extracting a UDP payload or removing a TCP DNS length prefix. `dns_id_u64`, `dns_flags_u64`, `dns_question_count`, and `dns_answer_count` expose header fields. Indexed `dns_question_name`, `dns_question_type_u64`, and `dns_question_class_u64` inspect questions; `dns_answer_name`, `dns_answer_type_u64`, `dns_answer_class_u64`, `dns_answer_ttl_u64`, and `dns_answer_data` inspect answers. `dns_answer_data` returns the raw RDATA as a checked `Source` view, so callers can decode A/AAAA or other record types explicitly. Names use readable ASCII labels and `\xNN` escapes for other bytes; the root name is `.`. Compression pointers must point backward, and pointer hops are limited to 32. The parser validates all declared sections and RDATA bounds, accepts up to 4096 total records and 65535 captured bytes, and ignores trailing bytes. It does not interpret DNSSEC, EDNS options, or type-specific RDATA. See the [DNS inventory example](../examples/dns_inventory.gak) and [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html).

A complete TLS ClientHello contained in one captured TLS record can be inspected as a `Source`. `tls_hello_record_version_u64` and `tls_hello_legacy_version_u64` expose the distinct record and handshake version fields; neither is proof of the negotiated TLS version. `tls_hello_cipher_count`/`tls_hello_cipher_u64` enumerate offered cipher suite IDs. `tls_hello_extension_count`, `tls_hello_extension_type_u64`, and `tls_hello_extension_data` expose extension IDs and bounded raw data views. `tls_hello_server_name` returns the first host-name SNI value or an empty string; `tls_hello_alpn_count` and `tls_hello_alpn` list advertised protocols, escaping non-printable bytes as `\xNN`. The reader validates declared lengths, rejects duplicate SNI/ALPN extensions, and caps a record at 16 KiB and extensions at 512. It accepts trailing records in the same capture but does not reassemble TCP segments or ClientHello messages fragmented across TLS records, decrypt traffic, or determine the negotiated protocol. See the [TLS ClientHello example](../examples/tls_client_hello.gak), [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html), [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066.html), and [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301.html).

| Functions | Current purpose |
| --- | --- |
| `probe`, `kind`, `bits`, `endian`, `arch`, `build_id` | Parse a source and report recognized format, word size, byte order, architecture, or ELF build ID. |
| `note_count`, `note_name`, `note_type_u64`, `note_offset_u64`, `note_size`, `note_data` | Enumerate ELF `PT_NOTE` and uncovered `SHT_NOTE` entries; inspect each note's owner, numeric type, descriptor file offset and length, or obtain a checked descriptor `Source` view. |
| `core_file_count`, `core_file_page_size_u64`, `core_file_start_u64`, `core_file_end_u64`, `core_file_offset_u64`, `core_file_path`, `core_file_index_at_address` | Inspect Linux `NT_FILE` mappings in an ELF core image: virtual ranges, mapped-file offsets, paths, and address-to-mapping lookup. |
| `core_auxv_count`, `core_auxv_tag_u64`, `core_auxv_value_u64`, `core_auxv_find_u64` | Inspect the `CORE`/`NT_AUXV` auxiliary vector in an ELF core image. Preserve 32- or 64-bit tags and values as `u64`. |
| `core_thread_count`, `core_thread_pid`, `core_thread_signal`, `core_thread_register_u64` | Inspect Linux x86-64 `CORE`/`NT_PRSTATUS` thread records, including thread ID, current signal, and named general-purpose registers. |
| `signal`, `field`, `image_base` | Read a selected hardening/declaration signal, named observed field, or PE image base. Signals are file metadata, not runtime proof. |
| `count`, `section`, `section_at_offset`, `section_at_address` | Count sections and select one by index, file offset, or virtual address. |
| `load_count`, `load_offset_u64`, `load_file_size_u64`, `load_address_u64`, `load_memory_size_u64`, `load_flags_u64` | Count ELF `PT_LOAD` segments and inspect each declared file range, virtual range, and permission flags. These accessors reject PE input and out-of-range indices. |
| `load_index_at_address(report, address: u64) -> i64` | Find the first ELF `PT_LOAD` segment whose declared virtual-memory range contains an address, including its zero-filled tail. Reject PE input and unmapped addresses. |
| `load_data` | Return a checked file-backed `Source` view of an ELF `PT_LOAD` segment, retaining its virtual address and source lineage. Zero-sized or uncaptured file ranges return an error. |
| `name`, `data`, `offset`, `size`, `virtual_size`, `address`, `address_u64`, `flags`, `flags_u64`, `writable`, `executable` | Inspect a selected section's name, bytes, location, extent, flags, and write/execute attributes. |
| `overlay`, `entry_view` | Return bytes beyond mapped content or a bounded view around the declared entry point. |
| `rva`, `pe_va`, `pe_va_at`, `va`, `va_u64`, `elf_va_at` | Map PE RVA/VA or ELF VA ranges into source views; the `_at` forms allow an explicit address context. |
| `rva_offset`, `pe_va_offset`, `pe_va_offset_at`, `va_offset`, `va_offset_u64`, `elf_va_offset_at` | Convert a declared virtual address into a file offset, with checked mapping. |
| `offset_rva`, `offset_pe_va`, `offset_pe_va_at`, `offset_va`, `offset_va_u64`, `offset_elf_va_at` | Convert a file offset into a format virtual address, with checked mapping. |
| `import_count`, `delay_import_count`, `export_count`, `import_iat_rva`, `delay_import_iat_rva` | Count PE imports, delayed imports, or exports and inspect import-address-table locations. |
| `import_fingerprint` | Return a lowercase SHA-256 digest of PE regular and delay imports for sample comparison. Library and symbol names are ASCII-case-normalized; records are sorted, and duplicate imports remain significant. |
| `dependency_fingerprint` | Return a lowercase SHA-256 digest of PE regular/delayed dependency names or ELF `DT_NEEDED` library names. Records are normalized and sorted; duplicate names remain significant. |
| `export_name`, `export_target`, `export_kind`, `export_summary`, `export_ordinal`, `export_address`, `export_view` | Inspect an export's name, target/forwarder, kind, ordinal, address, summary, or backing source view. |
| `dependency_count`, `delay_dependency_count`, `needed_count`, `dependency_name`, `delay_dependency_name`, `needed_name` | Count and name PE normal/delayed dependencies or ELF `DT_NEEDED` libraries. |
| `certificate_count`, `certificate_data` | Count PE certificate entries and return bounded certificate bytes; no trust-chain validation is performed. |
| `resource_directory_view` | Return the declared PE resource-directory bytes as an RVA-aware `Source` view. The view is limited to 16 MiB and must be fully file-backed. `signal(report, "pe.resource_directory")` reports declaration status and retains header-field evidence. |
| `resource_count`, `resource_type`, `resource_name`, `resource_language`, `resource_rva`, `resource_size`, `resource_codepage`, `resource_data` | Enumerate PE resources by index, read their type/name/language metadata and declared RVA/size/code page, or return a checked payload `Source` view. Numeric identifiers are formatted as `#<id>`; named identifiers decode UTF-16. Enumeration is limited to 10,000 directory entries and payload views to 16 MiB. Zero-size or uncaptured payloads return an error. |
| `resource_index(report, type, name, language)` | Find the zero-based PE resource index by its three exact, case-sensitive labels. A missing entry returns an error. Use the index with `resource_data` or the metadata accessors. |
| `debug_count`, `debug_kind`, `debug_type`, `debug_size`, `debug_timestamp`, `debug_data` | Count and inspect PE debug directory entries and their data. |
| `debug_pdb_path`, `debug_pdb_guid`, `debug_pdb_age` | Read CodeView RSDS PDB identity fields when present. |
| `tls_callback_count`, `tls_callback_address_u64` | Count PE TLS callbacks and report their declared addresses. |
| `symbol_count`, `static_symbol_count`, `coff_symbol_count` | Count dynamic, static, or PE COFF symbols. COFF auxiliary rows are excluded from the logical count. |
| `coff_symbol_name`, `coff_symbol_field` | Read a PE COFF symbol name or numeric field. |
| `symbol_defined`, `static_symbol_defined`, `symbol_at_address`, `static_symbol_at_address`, `symbol_at_address_at`, `static_symbol_at_address_at` | Test definition status or find dynamic/static symbols at a mapped address. |
| `symbol_view`, `static_symbol_view`, `symbol_address_u64`, `static_symbol_address_u64` | Return the backing source view or address for dynamic/static symbols. |
| `relocation_count`, `relocation_location`, `relocation_address`, `relocation_address_u64`, `relocation_kind`, `relocation_summary` | Count relocation entries and read their location, address, type, or summary. |

`import_fingerprint` is a Galeikan-specific comparison key, not the conventional PE imphash. It hashes sorted, length-prefixed records with a versioned domain tag; each record includes regular/delay status, name/ordinal status, DLL name, and symbol. Canonical records are limited to 16 MiB. It ignores IAT addresses and does not hash executable code. Matching fingerprints indicate matching parsed import profiles under this definition, not identical files or malicious intent.

`dependency_fingerprint` uses a separate versioned SHA-256 domain for PE and ELF. It includes PE regular/delayed status or ELF `DT_NEEDED` names, sorts length-prefixed records, ASCII-case-normalizes PE names while preserving case-sensitive ELF names, and caps canonical records at 16 MiB. It is an inventory comparison key, not a file hash or a malware verdict.

For PE files, `field(report, name)` also exposes the COFF `time_date_stamp`, `pointer_to_symbol_table`, `number_of_symbols`, and `file_characteristics`, plus the optional-header `section_alignment`, `file_alignment`, `size_of_image`, `size_of_headers`, `checksum`, and `subsystem` when those bytes exist. Each result is an `Observation` with the original byte offset, width, and decoded value. `signal(report, "pe.dll")`, `signal(report, "pe.large_address_aware")`, and `signal(report, "pe.relocations_stripped")` inspect COFF characteristic bits `0x2000`, `0x0020`, and `0x0001`. They return `present` or `absent` for parsed PE headers and `not_applicable` for ELF. These are declared header values: timestamps can be forged, checksums need separate validation, and flags do not prove runtime behavior. See [the PE header example](../examples/pe_header_profile.gak).

The [PE resource inventory example](../examples/pe_resource_inventory.gak) prints up to 64 resource entries and hashes file-backed payloads. The [PE resource extraction example](../examples/pe_resource_extract.gak) selects an entry by type, name, and language, then writes its payload to a new file with an explicit write grant. Neither example executes the inspected binary. Resource names are labels from the directory tree; they are not a trust signal. `resource_count` returns zero when the PE has no resource directory. A malformed directory returns an error.

The [ELF note example](../examples/elf_notes.gak) prints up to 64 entries and hashes their nonempty descriptors. Notes are read in program-header order, followed by section notes not fully covered by a `PT_NOTE` range. This avoids duplicate entries in ordinary ELF files with overlapping note sections. Names ending in a NUL byte are shown without it; non-printable names are prefixed with `hex:`. The scanner bounds total note ranges to 16 MiB and entries to 100,000, and rejects truncated note records. Numeric types are raw ELF note types: their meaning depends on the owner name. A descriptor view contains only captured file bytes and does not interpret live process memory.

The [ELF core file example](../examples/elf_core_files.gak) reads the Linux `CORE`/`NT_FILE` note from an ELF `ET_CORE` image and prints up to 64 file-backed mappings. `core_file_count` returns zero if the note is absent; the remaining accessors require it. `core_file_offset_u64` multiplies the note's page offset by its page size and checks overflow. Paths are displayed as printable ASCII or lossless `hex:` bytes. A malformed mapping, missing terminator, duplicate `NT_FILE` note, or uncaptured note is an error. `core_file_index_at_address` selects the first declared half-open range containing a `u64` address; it does not prove that the corresponding file or memory is currently available. The example captures at most 512 MiB and needs an explicit read grant. The layout follows the [Linux kernel's `NT_FILE` definition](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c).

The [ELF core auxiliary-vector example](../examples/elf_core_auxv.gak) prints up to 64 `NT_AUXV` entries. `core_auxv_count` returns zero when the note is absent. Indexed access and `core_auxv_find_u64(report, tag)` require a present note; lookup returns the first matching tag or an error. Entries are read in note order, excluding the required `AT_NULL` terminator. Both ELF32 and ELF64 byte order are honored. Invalid length, absent or nonfinal terminator, duplicate note, and uncaptured data are errors. Values are raw metadata from the core file, not live process state. See the [Linux ELF definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/elf.h).

The [ELF core thread example](../examples/elf_core_threads.gak) reads Linux x86-64 `NT_PRSTATUS` notes in file order. It prints up to 64 thread IDs, signals, instruction pointers, stack pointers, and frame pointers. `core_thread_count` returns zero when no thread note exists. `core_thread_register_u64(report, index, name)` accepts `r15`, `r14`, `r13`, `r12`, `rbp`, `rbx`, `r11`, `r10`, `r9`, `r8`, `rax`, `rcx`, `rdx`, `rsi`, `rdi`, `orig_rax`, `rip`, `cs`, `rflags`, `rsp`, `ss`, `fs_base`, `gs_base`, `ds`, `es`, `fs`, or `gs`. Invalid record lengths and out-of-range indices are errors. This reads saved core metadata; it does not attach to or resume a process. Layout follows the [Linux `elf_prstatus` record](https://github.com/torvalds/linux/blob/master/include/linux/elfcore.h) and [x86-64 register order](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/elf.h).

The [saved instruction example](../examples/elf_core_instruction.gak) combines a thread's recorded `rip` with `formats.va_u64` and iced-x86 decoding. It reports when 15 file-backed bytes are unavailable at that address. The decoded instruction reflects the dump's saved bytes, not live execution.

The [frame-pointer backtrace example](../examples/elf_core_backtrace.gak) starts with each thread's saved `rip` and follows x86-64 `rbp` links through file-backed `PT_LOAD` bytes. It stops after 32 frames, on missing bytes, an unaligned pointer, a cycle, or a backward/implausibly large link. Return addresses are candidates, not verified call sites. Optimized programs may omit frame pointers or use a different calling convention; this is not a complete unwinder.

ELF load-segment fields are unsigned and preserve the header's declared values. In `load_flags_u64`, bit 1 means execute, bit 2 means write, and bit 4 means read. A memory size larger than the file size describes a zero-filled range, not extra file bytes. `load_index_at_address` searches declared memory ranges in program-header order, so overlapping segments resolve to the first match; an address at the exclusive end is not covered. It does not prove that bytes exist in the captured file or a live process. `load_data` validates the file-backed range before exposing bytes. Use `va` for a checked subrange at a specific virtual address. See the [runnable load-segment example](../examples/elf_load_segments.gak).

The [static triage template](../examples/binary_triage.gak) combines these APIs into a bounded PE/ELF first pass. It reports the whole-file SHA-256, format and entry bytes, dependency fingerprint, format-specific protection signals, and up to 64 sections with their file ranges and entropy. Unavailable entry bytes or section data are labeled rather than terminating the report. Writable-executable sections are counted among those shown. It reads at most 64 MiB, does not execute the target, and does not assign a malware verdict. Run it with an explicit read grant and a binary path:

```sh
galeikan run examples/binary_triage.gak --allow-read /path/to/binaries -- /path/to/binaries/sample
galeikan run examples/binary_triage.gak --engine vm --allow-read /path/to/binaries -- /path/to/binaries/sample
```

For native use, first run `galeikan check examples/binary_triage.gak --native`, then compile it. The generated executable also needs `--allow-read /path/to/binaries -- /path/to/binaries/sample` when invoked. On Windows, replace the directory and sample paths with Windows paths.

#### CLR metadata within `std.formats`

These accessors operate on the parsed CLR metadata of a PE file and fail cleanly if the required directory/table is missing or malformed. Table indices and blob lengths are bounded.

| Functions | Current purpose |
| --- | --- |
| `clr_metadata_version`, `clr_stream_count`, `clr_stream_name`, `clr_stream_rva`, `clr_stream_size`, `clr_stream_data` | Describe the metadata root and its named streams; return a bounded stream view. |
| `clr_string`, `clr_blob`, `clr_guid` | Read a value from the `#Strings`, `#Blob`, or `#GUID` heap. |
| `clr_module_name`, `clr_module_mvid` | Read the Module table's name and module version ID. |
| `clr_table_present` | Test whether a supported metadata table is present. |
| `clr_type_name`, `clr_type_namespace`, `clr_type_ref_name`, `clr_type_ref_namespace`, `clr_type_ref_full_name` | Resolve TypeDef or TypeRef names, namespaces, and nested reference names. |
| `clr_method_name`, `clr_method_owner`, `clr_method_rva`, `clr_method_signature`, `clr_method_signature_text` | Identify a MethodDef's name/declaring type, RVA, raw signature, or decoded signature text. |
| `clr_method_impl_flags`, `clr_method_flags`, `clr_method_max_stack`, `clr_method_local_sig_token` | Inspect declared method attributes, implementation flags, IL stack limit, and local-signature token. |
| `clr_method_il`, `clr_method_eh_count`, `clr_method_eh_field` | Read a bounded IL body and exception-handler clauses; these do not execute or verify managed code. |

### `std.asm`

| Functions | Current purpose |
| --- | --- |
| `entry`, `linear`, `reachable_entry`, `decode`, `decode_u64`, `reachable` | Decode the declared executable entry, a bounded linear range, or reachable x86 instructions. |
| `function_entry`, `function_reachable` | Walk reachable x86 instructions from a parsed executable entry or a `Source` offset without descending into direct call targets. The walk follows fallthrough and direct branches. |
| `ret_gadget_starts(source, bitness, max_instructions)` | Find source-relative start offsets of valid x86 instruction sequences that end exactly in a near `ret`. Accepts 16/32/64-bit decoding and at most 8 instructions per candidate. |
| `linear_source(source, offset, base_ip, bitness, count)` | Decode a fixed number of consecutive instructions from any visible `Source` offset, using `base_ip` as the first instruction address. Unlike `reachable`, it does not follow branches. |
| `count`, `at`, `next`, `size`, `offset`, `address`, `address_u64`, `target`, `target_u64`, `data_target_u64` | Navigate a `Disassembly` or `Instruction` and inspect positions, size, branch target, or data reference. |
| `text`, `mnemonic`, `flow`, `source`, `bytes` | Read formatted instruction text, mnemonic, control-flow class, origin source, or instruction bytes. |
| `register_usage_complete`, `register_reads`, `register_writes`, `flags_read`, `flags_modified` | Inspect register/flag use including implicit and conditional access where available. |
| `memory_read`, `memory_write`, `memory_usage_complete`, `implicit_stack_delta` | Identify memory reads/writes and the decoder's implicit stack-pointer increment for an instruction. Check completeness before treating a negative result as absence of memory access. |
| `memory_access_count`, `memory_access_kind`, `memory_access_segment`, `memory_access_base`, `memory_access_index`, `memory_access_scale`, `memory_access_displacement_u64`, `memory_access_displacement_i64`, `memory_access_size` | Inspect each reported memory access by zero-based index. The component accessors take `(instruction, index)`; the count takes one instruction. |
| `operand_count`, `operand_kind`, `operand_access`, `operand_register`, `operand_immediate_u64`, `operand_immediate_i64` | Inspect explicit x86 operands and their read/write role by zero-based index without parsing formatted assembly. Immediate values preserve the decoder's 64-bit bits. |
| `successors`, `call_targets`, `data_refs`, `xrefs`, `data_xrefs`, `overlap_count`, `overlap_at` | Inspect resolved branch successors, call/data references, cross-references, or overlapping decode starts. |
| `block_count`, `block_instruction`, `block_start`, `block_end`, `block_instruction_count`, `block_successors`, `block_predecessors`, `block_unresolved` | Traverse bounded basic blocks and their known outgoing or incoming edges. `block_predecessors` returns unique block-start addresses in decoded block order. |
| `block_path`, `block_dominators`, `block_natural_loop`, `block_scc` | Query a shortest path, dominator chain, natural-loop body, or strongly connected component in the decoded block graph. Results contain block-start addresses; unresolved indirect edges remain unknown. |

The decoder provides static instruction observations. Indirect control flow can remain unresolved; a reachable walk is not complete program execution.
The [process hybrid triage example](../examples/process_hybrid_triage.gak) combines a bounded live-process snapshot with executable-region decoding and heap-candidate hashing. This observes a point-in-time copy; it does not attach a debugger or track heap allocations. `iced-x86` decodes x86/x86-64 instructions from PE or ELF bytes when the target architecture matches; other CPU instruction sets need separate decoders.
`memory_read` and `memory_write` include implicit accesses such as a `push` writing to the stack or a `ret` reading it. For save/restore instructions with too many accesses to enumerate, `memory_usage_complete` is false. `implicit_stack_delta` reports byte changes for stack instructions such as `push` and `ret`; it returns zero for explicit arithmetic such as `add rsp, 8`, so it is not a full stack-balance analysis. See the [instruction-effects example](../examples/instruction_effects.gak).
Memory access kinds are `read`, `write`, `cond_read`, `cond_write`, `read_write`, `read_cond_write`, or `none`. Segment/base/index are lowercase register names or an empty string when absent; scale and size are `i64`, and size zero means unknown or variable. The `_u64` accessor preserves the decoder's raw displacement bits: `-8` can appear as `18446744073709551608`. The `_i64` accessor interprets the same bits as signed two's complement for readable relative offsets; a high absolute address can therefore appear negative. These are decoded address components, not resolved live memory addresses. `lea` computes an address without accessing memory, so its access count is zero. An out-of-range access index is an error.
Explicit operand kinds are `register`, `memory`, `immediate`, `near_branch`, or `far_branch`. `operand_register` accepts only a register operand. The immediate accessors accept only an immediate operand, including sign-extended immediates; `_i64` interprets the same 64-bit bits as two's complement. For an unsigned 8-bit immediate such as `0xff`, `_i64` returns 255; for an 8-bit immediate sign-extended to 64 bits, it returns -1. Branch targets remain available through `target_u64`. Implicit register or memory effects do not increase `operand_count`; use the usage and memory-access functions for those. See [the operand example](../examples/instruction_operands.gak).
`operand_access` returns `none`, `read`, `cond_read`, `write`, `cond_write`, `read_write`, `read_cond_write`, or `no_mem_access`. The last value applies to a memory-shaped operand used only to compute an address, such as the source of `lea`; it does not imply a memory read. Operand roles describe explicit operands only, so implicit stack and flag effects still require the separate usage functions.
`block_predecessors(disassembly, index)` includes only edges between decoded blocks; indirect or external jumps cannot appear as known incoming edges. It includes self-loops and returns an empty list for a block with no known incoming edge. See the [runnable CFG example](../examples/cfg_predecessors.gak).
`block_scc(disassembly, index)` returns every decoded block mutually reachable with the selected block, in decoded block order. It can expose irreducible cycles that `block_natural_loop` does not describe. A one-block result is not by itself evidence of a loop; inspect its successors for a self-edge. Unknown indirect edges may make a component appear smaller than the real runtime cycle.
`ret_gadget_starts` scans at most 1 MiB of the visible `Source` and returns at most 10,000 sorted candidate offsets. It accepts only sequences with straight-line instructions before a near `ret` (`C3` or `C2 imm16`). Overlapping decodes are possible; offsets may point into data. It does not prove that a candidate is executable, reachable, or useful as a ROP gadget. Use [`examples/ret_gadget_starts.gak`](../examples/ret_gadget_starts.gak) for a small static example.
Pass a returned offset to `linear_source` to inspect the instructions. Offsets from a `Source` view are relative to that view; choose `base_ip` from a trusted file-to-address mapping when a real virtual address is needed. `linear_source` accepts 1–10,000 instructions and fails if the selected span ends early.
`function_reachable(source, offset, base_ip, bitness, max_instructions)` and `function_entry(format, max_instructions)` are intraprocedural approximations. A direct call target is excluded, but a jump to another function (including a tail call) can still be followed. Results remain bounded by the supplied instruction limit and source/entry range.
For these two functions, basic-block successors also omit direct call targets while preserving the call's fallthrough edge. Instruction-level `successors` still reports the decoded call target, so call references remain inspectable.

### `std.process`

| Functions | Current purpose |
| --- | --- |
| `self_pid`, `parent_pid`, `children`, `thread_ids`, `executable`, `modules` | Identify the current/target process, its parent/children/threads, executable, and loaded module paths where the OS exposes them. |
| `regions`, `images`, `readable_regions`, `writable_regions`, `executable_regions`, `non_image_executable_regions`, `wx_regions` | Enumerate mappings or filter by image backing and memory permissions, including executable non-image mappings and writable/executable mappings. |
| `heap_candidates` | Select readable and writable, non-image-backed mappings classified as heap, anonymous, or private. These are **candidate regions**, not confirmed allocator objects or a heap dump. |
| `count`, `mapped_bytes`, `at`, `locate`, `locate_u64` | Count regions, sum their mapped sizes as `u64`, index one, or locate a mapping containing an address. |
| `added_regions`, `removed_regions`, `changed_regions` | Compare two `Regions` snapshots from one PID and return the later additions, earlier removals, or later mappings whose access, label, image status, or sharing changed. |
| `pid`, `start`, `start_u64`, `end`, `end_u64`, `size`, `size_u64`, `access`, `label`, `kind`, `sharing`, `image_backed` | Inspect a region's owner, address interval, extent, access flags, label, kind, sharing classification, or image status. Prefer unsigned address and size accessors when signed `i64` cannot represent the range. |
| `offset`, `offset_u64`, `address`, `address_u64` | Translate between a region-relative offset and address. |
| `reference`, `resolve`, `advance_ref` | Create a checked region reference for an address, resolve it back to `u64`, or move it within the same region by a signed delta. References encode the region label, PID, start, and offset; resolving checks that prefix and the current range. |
| `named_ref`, `resolve_named_ref`, `advance_named_ref` | Bind a 1–64 character ASCII identifier to a checked region reference, resolve it by name, or move it while retaining that name. A mismatched name or region fails. |
| `snapshot`, `snapshot_u64`, `snapshot_region`, `snapshot_ref`, `snapshot_at`, `snapshot_at_u64` | Capture a bounded process-memory range as a `Source`, by PID/address, region, or reference. |
| `compare_region(region, baseline, offset, max_differences)` | Read the current bytes at a region-relative offset and return a `Diff` against a saved `Source` baseline. The baseline length determines the read length. |
| `hunt_region(region, pattern, offset, length)` | Search a readable region and return region-relative matching `Offsets`. `pattern` accepts `bytes`, UTF-8 text, or a `hex:` string with masked bytes. |
| `hunt_regions(regions, pattern, per_region, total)` | Search readable regions in order, limiting both each region and the aggregate bytes; return absolute match addresses as `List<u64>`. All regions must belong to one process. |
| `pointer_refs_u32`, `pointer_refs_u64` | Search a readable region for a little-endian 32- or 64-bit pointer value and return region-relative `Offsets`, including unaligned matches. Values are matched, not dereferenced. |
| `pointer_refs_regions_u32`, `pointer_refs_regions_u64` | Search readable regions for the pointer value with per-region and total byte limits; return absolute addresses as `List<u64>`. |
| `read_pointer_u32`, `read_pointer_u64` | Read a little-endian 32- or 64-bit pointer value at a region-relative offset and return `u64`. This does not follow the pointer. |
| `pointer_chain_u32`, `pointer_chain_u64` | Follow 0–32 pointer dereferences from an absolute `u64` address through a `Regions` collection; return the starting address and each resolved address as `List<u64>`. |
| `pointer_path_u32`, `pointer_path_u64` | Follow 0–32 dereferences, adding each signed field offset before its read. Return the starting address and resolved addresses as `List<u64>`. Reject cycles, out-of-range addresses, and unmapped targets. |

Process searches accept patterns of 1–4096 bytes; masked patterns are limited to 64 bytes. Each scan is limited to 16 MiB and 10,000 matches. Multi-region scans apply a 16 MiB aggregate cap in addition to the per-region cap. Pointer paths require every read and resolved target to remain mapped in the same authorized process. Mapping enumeration is not a snapshot of an entire process; regions can change between lookup and read, and permission grants do not override OS access controls.

The six `snapshot*` calls accept Python-provided PID, address, offset, reference, and length values in AST, VM, and native execution. Native builds request or check the required `i64`, `u64`, or `str` type before reading memory. The usual `process.inspect` declaration, `--allow-process` grant, and `python.exec`/`--allow-python` pair are still required.

The `regions` family, `at`/`locate`, address/offset and checked-reference operations, `read_pointer_u32`/`read_pointer_u64`, and pointer-chain/path operations also accept Python-provided scalar arguments where their signatures call for them. `pointer_path_u32` and `pointer_path_u64` accept a Python `List<i64>` of field offsets. These values are type-checked before the process operation; Python cannot supply a `Region` or `Regions` object through the bridge.

`hunt_region` and `hunt_regions` accept Python-provided text or bytes as patterns in native builds, selecting the matching search implementation at runtime. Python-provided `u64` pointer targets and `i64` scan limits also work for the pointer-reference searches. Unsupported pattern types fail before memory is scanned; the existing process grants, byte limits, and match limits still apply.

The region comparison functions match mappings by exact start address and size. If a mapping splits or merges, the old ranges appear as removed and the new ranges as added; `changed_regions` covers only a matching range with different metadata. Results keep the input snapshot order and are capped at 50,000 regions. Both snapshots must belong to the same granted PID. These functions compare mapping metadata only; they do not compare bytes, track allocations, or attach a debugger.

`compare_region` is the byte-level counterpart for one live region. It requires `process.inspect` and an authorized PID, reads 1–1,048,576 bytes, preserves both the baseline and current `Source` in the resulting `Diff`, and limits reported offsets to 10,000. A baseline recovered from a mixed Python/Galeikan `Result` works in all four execution modes, including the native compiler, after a runtime Source check. The caller must supply a baseline captured for the same address; Galeikan cannot infer that association from arbitrary `Source` values. Process memory may change during the read, so this is not an atomic debugger snapshot. See the [live region comparison example](../examples/process_region_compare.gak).

The checked reference form is useful when a raw address is hard to remember. The reference below is tied to the selected mapping and can be resolved only against a matching region:

```galeikan
requires { process.inspect }
import std.process

let maps = process.regions(process.self_pid())
if process.count(maps) > 0 {
    let region = process.at(maps, 0)
    let address = process.start_u64(region)
    let key = process.reference(region, address)
    print key
    print process.resolve(region, key) == address
    let entry = process.named_ref(region, "entry_point", address)
    print process.resolve_named_ref(region, "entry_point", entry) == address
}
```

Run the [runnable example](../examples/process-reference.gak) with `galeikan run examples/process-reference.gak --allow-process self`. A reference describes a mapping at the time of enumeration; it is not a durable pointer across process restarts or remapping.

### `std.net`

| Functions | Current purpose |
| --- | --- |
| `exchange`, `datagram` | Send and receive bounded TCP or UDP data with timeout and destination grant checks. |
| `cidr_contains(cidr, ip) -> bool` | Check an IPv4 or IPv6 address against a CIDR range without DNS or a network grant. Invalid addresses and prefixes fail explicitly; different address families return `false`. Available in AST, VM, and native code. |
| `resolve(host, port, timeout_ms) -> List<str>` | Resolve an authorized host into sorted, unique numeric endpoints (up to 32 addresses). Literal IP addresses skip DNS; timeouts and pending lookups are bounded. No connection is opened. |
| `probe(host, port, timeout_ms) -> str` | Open and immediately close one authorized TCP connection without sending application data; return the connected numeric peer. Fail on refusal or timeout. See [tcp_connect_check.gak](../examples/tcp_connect_check.gak). |
| `fetch`, `request` | Perform bounded HTTP retrieval or a request with explicit method/body/headers. |
| `status`, `body`, `headers` | Read an `HttpResponse` status, bounded response body, or all values of a named header. |
| `header_count`, `header_name`, `header_value` | Enumerate every response header in arrival order by checked index; duplicate names remain separate entries. |

Network arguments may come directly from a local `py.*` module in AST, VM, and native execution. The native compiler checks Python-provided hosts, URLs, methods, header lists, ports, timeouts, and byte limits against the required Galeikan types. TCP/UDP payloads and HTTP request bodies accept Python text or bytes after a runtime type check. Effectful network operations require the same `net.connect` declaration and destination grant in every engine; `cidr_contains` is a pure local calculation. Using Python also requires `python.exec` and `--allow-python`.

### `std.audit`, `std.lab`, `std.iter`, `std.list`, `std.result`, `std.cli`, `std.syscall`

| Module and functions | Current purpose |
| --- | --- |
| `audit.bound`, `audit.expect` | Create a `Finding` from a bounded or expected numeric observation. |
| `audit.hunt`, `audit.signal` | Produce a finding from a byte-pattern match or a file-format signal. |
| `audit.passed`, `audit.failed` | Test the outcome of a `Finding`. |
| `lab.mutate` | Generate a bounded list of immutable `Source` variants using bit flips, byte/integer boundaries, truncation, insertion, or deletion. |
| `iter.range` | Produce a bounded integer-offset range for iteration. |
| `list.count`, `list.append`, `list.concat`, `list.contains`, `list.index_of` | Count, immutably append to, concatenate, search, or find the first index in homogeneous flat lists. `index_of` returns `-1` when absent. |
| `result.ok`, `result.fail` | Construct a successful or failed `Result`. |
| `result.is_ok`, `result.is_error`, `result.message`, `result.recover` | Test a `Result`, read its failure message, or use a fallback value. |
| `cli.count`, `cli.arg`, `cli.int` | Count and read program arguments, including checked `i64` parsing. |
| `syscall.call` | Invoke a Linux x86-64 system call after `--allow-syscall`; this bypasses the safety expectations of ordinary built-ins and is for controlled local experiments only. |

On Linux x86-64, `syscall.call` accepts a Python-provided `i64` syscall number and a Python-provided homogeneous `List<i64>` or `List<u64>` of up to six arguments in AST, VM, and native execution. The native compiler checks the list type before invoking the syscall. The source must declare both `syscall.raw` and `python.exec` when Python is used, and execution requires both `--allow-syscall` and `--allow-python`.

## Effects and grants reference

| Source effect | CLI grant | Scope and limit |
| --- | --- | --- |
| `file.read` | `--allow-read <directory>` | Authorizes built-in file reads rooted at the granted directory. |
| `file.write` | `--allow-write <directory>` | Authorizes creation of new binary or UTF-8 text files under the granted directory. No overwrite; 512 MiB per write. |
| `net.connect` | `--allow-connect <host:port>` | Authorizes the matching network destination for bounded TCP/UDP/HTTP operations. |
| `process.inspect` | `--allow-process <pid\|self>` | Authorizes supported inspection of the specified process; OS permissions still apply. |
| `python.exec` | `--allow-python <executable>` | Starts a compatible external Python worker with that user's normal OS authority. |
| `case.write` | `--case <output.json>` | Records a case in AST/VM execution. Native executables reject `--case` until full archive export is implemented. |
| `syscall.raw` | `--allow-syscall` | Permits unrestricted Linux x86-64 system calls; use only for controlled experiments. |

For version 3 cases, `verify-case` checks that the case effect list matches the archived program and that captured Galeikan source modules and Python modules match the program's module and import paths. It also checks blob hashes and Source lineage. These checks detect internal inconsistencies; they do not prove authorship or that archived source text produced the archived bytecode.

For a research workflow, document the exact grants beside the script, set finite byte/time limits, preserve the source hashes, and test all intended engines. `check` is a parser/type preflight, not an execution or sandbox proof.

Python module calls use a persistent worker. A module raising `SystemExit` produces a call error rather than stopping the worker, so later calls can continue. A malformed response without a terminating newline is reported as a protocol error.

Native programs can print, store, and pass Python call results or module values without a result annotation. The worker identifies `i64`, `u64`, `bool`, `str`, `bytes`, and flat homogeneous lists of those types; empty lists print as `[]`. Python `bytes`, `bytearray`, and `memoryview` results all map to Galeikan `bytes`, including mixed byte-like values in a `List<bytes>`. A byte-like result is limited to 500,000 bytes. Values that cannot be represented in this set fail with a Python call error. Native arithmetic, bitwise operations, shifts, comparisons, string concatenation, and string/byte equality on two dynamic Python values check their types at runtime. `len(value)`, `value[index]`, `value[start:end]`, and `for item in value` work on dynamic Python lists, text, and bytes; text indices and slice bounds count Unicode characters. A dynamic `for` loop rejects more than 100,000 items. `assert(condition, message)` and `std.iter.range(start, end, step)` accept Python-provided values with runtime checks for their required `bool`, `str`, and `i64` types. The `i64(value)` and `u64(value)` conversions also accept dynamic Python integers and reject out-of-range values. A dynamic value assigned to a typed binding is checked against that type; a mutable dynamic binding rejects incompatible reassignment. Explicit annotations such as `let count: i64 = helper.count()` remain useful for checking the result at the call site.

Native builds also evaluate unary negation, bitwise not, and boolean not on untyped Python results with runtime type checks. Python-provided booleans work in `if` and `while` conditions and short-circuit `and`/`or` expressions; a skipped operand is not called.

An `if` expression may mix a Python-provided result with a compatible Galeikan value. In a native executable, the selected static value is boxed as a dynamic Python-compatible result at the branch boundary; this supports documented scalar and flat-list bridge types.

The same branch conversion applies to `match` results. A statically typed subject requires patterns of the same scalar type. An untyped Python subject may use `i64`, `u64`, `bool`, `str`, and `bytes` patterns together: a different runtime type skips that arm, and non-scalar subjects fail. Python-provided values can also appear in result expressions. Bytecode bundles built with this rule use GAKB format version 25; older supported bundles remain readable.

List literals can mix untyped Python results with Galeikan values when every runtime element is the same supported scalar type (`i64`, `u64`, `bool`, `str`, or `bytes`). Native builds check the elements at runtime and reject mixed types and nested lists, matching the interpreter and VM.

Native `std.list` operations also accept untyped Python-provided flat lists. `count`, `append`, `concat`, `contains`, and `index_of` work with Python values and compatible Galeikan scalars or lists. Operations that produce a list keep it immutable; element types are checked at runtime and results remain bounded to 100,000 elements. The Python bridge's flat scalar-list restriction still applies.

Native `result.ok` can wrap an untyped Python scalar or supported flat list, and `result.fail` accepts Python text. `result.recover` accepts compatible mixed Python/Galeikan values. Assigning a dynamic successful Result to `Result<T>` checks its runtime type and makes a separate typed Result; a mismatch in a local binding can be captured by a Result-returning function. A mismatch in that function's returned Result is a return-type error and stops the program, as it does in AST and VM.

When `if` or `match` returns `Result` values from both Python and Galeikan branches, native execution converts the selected static success payload to the bridge representation. An error branch retains its original message. This applies to bridge-supported scalar values and flat lists; it does not make arbitrary native objects transferable to Python.

For example, `Result<Source>` may share an `if` or `match` expression with a Python-backed `Result` in all execution modes. A failed branch keeps its error message; a successful Source remains available through `result.recover` or a checked `Result<Source>` binding. Native binary, format, disassembly, hunt, and lab mutation functions accept a recovered dynamic Source after a runtime type check. Four-mode tests cover binary transformations, ELF probing, PCAP access, x86 decoding, linear disassembly, search, and mutation. `binary.extract`, `binary.crc32`, and `binary.histogram` also dispatch between dynamic Source and Python bytes at runtime. Wrong types and extraction outside the visible range fail. `len`, indexing, and iteration work too. This uses a native internal tag only: Source is not a Python-call argument or return type in the worker protocol. Other non-bridge native success payloads are not yet supported in mixed dynamic Results.

The same conversion applies when reassigning a mutable Python-backed `Result` variable to a Galeikan `result.ok` value. An untyped `Result` variable may hold different bridge-supported success payload types over time; `result.fail` retains its error message. Typed function returns and `?` propagation can consume mixed branches when their declared type matches the selected payload.

For `var outcome = result.fail("reason")`, the native compiler keeps the unannotated `Result` open to later supported scalar and flat-list success values. This uses the bridge's internal value representation without executing Python or requiring `--allow-python`. A failed `Result` may be returned or assigned as a typed `Result<T>` even when `T` is outside the bridge's value set; a successful value of the wrong type fails at that boundary.

Struct and class constructors check Python-provided values against the declared field types. For a direct Python call, native compilation requests the expected field type from the bridge; a value stored in an untyped binding is checked when passed to the constructor. A mismatched value stops execution rather than placing an invalid payload in the object.
