# Native compiler coverage audit

This is a development snapshot, not a release compatibility promise. Run from the repository root:

```sh
galeikan check path/to/example.gak --native
```

On the current tree, 90 of 103 `.gak`/`.gaks` files under `examples/` pass this native code-generation preflight. Thirteen do not. A successful `check --native` does not prove linking, runtime behavior, or AST/VM parity.

| Gap | Examples | Work needed |
| --- | --- | --- |
| Native compiler does not support the statement or effect | `splice.gak`, `section_wx.gak`, `relro_audit.gak`, `case_report.gak`, `case_lineage.gak`, `audit_hunt.gak`, `hardening_audit.gak`, `lab_mutations.gak` | Implement the corresponding native statement/effect lowering and verify observable parity. |
| Python call result needs an explicit native scalar type | `python_state.gak`, `python_bytes.gak`, `python_bridge.gak` | Define typed Python interoperability for call results and module values; test state, errors, and bytes in all engines. |
| `observe` is not a native standalone statement | `observe.gak` | Lower the statement through the file and binary APIs. |
| Package dependency cannot resolve when checked as a standalone file | `package_demo/vendor/signatures/main.gak` | Check this module in its package/project context; it is not evidence of a code-generation failure. |

For each implementation change, rerun the affected example with AST, VM, and a compiled binary on Windows and Linux where supported. Preserve bounded reads, declared effects, and runtime grants. The full 103-file scan should be repeated before claiming complete native example coverage.

Typed arithmetic now propagates its expected result type into imported Python values and calls. For example, `let score: i64 = baseline + 2` can compile when `baseline` comes from `from py.helper import threshold as baseline`. A Python call used directly in `print` still needs a typed binding first.
