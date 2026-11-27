# Native compiler coverage audit

This is a development snapshot, not a release compatibility promise. Run from the repository root:

```sh
galeikan check path/to/example.gak --native
```

On the current tree, 98 of 107 `.gak`/`.gaks` files under `examples/` pass this native code-generation preflight. Nine do not. A successful `check --native` does not prove linking, runtime behavior, or AST/VM parity.

| Gap | Examples | Work needed |
| --- | --- | --- |
| Native compiler does not support the statement or effect | `splice.gak`, `section_wx.gak`, `relro_audit.gak`, `case_report.gak`, `case_lineage.gak`, `audit_hunt.gak`, `hardening_audit.gak`, `lab_mutations.gak` | Implement the corresponding native statement/effect lowering and verify observable parity. |
| Package dependency cannot resolve when checked as a standalone file | `package_demo/vendor/signatures/main.gak` | Check this module in its package/project context; it is not evidence of a code-generation failure. |

For each implementation change, rerun the affected example with AST, VM, and a compiled binary on Windows and Linux where supported. Preserve bounded reads, declared effects, and runtime grants. The full 107-file scan should be repeated before claiming complete native example coverage.

Typed arithmetic propagates its expected result type into imported Python values and calls. For example, `let score: i64 = baseline + 2` can compile when `baseline` comes from `from py.helper import threshold as baseline`. A direct Python call or module value in `print` now infers supported result types; storing or further using a Python result still needs a declared Galeikan type.
