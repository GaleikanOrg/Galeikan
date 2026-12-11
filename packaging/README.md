# Galeikan 0.1.0 Preview 5

Galeikan is a research-oriented language for reproducible binary inspection and security workflows. The same source language uses `.gak` and `.gaks` files; either extension can run in the interpreter or be compiled where the native backend supports the program.

On Windows, the installer registers `galeikan` in the current user's PATH; open a new terminal after setup. On Debian, the command is installed at `/usr/bin/galeikan`.

The preview includes an AST interpreter, a bytecode VM, versioned `.gakb` bundles, local modules, explicit effects and permissions, a bounded binary research library, and optional Python interoperability. Native compilation currently supports a smaller x86-64 subset. Galeikan does not yet provide a full operating-system sandbox for untrusted programs.

See [Getting started](../docs/quickstart.md) for commands and the complete inspect-patch-run workflow, the [technical reference](../docs/technical.md) for current functions and limits, the [native coverage audit](../docs/native-coverage.md) for compiler support, the [FAQ](../docs/faq.md) for security boundaries, and the [Preview 5 release notes](../docs/release-notes-preview5.md) for changes since Preview 4.
