# Galeikan 0.1.0 Preview 4

Galeikan is a research-oriented language for reproducible binary inspection and security workflows. The same source language uses `.gak` and `.gaks` files; either extension can run in the interpreter or be compiled where the native backend supports the program.

On Windows, the installer registers `galeikan` in the current user's PATH; open a new terminal after setup. On Debian, the command is installed at `/usr/bin/galeikan`.

The preview includes an AST interpreter, a bytecode VM, versioned `.gakb` bundles, local modules, explicit effects and permissions, a bounded binary research library, and optional Python interoperability. Native compilation currently supports a smaller x86-64 subset. Galeikan does not yet provide a full operating-system sandbox for untrusted programs.

See [Getting started](docs/quickstart.md) for commands and worked examples, the [technical reference](docs/technical.md) for current development functions and limits, the [native coverage audit](docs/native-coverage.md) for compiler support, and the [FAQ](docs/faq.md) for security boundaries. The [Preview 4 reference](docs/technical-preview4.md) remains available as a release archive. A local package built from a later source tree can contain features beyond the published Preview 4 release.
