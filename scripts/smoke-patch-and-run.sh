#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$project_root"
cli="${GALEIKAN_CLI:-${CARGO_TARGET_DIR:-${HOME}/.cache/galeikan-script-target}/debug/galeikan}"
if [[ ! -x "$cli" ]]; then
  CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-${HOME}/.cache/galeikan-script-target}" cargo build --locked
fi

demo_dir="$(mktemp -d)"
trap 'if [[ "$demo_dir" == /tmp/* ]]; then rm -rf -- "$demo_dir"; fi' EXIT
cp examples/patch_and_run/patch_marker.gaks "$demo_dir/patch_marker.gaks"
gcc -O0 -o "$demo_dir/marker" examples/patch_and_run/marker.c
[[ "$("$demo_dir/marker")" == GALEIKAN_DEMO_OLD ]]
"$cli" check "$demo_dir/patch_marker.gaks" --native

for engine in ast vm; do
  "$cli" run "$demo_dir/patch_marker.gaks" --engine "$engine" \
    --allow-read "$demo_dir" --allow-write "$demo_dir" -- \
    "$demo_dir/marker" "$demo_dir/patched-$engine" >/dev/null
  chmod +x "$demo_dir/patched-$engine"
  [[ "$("$demo_dir/patched-$engine")" == GALEIKAN_DEMO_NEW ]]
done

"$cli" build "$demo_dir/patch_marker.gaks" >/dev/null
"$cli" exec "$demo_dir/patch_marker.gakb" \
  --allow-read "$demo_dir" --allow-write "$demo_dir" -- \
  "$demo_dir/marker" "$demo_dir/patched-bundle" >/dev/null
chmod +x "$demo_dir/patched-bundle"
[[ "$("$demo_dir/patched-bundle")" == GALEIKAN_DEMO_NEW ]]

"$cli" compile "$demo_dir/patch_marker.gaks" >/dev/null
"$demo_dir/patch_marker.gaks.native" \
  --allow-read "$demo_dir" --allow-write "$demo_dir" -- \
  "$demo_dir/marker" "$demo_dir/patched-native" >/dev/null
chmod +x "$demo_dir/patched-native"
[[ "$("$demo_dir/patched-native")" == GALEIKAN_DEMO_NEW ]]
printf 'AST, VM, bundle, native, and patched executable: passed\n'
