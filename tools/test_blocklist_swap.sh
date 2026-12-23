#!/bin/sh
# Compile the firmware's blocklist swap code against a simulated filesystem.
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/blocklist-swap.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
awk '
  /^static void reopenBlocklist\(\)/ { starts++; active=1 }
  /^\/\/ ---------- OTA blocklist update/ { ends++; active=0 }
  active { print }
  END { if (starts != 1 || ends != 1 || active) exit 1 }
' "$tools_dir/../src/main.cpp" > "$tmp/firmware_swap.inc"
${CXX:-c++} -std=c++17 -Wall -Wextra ${CXXFLAGS:-} -I "$tmp" \
  "$tools_dir/test_blocklist_swap.cpp" -o "$tmp/test_blocklist_swap"
"$tmp/test_blocklist_swap"