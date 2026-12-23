#!/bin/sh
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/wifi-address-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
for mode in dhcp static invalid_gateway invalid_address invalid_mask; do
  flags=""
  case "$mode" in
    static) flags="-DTEST_STATIC" ;;
    invalid_gateway) flags="-DTEST_STATIC -DTEST_INVALID_GATEWAY" ;;
    invalid_address) flags="-DTEST_STATIC -DTEST_INVALID_ADDRESS" ;;
    invalid_mask) flags="-DTEST_STATIC -DTEST_INVALID_MASK" ;;
  esac
  # flags contains only the fixed options selected above.
  ${CXX:-c++} -std=c++17 -Wall -Wextra $flags "$tools_dir/test_wifi_address.cpp" -o "$tmp/test"
  "$tmp/test"
done