#!/bin/sh
# Run from any directory: sh tools/test_dns_host.sh
# CXX and CXXFLAGS may be set to choose a compiler or enable sanitizers.
set -eu
tools_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
source_file="$tools_dir/../src/main.cpp"
tmp=$(mktemp -d "$tools_dir/.dns-host-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# Extract original source verbatim, failing closed if any boundary moves or is
# duplicated. This avoids maintaining a second implementation of the firmware.
awk '
  function one(pattern, text) {
    if ($0 ~ pattern) { count[text]++; print; return 1 }
    return 0
  }
  {
    one("^#define UPSTREAM_PORT ", "port")
    one("^static const uint16_t DNS_TIMEOUT_MS ", "timeout")
    one("^static const size_t DNS_CACHE_ENTRIES ", "entries")
    one("^static const size_t DNS_CACHE_QUERY_SIZE ", "query-size")
    one("^static const size_t DNS_CACHE_RESPONSE_SIZE ", "response-size")
    one("^static const size_t DNS_CACHE_TTL_FIELDS ", "ttl-fields")
    one("^static const size_t DNS_PENDING_COUNT ", "pending-count")
    one("^uint8_t buf\\[1536\\]", "buffer")
    one("^uint32_t dnsCacheHits = 0;", "hits")
    if ($0 == "struct DnsCacheEntry {") { count["state-start"]++; state = 1 }
    if ($0 ~ /^static void clearUdpRx\(/) { count["state-end"]++; state = 0 }
    if (state) print
    if ($0 ~ /^static size_t parseQuery\(/) { count["dns-start"]++; dns = 1 }
    if ($0 ~ /^static bool handleDns\(/) { count["dns-end"]++; dns = 0 }
    if (dns) print
  }
  END {
    split("port timeout entries query-size response-size ttl-fields pending-count buffer hits state-start state-end dns-start dns-end", names, " ")
    for (i in names) if (count[names[i]] != 1) {
      print "Extraction failed: expected exactly one " names[i] > "/dev/stderr"
      failed = 1
    }
    if (failed || state || dns) exit 1
  }
' "$source_file" > "$tmp/firmware_dns.inc"

${CXX:-c++} -std=c++17 -Wall -Wextra -Wno-unused-function ${CXXFLAGS:-} \
  -I "$tmp" "$tools_dir/test_dns_host.cpp" -o "$tmp/test_dns_host"
"$tmp/test_dns_host"