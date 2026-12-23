// Host regression tests. Run with: sh tools/test_dns_host.sh
// firmware_dns.inc is generated directly from src/main.cpp on every run.
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <deque>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;
struct IPAddress {
  uint32_t value = 0;
  IPAddress(uint32_t v = 0) : value(v) {}
  bool operator!=(const IPAddress& other) const { return value != other.value; }
  bool operator==(const IPAddress& other) const { return value == other.value; }
};
struct Datagram { IPAddress ip; uint16_t port; Bytes bytes; };
struct WiFiUDP {
  std::deque<Datagram> received;
  std::vector<Datagram> sent;
  Datagram writing{};
  bool beginOk = true, endOk = true, shortWrite = false;
  int parsePacket() const { return received.empty() ? 0 : (int)received.front().bytes.size(); }
  IPAddress remoteIP() const { return received.front().ip; }
  uint16_t remotePort() const { return received.front().port; }
  int read(uint8_t* out, size_t size) {
    auto packet = received.front(); received.pop_front();
    size_t n = std::min(size, packet.bytes.size());
    std::memcpy(out, packet.bytes.data(), n);
    return (int)n;
  }
  bool beginPacket(IPAddress ip, uint16_t port) {
    writing = {ip, port, {}}; return beginOk;
  }
  size_t write(const uint8_t* data, size_t n) {
    if (shortWrite && n) --n;
    writing.bytes.assign(data, data + n); return n;
  }
  bool endPacket() { if (endOk) sent.push_back(writing); return endOk; }
};
static WiFiUDP dnsServer, upstreamCli;
static IPAddress upstreamDns(0x09090909);
static uint32_t nowMs = 0, randomValue = 0x1234;
static uint32_t millis() { return nowMs; }
static uint32_t esp_random() { return randomValue; }
// read() consumes the mocked datagram, including any truncated remainder.
static void clearUdpRx(WiFiUDP&) {}

#include "firmware_dns.inc"

static int checks = 0;
#define CHECK(expr) do { ++checks; if (!(expr)) throw std::runtime_error( \
  std::string(__func__) + ":" + std::to_string(__LINE__) + ": " #expr); } while (0)

static void reset() {
  for (auto& entry : dnsResponseCache) entry = DnsCacheEntry{};
  for (auto& entry : pendingDns) entry = PendingDnsQuery{};
  nextDnsCacheEntry = 0; dnsCacheHits = 0; nowMs = 0; randomValue = 0x1234;
  dnsServer = WiFiUDP{}; upstreamCli = WiFiUDP{};
  upstreamDns = IPAddress(0x09090909);
}
static Bytes query(uint16_t id = 0x4321) {
  return {uint8_t(id >> 8), uint8_t(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
          3, 'w', 'w', 'w', 7, 'E', 'x', 'a', 'm', 'p', 'l', 'e',
          3, 'C', 'O', 'M', 0, 0, 1, 0, 1};
}
static void put16(Bytes& b, size_t at, uint16_t v) { b.at(at) = v >> 8; b.at(at + 1) = v; }
static void appendRecord(Bytes& b, uint32_t ttl, uint16_t type = 1) {
  b.insert(b.end(), {0xc0, 0x0c, uint8_t(type >> 8), uint8_t(type), 0, 1,
                     uint8_t(ttl >> 24), uint8_t(ttl >> 16), uint8_t(ttl >> 8), uint8_t(ttl),
                     0, 4, 1, 2, 3, 4});
}
static Bytes answer(const Bytes& q, uint32_t ttl = 60) {
  Bytes r = q; r[2] = 0x81; r[3] = 0x80; r[7] = 1;
  appendRecord(r, ttl); return r;
}
static bool cached(const Bytes& q, const Bytes& r, int qend = -1) {
  if (qend < 0) qend = (int)q.size();
  storeCachedDnsResponse(q.data(), (int)q.size(), qend, r.data(), (int)r.size());
  return dnsResponseCache[(nextDnsCacheEntry + DNS_CACHE_ENTRIES - 1) % DNS_CACHE_ENTRIES].valid;
}
static int lookup(const Bytes& q, Bytes& out, int qend = -1) {
  if (qend < 0) qend = (int)q.size();
  out.resize(DNS_CACHE_RESPONSE_SIZE);
  return findCachedDnsResponse(q.data(), (int)q.size(), qend, out.data());
}

static void parser_tests() {
  reset(); Bytes q = query(); char name[256] = {}; uint16_t type = 0; int end = 0;
  CHECK(parseQuery(q.data(), (int)q.size(), name, &type, &end) == 11);
  CHECK(std::string(name) == "example.com"); CHECK(type == 1); CHECK(end == (int)q.size());
  for (int n = 0; n < (int)q.size(); ++n)
    CHECK(parseQuery(q.data(), n, name, &type, &end) == 0);
  Bytes bad = q; bad[12] = 0xc0;
  CHECK(!parseQuery(bad.data(), (int)bad.size(), name, &type, &end));
  bad[12] = 0x40; CHECK(!parseQuery(bad.data(), (int)bad.size(), name, &type, &end));
  bad = q; bad[12] = 63; CHECK(!parseQuery(bad.data(), (int)bad.size(), name, &type, &end));
  bad = Bytes(12, 0); bad.insert(bad.end(), {0, 0, 1, 0, 1});
  CHECK(!parseQuery(bad.data(), (int)bad.size(), name, &type, &end)); // root
  bad = Bytes(12, 0);
  for (int i = 0; i < 4; ++i) { bad.push_back(63); bad.insert(bad.end(), 63, 'a'); }
  bad.insert(bad.end(), {0, 0, 1, 0, 1});
  CHECK(!parseQuery(bad.data(), (int)bad.size(), name, &type, &end));

  int pos = 12; CHECK(skipDnsName(q.data(), (int)q.size(), pos)); CHECK(pos == (int)q.size() - 4);
  Bytes ptr = {0, 0xc0, 0}; pos = 1; CHECK(skipDnsName(ptr.data(), 3, pos)); CHECK(pos == 3);
  ptr = {0xc0, 0}; pos = 0; CHECK(!skipDnsName(ptr.data(), 2, pos)); // self-pointer
  ptr = {0xc0}; pos = 0; CHECK(!skipDnsName(ptr.data(), 1, pos));
  ptr = {0x80, 0}; pos = 0; CHECK(!skipDnsName(ptr.data(), 2, pos));
  ptr = {2, 'x'}; pos = 0; CHECK(!skipDnsName(ptr.data(), 2, pos));
}

static void cache_ttl_tests() {
  reset(); Bytes q = query(), r = answer(q, 60), out;
  r[7] = 2; appendRecord(r, 20);
  nowMs = 100; CHECK(cached(q, r)); CHECK(dnsResponseCache[0].ttl == 20);
  Bytes other = query(0xabcd); nowMs = 5199;
  CHECK(lookup(other, out) == (int)r.size()); CHECK(out[0] == 0xab && out[1] == 0xcd);
  CHECK(dnsRead32(out.data() + q.size() + 6) == 55);
  CHECK(dnsRead32(out.data() + q.size() + 16 + 6) == 15);
  CHECK(dnsRead32(dnsResponseCache[0].response + q.size() + 6) == 60);
  CHECK(dnsCacheHits == 1);
  other[other.size() - 4] = 28; CHECK(!lookup(other, out));
  nowMs = 20100; CHECK(!lookup(q, out)); CHECK(!dnsResponseCache[0].valid);

  reset(); nowMs = 0xfffffff0u; r = answer(q, 3); CHECK(cached(q, r));
  nowMs += 2000; CHECK(lookup(q, out) == (int)r.size());
  CHECK(dnsRead32(out.data() + q.size() + 6) == 1);
  nowMs += 1000; CHECK(!lookup(q, out));
  reset(); r = answer(q, 7200); CHECK(cached(q, r)); CHECK(dnsResponseCache[0].ttl == 3600);
  nowMs = 3600000; CHECK(!lookup(q, out));
}

static void cache_validation_tests() {
  reset(); Bytes q = query(), r = answer(q), bad;
  CHECK(cacheableQuery(q.data(), (int)q.size(), (int)q.size()));
  bad = q; bad[2] = 0; CHECK(!cacheableQuery(bad.data(), (int)bad.size(), (int)bad.size()));
  bad = q; bad[5] = 2; CHECK(!cacheableQuery(bad.data(), (int)bad.size(), (int)bad.size()));
  bad = q; bad.push_back(0); CHECK(!cacheableQuery(bad.data(), (int)bad.size(), (int)q.size()));
  bad = q; bad[11] = 1; bad.insert(bad.end(), {0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0});
  CHECK(cacheableQuery(bad.data(), (int)bad.size(), (int)q.size()));
  bad[bad.size() - 5] = 0x80; CHECK(!cacheableQuery(bad.data(), (int)bad.size(), (int)q.size()));
  auto reject = [&](const Bytes& response) {
    size_t before = nextDnsCacheEntry;
    storeCachedDnsResponse(q.data(), (int)q.size(), (int)q.size(), response.data(), (int)response.size());
    CHECK(nextDnsCacheEntry == before);
  };
  bad = r; bad[2] |= 2; reject(bad); // truncated
  bad = r; bad[3] |= 3; reject(bad); // error response
  bad = r; bad[7] = 0; reject(bad);  // no answers
  bad = r; bad[13] ^= 1; reject(bad); // different question
  bad = answer(q, 0); reject(bad);
  bad = r; bad.pop_back(); reject(bad);
  bad = r; bad.push_back(0); reject(bad);
  bad = r; bad[q.size()] = 0xc0; bad[q.size()+1] = uint8_t(q.size()); reject(bad);
  bad = r; bad[7] = 17; reject(bad);
  bad = r; bad.resize(513); reject(bad);
  CHECK(cached(q, r));

  // FIFO replacement is exercised with byte-distinct questions.
  reset();
  for (size_t i = 0; i <= DNS_CACHE_ENTRIES; ++i) {
    Bytes item = q; item[13] = uint8_t('a' + i);
    CHECK(cached(item, answer(item)));
  }
  Bytes out, first = q, last = q; first[13] = 'a'; last[13] = uint8_t('a' + DNS_CACHE_ENTRIES);
  CHECK(!lookup(first, out)); CHECK(lookup(last, out) > 0);
}

static void forwarding_tests() {
  reset(); const IPAddress client(0x01020304), otherClient(0x05060708);
  Bytes q = query(), q2 = query(0x9876);
  CHECK(queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, 12345));
  CHECK(queueUpstreamDns(q2.data(), (int)q2.size(), (int)q2.size(), otherClient, 23456));
  CHECK(pendingDns[0].upstreamId == 0x1234); CHECK(pendingDns[1].upstreamId == 0x1235);
  CHECK(upstreamCli.sent.size() == 2); CHECK(upstreamCli.sent[0].ip == upstreamDns);
  CHECK(upstreamCli.sent[0].port == UPSTREAM_PORT);
  CHECK(dnsRead16(upstreamCli.sent[0].bytes.data()) == 0x1234);
  CHECK(dnsRead16(q.data()) == 0x4321);
  Bytes response = answer(q); put16(response, 0, 0x1234);
  upstreamCli.received.push_back({IPAddress(7), UPSTREAM_PORT, response});
  upstreamCli.received.push_back({upstreamDns, uint16_t(UPSTREAM_PORT + 1), response});
  Bytes wrong = response; put16(wrong, 0, 0x1111);
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, wrong});
  wrong = response; wrong[13] ^= 1;
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, wrong});
  wrong = response; wrong.resize(q.size() - 1);
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, wrong});
  wrong = response; wrong.resize(sizeof(buf) + 1);
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, wrong});
  handleDnsUpstream(); CHECK(pendingDns[0].pending); CHECK(dnsServer.sent.empty());
  // Deliver the second transaction first, preserving each client's original ID.
  Bytes r2 = answer(q2); put16(r2, 0, 0x1235);
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, r2});
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, response});
  handleDnsUpstream(); CHECK(!pendingDns[0].pending && !pendingDns[1].pending);
  CHECK(dnsServer.sent.size() == 2);
  CHECK(dnsServer.sent[0].ip == otherClient && dnsServer.sent[0].port == 23456);
  CHECK(dnsRead16(dnsServer.sent[0].bytes.data()) == 0x9876);
  CHECK(dnsServer.sent[1].ip == client && dnsServer.sent[1].port == 12345);
  CHECK(dnsRead16(dnsServer.sent[1].bytes.data()) == 0x4321);
  Bytes out; CHECK(lookup(q, out) > 0);
  upstreamCli.received.push_back({upstreamDns, UPSTREAM_PORT, response});
  handleDnsUpstream(); CHECK(dnsServer.sent.size() == 2); // duplicate ignored
}

static void forwarding_failure_tests() {
  reset(); Bytes q = query(); IPAddress client(10);
  upstreamCli.beginOk = false;
  CHECK(!queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, 10)); CHECK(!pendingDns[0].pending);
  upstreamCli.beginOk = true; upstreamCli.shortWrite = true;
  CHECK(!queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, 10)); CHECK(!pendingDns[0].pending);
  upstreamCli.shortWrite = false; upstreamCli.endOk = false;
  CHECK(!queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, 10)); CHECK(!pendingDns[0].pending);
  upstreamCli.endOk = true; randomValue = 0xffff;
  nowMs = 0xfffffff0u;
  for (size_t i = 0; i < DNS_PENDING_COUNT; ++i)
    CHECK(queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, uint16_t(100 + i)));
  CHECK(pendingDns[0].upstreamId == 0xffff); CHECK(pendingDns[1].upstreamId == 0);
  CHECK(!queueUpstreamDns(q.data(), (int)q.size(), (int)q.size(), client, 200));
  nowMs += DNS_TIMEOUT_MS - 1; handleDnsUpstream(); CHECK(dnsServer.sent.empty());
  ++nowMs; handleDnsUpstream(); CHECK(dnsServer.sent.size() == DNS_PENDING_COUNT);
  for (size_t i = 0; i < DNS_PENDING_COUNT; ++i) {
    CHECK(!pendingDns[i].pending); CHECK(dnsServer.sent[i].port == 100 + i);
    const Bytes& fail = dnsServer.sent[i].bytes;
    CHECK(fail.size() == q.size()); CHECK(dnsRead16(fail.data()) == 0x4321);
    CHECK(fail[2] == 0x81 && fail[3] == 0x82);
    CHECK(dnsRead16(fail.data() + 4) == 1 && dnsRead16(fail.data() + 6) == 0);
  }
}

int main() {
  try {
    parser_tests(); cache_ttl_tests(); cache_validation_tests(); forwarding_tests(); forwarding_failure_tests();
    std::cout << "PASS: DNS parser, cache and forwarding (" << checks << " checks)\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "FAIL: " << e.what() << '\n'; return 1;
  }
}