// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://c3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <time.h>
#include <WiFiUdp.h>
#if !defined(ESP8266)
  #include <esp_random.h>
#endif
#include <LittleFS.h>
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#if defined(ESP8266)
  #include <ESP8266WiFi.h>         // the ESP8266 core has no WiFi.h
  #include <ESP8266WebServer.h>    // the ESP8266 core has no WebServer.h
  #include <ESP8266HTTPClient.h>   // the ESP8266 core has no HTTPClient.h
  #include <ESP8266mDNS.h>
  #include <Updater.h>             // firmware OTA (the ESP8266 core ships Updater.h, not Update.h)
  #include "prefs_shim.h"          // EEPROM-backed stand-in for the NVS "Preferences" API
  typedef ESP8266WebServer WebServer;   // the ESP8266 class carries a different name
  #define UPDATE_SIZE_UNKNOWN ((size_t)0xFFFFFFFF)   // the ESP8266 Updater.h doesn't define it
#else
  #include <WiFi.h>
  #include <WebServer.h>
  #include <HTTPClient.h>        // remote blocklist fetch
  #include <ESPmDNS.h>
  #include <Update.h>           // firmware OTA
  #include <Preferences.h>      // NVS store for provisioned WiFi creds
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
#endif
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)

// ---- config ----
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 9, 9, 9, 9                    // Quad9
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
static const IPAddress UPSTREAM(UPSTREAM_IP);   // compile-time fallback
static IPAddress upstreamDns;          // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const uint16_t DNS_TIMEOUT_MS = 1500;
static const size_t DNS_CACHE_ENTRIES = 8;
static const size_t DNS_CACHE_QUERY_SIZE = 300;
static const size_t DNS_CACHE_RESPONSE_SIZE = 512;
static const size_t DNS_CACHE_TTL_FIELDS = 16;
static const size_t DNS_PENDING_COUNT = 8;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
// Overridable from build_flags (see platformio.ini): the ESP8266 gets a 1 MB app slot
// and ~80 KB of RAM, so it runs with a smaller index, cache and client/custom tables.
#ifndef INDEX_ENTRIES
#define INDEX_ENTRIES 4096   // 20 KB first-level flash index
#endif
#ifndef CACHE_SIZE
#define CACHE_SIZE 256       // must be power of 2
#endif
// MAX_RANGE must stay >= ceil(numHashes / INDEX_ENTRIES): inFlash() clamps the bucket
// it scans to MAX_RANGE hashes, so a smaller MAX_RANGE silently misses hashes that
// land in an overfull bucket. The default 112,556-domain list over INDEX_ENTRIES
// buckets is ~110 hashes/bucket, so MAX_RANGE=256 has headroom.
#ifndef MAX_RANGE
#define MAX_RANGE 256        // max hashes per index bucket (fine up to ~1M hashes; flash holds far fewer)
#endif

// ---- globals ----
WiFiUDP dnsServer, upstreamCli;
WebServer web(80);
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)
uint32_t dnsCacheHits = 0;
static uint32_t lastDnsMs = 0;
static bool receivedDns = false;
static const size_t QUERY_LOG_CAPACITY = 8;
struct QueryLogEntry { char domain[250]; uint32_t when; bool blocked; };
static QueryLogEntry queryLog[QUERY_LOG_CAPACITY];
static size_t queryLogNext = 0, queryLogCount = 0;
static bool queryLogEnabled = false;
static void clearQueryLog() { memset(queryLog, 0, sizeof(queryLog)); queryLogNext = queryLogCount = 0; }
static void recordQuery(const char* domain, bool blocked) {
  if (!queryLogEnabled) return;
  QueryLogEntry& entry = queryLog[queryLogNext];
  memset(entry.domain, 0, sizeof(entry.domain));
  for (size_t i = 0; i + 1 < sizeof(entry.domain) && domain[i]; i++) {
    unsigned char c = (unsigned char)domain[i];
    entry.domain[i] = c >= 32 && c <= 126 ? (char)c : '?';
  }
  entry.when = millis(); entry.blocked = blocked;
  queryLogNext = (queryLogNext + 1) % QUERY_LOG_CAPACITY;
  if (queryLogCount < QUERY_LOG_CAPACITY) queryLogCount++;
}

struct DnsCacheEntry {
  bool valid = false;
  uint32_t storedAt = 0;
  uint32_t ttl = 0;
  uint16_t queryLength = 0, responseLength = 0;
  uint8_t ttlCount = 0;
  uint16_t ttlOffsets[DNS_CACHE_TTL_FIELDS] = {};
  uint8_t query[DNS_CACHE_QUERY_SIZE] = {};
  uint8_t response[DNS_CACHE_RESPONSE_SIZE] = {};
};
static DnsCacheEntry dnsResponseCache[DNS_CACHE_ENTRIES];
static size_t nextDnsCacheEntry = 0;

struct PendingDnsQuery {
  bool pending = false;
  uint32_t started = 0;
  IPAddress clientIP;
  uint16_t clientPort = 0, clientId = 0, upstreamId = 0;
  uint16_t queryLength = 0, questionEnd = 0;
  uint8_t query[sizeof(buf)] = {};
};
static PendingDnsQuery pendingDns[DNS_PENDING_COUNT];
static void clearUdpRx(WiFiUDP& udp) {
#if defined(ESP8266)
  uint8_t discard[64];
  while (udp.available()) { if (udp.read(discard, sizeof(discard)) <= 0) break; }
#else
  udp.clear();
#endif
}

// first-level flash index (sorted sample hashes) + small direct-mapped cache
static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 96
#endif
#ifndef MAX_CUSTOM
#define MAX_CUSTOM 200
#endif
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen; bool banned, seenDns; String label; };
Dev clients[MAX_CLIENTS]; int numClients = 0;

String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches
uint32_t lastCheckMs = 0;
String updateStatus = "never";
static uint32_t blocklistUpdatedAt = 0; // Unix time; 0 means unknown
static const time_t MIN_VALID_TIME = 1704067200; // 2024-01-01

static void loadBlocklistTimestamp() {
  File f = LittleFS.open("/blocklist.time", "r");
  blocklistUpdatedAt = f ? (uint32_t)strtoul(f.readStringUntil('\n').c_str(), nullptr, 10) : 0;
  if (f) f.close();
  if (!LittleFS.exists("/blocklist.bin")) { blocklistUpdatedAt = 0; LittleFS.remove("/blocklist.time"); }
}
static void saveBlocklistTimestamp() {
  time_t now = time(nullptr);
  blocklistUpdatedAt = now >= MIN_VALID_TIME && (uint64_t)now <= UINT32_MAX ? (uint32_t)now : 0;
  File f = LittleFS.open("/blocklist.time", "w");
  if (f) { f.println(blocklistUpdatedAt); f.close(); }
  else { blocklistUpdatedAt = 0; LittleFS.remove("/blocklist.time"); }
}

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// Previous classic-ESP32 sketch used an active-high GPIO2 LED at 50% brightness.
// Restrict this to boards that explicitly opt in via STATUS_LED_PIN.
#ifdef STATUS_LED_PIN
static bool statusLedPwmReady = false;
static bool statusLedPortal = false;
static bool statusLedServicesReady = false;
static bool statusLedEnabled = true;
static uint8_t statusLedEffect = 0; // breathing, steady, heartbeat, off
static uint8_t statusLedBrightness = 50;
static void loadStatusLed() {
#if !defined(ESP8266)
  Preferences led;
  if (!led.begin("led", true)) return;
  statusLedEnabled = led.getBool("enabled", true);
  statusLedEffect = led.getUChar("effect", 0);
  statusLedBrightness = led.getUChar("brightness", 50);
  led.end();
  if (statusLedEffect > 3) statusLedEffect = 0;
  if (statusLedBrightness < 1 || statusLedBrightness > 100) statusLedBrightness = 50;
#endif
}
static void initStatusLed() {
  pinMode(STATUS_LED_PIN, OUTPUT);
  digitalWrite(STATUS_LED_PIN, LOW);
  statusLedPwmReady = ledcAttach(STATUS_LED_PIN, 5000, 8);
}
static void updateStatusLed() {
  const uint32_t now = millis();
  const uint32_t maxDuty = (255UL * statusLedBrightness + 50) / 100;
  uint32_t duty;
  if (!statusLedEnabled) {
    duty = 0;
  } else if (statusLedPortal) {
    uint32_t phase = now % 1500;
    duty = (phase < 150 || (phase >= 300 && phase < 450)) ? maxDuty : 0;
  } else if (!statusLedServicesReady || WiFi.status() != WL_CONNECTED) {
    duty = (now / 500) % 2 == 0 ? maxDuty : 0;
  } else if (statusLedEffect == 1) {
    duty = maxDuty;
  } else if (statusLedEffect == 2) {
    uint32_t phase = now % 1500;
    duty = (phase < 120 || (phase >= 240 && phase < 360)) ? maxDuty : 0;
  } else if (statusLedEffect == 3) {
    duty = 0;
  } else {
    const uint32_t halfPeriod = 1500;
    uint32_t phase = now % (2 * halfPeriod);
    if (phase > halfPeriod) phase = 2 * halfPeriod - phase;
    duty = maxDuty * phase * phase / (halfPeriod * halfPeriod);
  }
  if (statusLedPwmReady) ledcWrite(STATUS_LED_PIN, duty);
  else digitalWrite(STATUS_LED_PIN, duty ? HIGH : LOW);
}
#else
static void loadStatusLed() {}
static void initStatusLed() {}
static void updateStatusLed() {}
#endif

// ---------- platform shims ----------
#if defined(ESP8266)
// The ESP8266EX has no internal temperature sensor. Same name/signature as the ESP32
// core's temperatureRead() so the stats JSON is identical on both boards.
static float temperatureRead() { return 0.0f; }
#endif

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline uint64_t unpackHash(const uint8_t* b) {
  uint64_t v = 0;
  for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
  return v;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

static void buildFlashIndex() {
  if (!blocklist || numHashes == 0) return;
  for (int i = 0; i < INDEX_ENTRIES; i++) {
    uint32_t pos = (uint32_t)((uint64_t)i * (numHashes - 1) / (INDEX_ENTRIES - 1));
    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }
  for (int i = 0; i < CACHE_SIZE; i++) cacheValid[i] = 0;
}

static bool inFlash(uint64_t h) {
  if (numHashes == 0) return false;
  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last  = unpackHash(blIndex[INDEX_ENTRIES - 1]);
  if (h < first || h > last) return false;

  int lo = 0, hi = INDEX_ENTRIES - 2, seg = 0;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);
    if (midv < h) {
      seg = mid;
      lo = mid + 1;
    } else if (midv > h) {
      hi = mid - 1;
    } else {
      return true;
    }
  }

  uint32_t startPos = (uint32_t)((uint64_t)seg * (numHashes - 1) / (INDEX_ENTRIES - 1));
  uint32_t endPos   = (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) / (INDEX_ENTRIES - 1));
  if (endPos >= numHashes) endPos = numHashes - 1;
  uint32_t rangeCount = endPos - startPos + 1;
  if (rangeCount > (uint32_t)MAX_RANGE) rangeCount = MAX_RANGE;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  blocklist.read(rangeBuf, (uint32_t)rangeCount * HASH_BYTES);

  for (uint32_t i = 0; i < rangeCount; i++) {
    uint64_t v = unpackHash(rangeBuf + i * HASH_BYTES);
    if (v == h) return true;
    if (v > h) break;
  }
  return false;
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// Only flash results are cached: the flash list only changes via reopenBlocklist(), which
// rebuilds the index and clears the cache. Custom domains change at runtime, so they're
// checked uncached (a short linear scan) to avoid serving stale answers.
static bool isBlockedHash(uint64_t h) {
  if (inCustom(h)) return true;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash(h, cacheKey[slot]);
  return res;
}

static bool isBlocked(const char* domain) {
  const char* p = domain;
  while (p && *p) {
    uint64_t h = fnv40(p, strlen(p));
    if (isBlockedHash(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break; p = next;
  }
  return false;
}

// ---------- persistence ----------
static void loadCustom() {
  numCustom = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = f.readStringUntil('\n'); l.trim(); l.toLowerCase();
    if (l.length() && l.indexOf('.') > 0) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustom; i++) f.println(customDom[i]); f.close(); }
static bool addCustom(String d) {
  d.trim(); d.toLowerCase(); if (d.startsWith("www.")) d = d.substring(4);
  if (!d.length() || d.indexOf('.') < 0 || numCustom >= MAX_CUSTOM) return false;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return false;
  customDom[numCustom] = d; customHash[numCustom] = fnv40(d.c_str(), d.length()); numCustom++; saveCustom(); return true;
}
static void removeCustom(String d) {
  d.toLowerCase();
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) {
    for (int j = i; j < numCustom - 1; j++) { customDom[j] = customDom[j+1]; customHash[j] = customHash[j+1]; }
    numCustom--; saveCustom(); return;
  }
}
static bool isBannedIP(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return true; return false; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
static void saveBanned() {
  numBanned = 0;
  for (int i = 0; i < numClients && numBanned < MAX_BAN; i++) if (clients[i].banned) bannedIP[numBanned++] = clients[i].ip;
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
#if !defined(ESP8266)
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); return; }
#else
  (void)ip;   // the ESP8266 exposes no ARP table; clients are identified by IP
#endif
}
static Dev* getClient(uint32_t ip) {
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) return &clients[i];
  if (numClients < MAX_CLIENTS) {
    Dev* c = &clients[numClients++];
    c->ip = ip; c->blocked = c->allowed = c->lastSeen = 0; c->seenDns = false; c->banned = isBannedIP(ip); c->label = "";
    getMac(ip, c->mac); return c;
  }
  return nullptr;
}

// ---------- upstream resolver ----------
// Allowed lookups are forwarded to one of:
//   built-in (default) - the compile-time UPSTREAM_IP (Quad9). Independent of the LAN, which
//                        matters because this box is often the BACKUP for a Pi-hole/AdGuard
//                        that the router hands out over DHCP; forwarding there would fail
//                        exactly when the backup is needed.
//   router             - the DNS the router hands out over DHCP (else the gateway), opt-in.
//   custom             - an address set on the dashboard.
// Persisted in /upstream.cfg ("router" or an IPv4 address; absent = built-in).
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM };
static UpstreamMode upstreamMode = UP_BUILTIN;
static IPAddress    upstreamSaved;               // the custom address, when UP_CUSTOM
static const char*  upstreamSource = "built-in";
// 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop all forwarding.
static bool usableResolver(const IPAddress& ip) { return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF; }
static void upstreamApply() {
  for (size_t i = 0; i < DNS_CACHE_ENTRIES; i++) dnsResponseCache[i].valid = false;
  const IPAddress self = WiFi.localIP();
  if (upstreamMode == UP_CUSTOM) { upstreamDns = upstreamSaved; upstreamSource = "custom"; return; }
  if (upstreamMode == UP_ROUTER) {
    const IPAddress dhcp = WiFi.dnsIP(), gw = WiFi.gatewayIP();
    if ((uint32_t)dhcp != 0 && dhcp != self) { upstreamDns = dhcp; upstreamSource = "router (dhcp)"; return; }
    if ((uint32_t)gw != 0 && gw != self)     { upstreamDns = gw;   upstreamSource = "router (gateway)"; return; }
  }
  upstreamDns = UPSTREAM; upstreamSource = "built-in";
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) { upstreamSaved = ip; upstreamMode = UP_CUSTOM; }
  }
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w"); if (!f) return;
  f.println(upstreamMode == UP_ROUTER ? String("router") : upstreamSaved.toString()); f.close();
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  if (o > 4 && strncmp(out, "www.", 4) == 0) { memmove(out, out + 4, o - 3); o -= 4; }
  return o;
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1, 0,0,1,0x2C, 0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
static uint16_t dnsRead16(const uint8_t* p) { return ((uint16_t)p[0] << 8) | p[1]; }
static uint32_t dnsRead32(const uint8_t* p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void dnsWrite32(uint8_t* p, uint32_t v) {
  p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static bool skipDnsName(const uint8_t* packet, int length, int& offset) {
  while (offset < length) {
    uint8_t n = packet[offset++];
    if (!n) return true;
    if ((n & 0xC0) == 0xC0) {
      if (offset >= length || (((n & 0x3F) << 8) | packet[offset]) >= offset - 1) return false;
      offset++;
      return true;
    }
    if ((n & 0xC0) || n > 63 || offset + n > length) return false;
    offset += n;
  }
  return false;
}
static bool cacheableQuery(const uint8_t* query, int length, int questionEnd) {
  if (length > (int)DNS_CACHE_QUERY_SIZE || questionEnd < 17 || questionEnd > length ||
      query[2] != 1 || query[3] != 0 || dnsRead16(query + 4) != 1 ||
      dnsRead16(query + 6) || dnsRead16(query + 8)) return false;
  if (dnsRead16(query + 10) == 0) return length == questionEnd;
  if (dnsRead16(query + 10) != 1 || length != questionEnd + 11) return false;
  const uint8_t* opt = query + questionEnd;
  return opt[0] == 0 && dnsRead16(opt + 1) == 41 && dnsRead32(opt + 5) == 0 && dnsRead16(opt + 9) == 0;
}
static int findCachedDnsResponse(const uint8_t* query, int length, int questionEnd, uint8_t* response) {
  if (!cacheableQuery(query, length, questionEnd)) return 0;
  for (size_t i = 0; i < DNS_CACHE_ENTRIES; i++) {
    DnsCacheEntry& entry = dnsResponseCache[i];
    if (!entry.valid) continue;
    uint32_t elapsed = (uint32_t)(millis() - entry.storedAt) / 1000;
    if (elapsed >= entry.ttl) { entry.valid = false; continue; }
    if (entry.queryLength != length || memcmp(entry.query + 2, query + 2, length - 2)) continue;
    memcpy(response, entry.response, entry.responseLength);
    response[0] = query[0]; response[1] = query[1];
    for (uint8_t t = 0; t < entry.ttlCount; t++) {
      uint16_t offset = entry.ttlOffsets[t];
      dnsWrite32(response + offset, dnsRead32(entry.response + offset) - elapsed);
    }
    dnsCacheHits++;
    return entry.responseLength;
  }
  return 0;
}
static void storeCachedDnsResponse(const uint8_t* query, int queryLength, int questionEnd,
                                   const uint8_t* response, int length) {
  if (!cacheableQuery(query, queryLength, questionEnd) || length > (int)DNS_CACHE_RESPONSE_SIZE ||
      length < questionEnd || (response[2] & 0x02) || (response[3] & 15) ||
      dnsRead16(response + 6) == 0 || memcmp(query + 12, response + 12, questionEnd - 12)) return;
  int records = dnsRead16(response + 6) + dnsRead16(response + 8) + dnsRead16(response + 10);
  if (records > (int)DNS_CACHE_TTL_FIELDS) return;
  uint16_t offsets[DNS_CACHE_TTL_FIELDS];
  int count = 0, pos = questionEnd;
  uint32_t minimum = 3600;
  int answers = dnsRead16(response + 6), authority = dnsRead16(response + 8);
  for (int i = 0; i < records; i++) {
    if (!skipDnsName(response, length, pos) || pos + 10 > length) return;
    uint16_t type = dnsRead16(response + pos), rdlength = dnsRead16(response + pos + 8);
    if (pos + 10 + rdlength > length) return;
    if (type == 41) {
      if (i < answers + authority || dnsRead32(response + pos + 4) || rdlength) return;
    } else {
      uint32_t ttl = dnsRead32(response + pos + 4);
      if (!ttl || count >= (int)DNS_CACHE_TTL_FIELDS) return;
      if (ttl < minimum) minimum = ttl;
      offsets[count++] = pos + 4;
    }
    pos += 10 + rdlength;
  }
  if (pos != length || !count) return;
  DnsCacheEntry& entry = dnsResponseCache[nextDnsCacheEntry];
  nextDnsCacheEntry = (nextDnsCacheEntry + 1) % DNS_CACHE_ENTRIES;
  entry.valid = false;
  entry.queryLength = queryLength; entry.responseLength = length;
  memcpy(entry.query, query, queryLength); memcpy(entry.response, response, length);
  entry.ttlCount = count; memcpy(entry.ttlOffsets, offsets, count * sizeof(offsets[0]));
  entry.ttl = minimum; entry.storedAt = millis(); entry.valid = true;
}
// ---------- web ----------
static uint16_t allocateDnsTransactionId() {
#if defined(ESP8266)
  uint16_t id = (uint16_t)ESP.random();
#else
  uint16_t id = (uint16_t)esp_random();
#endif
  for (size_t attempt = 0; attempt <= DNS_PENDING_COUNT; attempt++, id++) {
    bool used = false;
    for (size_t i = 0; i < DNS_PENDING_COUNT; i++) {
      if (pendingDns[i].pending && pendingDns[i].upstreamId == id) { used = true; break; }
    }
    if (!used) return id;
  }
  return id;
}
static int buildServfail(const uint8_t* query, int questionEnd, uint8_t* response) {
  memcpy(response, query, questionEnd);
  response[2] = (query[2] & 0x79) | 0x80;
  response[3] = (query[3] & 0x10) | 0x80 | 2;
  response[4] = 0; response[5] = 1;
  memset(response + 6, 0, 6);
  return questionEnd;
}
static bool sendDnsResponse(IPAddress ip, uint16_t port, const uint8_t* data, size_t length) {
  if (!dnsServer.beginPacket(ip, port)) return false;
  size_t written = dnsServer.write(data, length);
  return dnsServer.endPacket() && written == length;
}
static void failPendingDns(PendingDnsQuery& transaction) {
  uint8_t response[DNS_CACHE_RESPONSE_SIZE];
  int length = buildServfail(transaction.query, transaction.questionEnd, response);
  sendDnsResponse(transaction.clientIP, transaction.clientPort, response, length);
  transaction.pending = false;
}
static bool queueUpstreamDns(const uint8_t* query, int queryLength, int questionEnd,
                             IPAddress clientIP, uint16_t clientPort) {
  PendingDnsQuery* transaction = nullptr;
  for (size_t i = 0; i < DNS_PENDING_COUNT; i++) {
    if (!pendingDns[i].pending) { transaction = &pendingDns[i]; break; }
  }
  if (!transaction) return false;

  transaction->clientIP = clientIP;
  transaction->clientPort = clientPort;
  transaction->clientId = dnsRead16(query);
  transaction->upstreamId = allocateDnsTransactionId();
  transaction->queryLength = queryLength;
  transaction->questionEnd = questionEnd;
  memcpy(transaction->query, query, queryLength);
  uint8_t outgoing[sizeof(buf)];
  memcpy(outgoing, query, queryLength);
  outgoing[0] = transaction->upstreamId >> 8;
  outgoing[1] = transaction->upstreamId;
  if (!upstreamCli.beginPacket(upstreamDns, UPSTREAM_PORT) ||
      upstreamCli.write(outgoing, queryLength) != (size_t)queryLength ||
      !upstreamCli.endPacket()) return false;
  transaction->started = millis();
  transaction->pending = true;
  return true;
}
static void handleDnsUpstream() {
  for (int budget = 0; budget < 16; budget++) {
    int size = upstreamCli.parsePacket();
    if (size <= 0) break;
    IPAddress source = upstreamCli.remoteIP();
    uint16_t sourcePort = upstreamCli.remotePort();
    int length = upstreamCli.read(buf, sizeof(buf));
    if (size > (int)sizeof(buf)) clearUdpRx(upstreamCli);
    if (length < 12 || size > (int)sizeof(buf) || source != upstreamDns || sourcePort != UPSTREAM_PORT) continue;
    uint16_t id = dnsRead16(buf);
    for (size_t i = 0; i < DNS_PENDING_COUNT; i++) {
      PendingDnsQuery& transaction = pendingDns[i];
      if (!transaction.pending || transaction.upstreamId != id) continue;
      int questionLength = transaction.questionEnd - 12;
      if (length < transaction.questionEnd ||
          memcmp(buf + 12, transaction.query + 12, questionLength) != 0) break;
      storeCachedDnsResponse(transaction.query, transaction.queryLength,
                             transaction.questionEnd, buf, length);
      buf[0] = transaction.clientId >> 8;
      buf[1] = transaction.clientId;
      sendDnsResponse(transaction.clientIP, transaction.clientPort, buf, length);
      transaction.pending = false;
      break;
    }
  }
  uint32_t now = millis();
  for (size_t i = 0; i < DNS_PENDING_COUNT; i++) {
    if (pendingDns[i].pending && (uint32_t)(now - pendingDns[i].started) >= DNS_TIMEOUT_MS)
      failPendingDns(pendingDns[i]);
  }
}
static bool handleDns() {
  bool did = false;
  for (int budget = 0; budget < 16; budget++) {
    int size = dnsServer.parsePacket();
    if (size <= 0) break;
    did = true;
    IPAddress clientIP = dnsServer.remoteIP();
    uint16_t clientPort = dnsServer.remotePort();
    if (size > (int)sizeof(buf)) { clearUdpRx(dnsServer); continue; }
    int queryLength = dnsServer.read(buf, sizeof(buf));
    if (queryLength < 13) continue;
    char domain[256]; uint16_t queryType = 0; int questionEnd = queryLength;
    size_t domainLength = parseQuery(buf, queryLength, domain, &queryType, &questionEnd);
    if (!domainLength || questionEnd > queryLength) continue;

    lastDnsMs = millis(); receivedDns = true;
    Dev* client = getClient((uint32_t)clientIP);
    if (client) { client->lastSeen = lastDnsMs; client->seenDns = true; }
    bool blocked = (client && client->banned) ||
                   (blockingOn && numHashes && isBlocked(domain));
    recordQuery(domain, blocked);
    if (blocked) {
      int responseLength = buildBlocked(questionEnd, queryType);
      totalBlocked++;
      if (client) client->blocked++;
      sendDnsResponse(clientIP, clientPort, buf, responseLength);
      continue;
    }

    totalAllowed++;
    if (cacheableQuery(buf, queryLength, questionEnd)) {
      uint8_t cached[DNS_CACHE_RESPONSE_SIZE];
      int cachedLength = findCachedDnsResponse(buf, queryLength, questionEnd, cached);
      if (cachedLength) {
        if (client) client->allowed++;
        sendDnsResponse(clientIP, clientPort, cached, cachedLength);
        continue;
      }
    }
    if (!queueUpstreamDns(buf, queryLength, questionEnd, clientIP, clientPort)) {
      uint8_t response[DNS_CACHE_RESPONSE_SIZE];
      int responseLength = buildServfail(buf, questionEnd, response);
      sendDnsResponse(clientIP, clientPort, response, responseLength);
      continue;
    }
    if (client) client->allowed++;
  }
  return did;
}

static String macStr(const uint8_t* m) { char s[18]; snprintf(s, sizeof(s), "%02x:%02x:%02x:%02x:%02x:%02x", m[0],m[1],m[2],m[3],m[4],m[5]); return String(s); }
static String jesc(const String& s) { String o; for (char ch : s) { if ((uint8_t)ch < 32) { char b[7]; snprintf(b, sizeof(b), "\\u%04x", (uint8_t)ch); o += b; } else { if (ch == '"' || ch == '\\') o += '\\'; o += ch; } } return o; }
// HTML text/attribute escaping for the setup portal. jesc() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

#include "page.h"   // dashboard HTML (PROGMEM) — see issue #6

static void handleStats() {
  uint32_t up = millis() / 1000;
  time_t wallTime = time(nullptr);
  char ut[24]; snprintf(ut, sizeof(ut), "%lud %luh %lum", up/86400, (up%86400)/3600, (up%3600)/60);
#if defined(ESP8266)
  const uint32_t ramTotal = 0;  // ESP8266 core does not expose total heap size.
  const uint32_t flashTotal = ESP.getFlashChipRealSize();
#else
  const uint32_t ramTotal = ESP.getHeapSize();
  const uint32_t flashTotal = ESP.getFlashChipSize();
#endif
  const uint32_t firmwareSize = ESP.getSketchSize();
  const uint32_t appPartitionSize = firmwareSize + ESP.getFreeSketchSpace();
  String j = "{\"ip\":\"" + WiFi.localIP().toString() + "\",\"blocked\":" + totalBlocked + ",\"allowed\":" + totalAllowed +
             ",\"domains\":" + numHashes + ",\"rssi\":" + WiFi.RSSI() + ",\"temp\":" + String(temperatureRead(), 1) +
             ",\"heap\":" + ESP.getFreeHeap() + ",\"ramTotal\":" + ramTotal +
             ",\"flashTotal\":" + flashTotal + ",\"firmwareSize\":" + firmwareSize +
             ",\"appPartitionSize\":" + appPartitionSize + ",\"uptime\":\"" + ut + "\"" +
             ",\"dns\":\"" + upstreamDns.toString() + "\",\"dnsSource\":\"" + upstreamSource + "\"" +
             ",\"upurl\":\"" + jesc(updateUrl) + "\",\"upiv\":" + updateIntervalH + ",\"upstat\":\"" + jesc(updateStatus) + "\"" +
             ",\"cacheHits\":" + dnsCacheHits +
             ",\"blocklistBytes\":" + (blocklist ? (uint32_t)blocklist.size() : 0) +
             ",\"blocklistUpdatedAt\":" + blocklistUpdatedAt +
             ",\"wallTime\":" + (wallTime >= MIN_VALID_TIME && (uint64_t)wallTime <= UINT32_MAX ? (uint32_t)wallTime : 0) +
             ",\"dnsLastSeenSeconds\":" + (receivedDns ? String((uint32_t)(millis() - lastDnsMs) / 1000) : String("null")) +
             ",\"blocking\":" + (blockingOn ? "true" : "false") +
             ",\"resumeIn\":" + (uint32_t)(!blockingOn && resumeAt ? (resumeAt - millis()) / 1000 : 0) +
             ",\"defcreds\":" + ((strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0) ? "true" : "false") +
#ifdef STATUS_LED_PIN
             ",\"ledAvailable\":true,\"ledEnabled\":" + (statusLedEnabled ? "true" : "false") + ",\"ledEffect\":" + statusLedEffect + ",\"ledBrightness\":" + statusLedBrightness +
#else
             ",\"ledAvailable\":false" +
#endif
#if !defined(ESP8266)
             ",\"wifiMulti\":true" +
#else
             ",\"wifiMulti\":false" +
#endif
             ",\"custom\":[";
  for (int i = 0; i < numCustom; i++) { j += (i ? "," : ""); j += "\"" + jesc(customDom[i]) + "\""; }
  j += "]}";
  web.send(200, "application/json", j);
}
static void handleClients() {
  String j = "{\"clients\":[";
  const uint32_t now = millis();
  for (int i = 0; i < numClients; i++) {
    Dev& c = clients[i];
    if (i) j += ',';
    j += "{\"ip\":\"" + IPAddress(c.ip).toString() + "\",\"mac\":\"" + macStr(c.mac) +
         "\",\"blocked\":" + c.blocked + ",\"allowed\":" + c.allowed +
          ",\"lastSeenSeconds\":" + (c.seenDns ? String((uint32_t)(now - c.lastSeen) / 1000) : String("null")) +
         ",\"banned\":" + (c.banned ? "true" : "false") + "}";
  }
  j += "]}";
  web.sendHeader("Cache-Control", "no-store");
  web.send(200, "application/json", j);
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// c3adblock.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "c3-adblock";
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, "text/plain", "missing CSRF header"); return false; }
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication();
  return false;
}
static void handleBan() {
  if (!requireAuth()) return;
  IPAddress ip; if (ip.fromString(web.arg("ip"))) { Dev* c = getClient((uint32_t)ip); if (c) { c->banned = !c->banned; saveBanned(); } }
  web.send(200, "text/plain", "ok");
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// Stage updates alongside the active list. Never delete the active list to make room:
// insufficient space, failed writes, and invalid downloads must leave it untouched.
static void reopenBlocklist() {
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  buildFlashIndex();
}
static size_t fsFree() {
#if defined(ESP8266)
  FSInfo i; LittleFS.info(i); return i.totalBytes - i.usedBytes;
#else
  return LittleFS.totalBytes() - LittleFS.usedBytes();
#endif
}
static bool beginBlocklistSwap(size_t expected, String& why) { // 0 = unknown size
  LittleFS.remove("/blocklist.new");
  size_t freeBytes = fsFree();
  if (expected && (freeBytes <= 16384 || expected > freeBytes - 16384)) {
    why = "insufficient filesystem space for both lists; current list kept";
    return false;
  }
  Serial.printf("[swap] incoming ~%u B, free %u B; keeping current list\n", (unsigned)expected, (unsigned)freeBytes);
  return true;
}
// Valid = non-empty, whole 5-byte entries, complete (if the size was announced), and
// strictly ascending. The ordering check rejects HTML error pages, other forks' formats
// and corrupted files, which the old "size % 5 == 0" test let through.
static bool validBlocklistFile(const char* path, size_t expectSize, String& why) {
  File f = LittleFS.open(path, "r");
  if (!f) { why = "missing"; return false; }
  size_t sz = f.size();
  if (!sz || sz % HASH_BYTES) { f.close(); why = "size " + String((unsigned)sz) + " not a multiple of 5"; return false; }
  if (expectSize && sz != expectSize) { f.close(); why = "truncated (" + String((unsigned)sz) + "/" + String((unsigned)expectSize) + " B)"; return false; }
  uint8_t b[HASH_BYTES * 100]; uint64_t prev = 0; bool first = true; size_t idx = 0;
  size_t remaining = sz;
  while (remaining) {
    size_t requested = remaining < sizeof(b) ? remaining : sizeof(b);
    int n = f.read(b, requested);
    if (n != (int)requested) { f.close(); why = "blocklist read failed"; return false; }
    remaining -= requested;
    for (int k = 0; k < n; k += HASH_BYTES, idx++) {
      uint64_t v = unpackHash(b + k);
      if (!first && v <= prev) { f.close(); why = "not a sorted blocklist (entry " + String((unsigned)idx) + ")"; return false; }
      prev = v; first = false;
    }
  }
  f.close(); return true;
}
static bool commitNewBlocklist(size_t expectSize, String& why) {   // /blocklist.new -> live
  bool ok = validBlocklistFile("/blocklist.new", expectSize, why);
  if (ok) {
    // A stale timestamp must never describe a newly installed blocklist.
    if (LittleFS.exists("/blocklist.time") && !LittleFS.remove("/blocklist.time")) {
      why = "cannot clear update timestamp; current list kept";
      LittleFS.remove("/blocklist.new");
      return false;
    }
    blocklistUpdatedAt = 0;
    if (blocklist) blocklist.close();
    // LittleFS rename replaces the destination atomically; do not remove it first.
    if (!LittleFS.rename("/blocklist.new", BLOCKLIST_PATH)) { why = "rename failed"; ok = false; }
    if (ok) saveBlocklistTimestamp();
  } else {
    LittleFS.remove("/blocklist.new");
    Serial.printf("[swap] rejected: %s (kept current list)\n", why.c_str());
    return false;
  }
  if (!ok) LittleFS.remove("/blocklist.new");
  reopenBlocklist();
  return ok;
}

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static bool upWriting = false;
static String upWhy;
static bool upAuthOk = false;
static File upFile;
static void handleUploadDone() {
  if (!upAuthOk) { web.requestAuthentication(); return; }
  web.send(upOk ? 200 : 500, "text/plain", upOk ? String("ok") : "rejected: " + upWhy);
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
  upOk = false; upWriting = false; upWhy = "";
#if defined(ESP8266)
  if (!beginBlocklistSwap(0, upWhy)) break;       // multipart file size unknown
#else
  if (!beginBlocklistSwap(web.clientContentLength(), upWhy)) break;
#endif
  upFile = LittleFS.open("/blocklist.new", "w");
  if (!upFile) { upWhy = "cannot create temporary blocklist; current list kept"; break; }
  upWriting = true;
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && upWriting && upFile.write(u.buf, u.currentSize) != u.currentSize) {
        upWriting = false; upWhy = "write failed or filesystem full; current list kept";
        upFile.close(); LittleFS.remove("/blocklist.new");
      }
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk) break;
      if (upWriting) {
        upFile.close(); upWriting = false;
        upOk = commitNewBlocklist(u.totalSize, upWhy);
      }
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk) break;
      if (upFile) upFile.close();
      upWriting = false; upOk = false; upWhy = "upload aborted; current list kept";
      LittleFS.remove("/blocklist.new");
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  f.close(); if (updateIntervalH < 1) updateIntervalH = 1;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.close();
}
static bool fetchBlocklist(String url) {
  url.trim(); if (!url.length()) { updateStatus = "no url set"; return false; }
  if (!url.startsWith("https://")) { updateStatus = "HTTPS required"; return false; }
  if (time(nullptr) < MIN_VALID_TIME) { updateStatus = "clock not synchronized; try again later"; return false; }
  File caFile = LittleFS.open("/update-ca.pem", "r");
  if (!caFile || caFile.size() > 8192 || !caFile.size()) { if (caFile) caFile.close(); updateStatus = "trusted CA required; configure it on dashboard"; return false; }
  String ca = caFile.readString(); caFile.close();
  if (ca.indexOf("-----BEGIN CERTIFICATE-----") < 0 || ca.indexOf("-----END CERTIFICATE-----") < 0) { updateStatus = "invalid trusted CA"; return false; }
  Serial.println("[remote] fetching HTTPS blocklist");
  WiFiClientSecure cs;
#if defined(ESP8266)
  BearSSL::X509List trustAnchors(ca.c_str());
  cs.setTrustAnchors(&trustAnchors);
  cs.setBufferSizes(8192, 1024);
#else
  cs.setCACert(ca.c_str());
#endif
  HTTPClient http; http.setTimeout(20000);
  http.setFollowRedirects(HTTPC_DISABLE_FOLLOW_REDIRECTS);
  if (!http.begin(cs, url)) { updateStatus = "HTTPS begin failed"; return false; }
  int code = http.GET();
  // Follow only absolute HTTPS redirects. Each connection verifies its hostname and CA.
  for (int redirects = 0; redirects < 5 && (code == 301 || code == 302 || code == 303 || code == 307 || code == 308); redirects++) {
    String next = http.getLocation();
    if (!next.startsWith("https://")) { http.end(); updateStatus = "redirect rejected: absolute HTTPS required"; return false; }
    http.end();
    if (!http.begin(cs, next)) { updateStatus = "HTTPS redirect failed"; return false; }
    code = http.GET();
  }
  if (code != HTTP_CODE_OK) { http.end(); updateStatus = "HTTPS fetch failed (" + String(code) + "); check CA, clock, and server"; Serial.printf("[remote] %s\n", updateStatus.c_str()); return false; }
  int len = http.getSize();
  // Without a known length, a dropped connection can look like a complete sorted list.
  if (len <= 0) { http.end(); updateStatus = "content length required; current list kept"; return false; }
  String why;
  if (!beginBlocklistSwap((size_t)len, why)) { http.end(); updateStatus = why; return false; }
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { http.end(); updateStatus = "fs open failed; current list kept"; return false; }
  WiFiClient* stream = http.getStreamPtr(); uint8_t b[1024]; size_t total = 0; uint32_t idle = millis();
  bool writeOk = true;
  while (http.connected() && (len < 0 || (int)total < len)) {
    size_t avail = stream->available();
    if (avail) { int n = stream->readBytes(b, avail > sizeof(b) ? sizeof(b) : avail); if (n > 0) { if (f.write(b, n) != (size_t)n) { writeOk = false; break; } total += n; idle = millis(); } }
    else { if (millis() - idle > 15000) break; delay(2); }
  }
  f.close(); http.end();
  if (!writeOk) { LittleFS.remove("/blocklist.new"); updateStatus = "write failed or filesystem full; current list kept"; return false; }
  bool ok = commitNewBlocklist((size_t)len, why);
  updateStatus = ok ? ("ok: " + String(numHashes) + " domains")
                    : ("rejected: " + why + " (current list kept)");
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false;
static void handleFwUpdateDone() {
  if (!fwAuthOk) { web.requestAuthentication(); return; }
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, "text/plain", ok ? "ok, rebooting" : "firmware update failed");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
#if defined(ESP8266)
    // The ESP8266 Updater stages the image at (end of sketch space - size) and needs a
    // real size up front: UPDATE_SIZE_UNKNOWN overflows the sector rounding to 0, which
    // would stage the image on top of the LittleFS partition. Use the free sketch
    // space instead, exactly like the core's own WebUpdate example.
    uint32_t sz = (ESP.getFreeSketchSpace() - 0x1000) & 0xFFFFF000;
    if (!Update.begin(sz)) Update.printError(Serial);
#else
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
#endif
  } else if (u.status == UPLOAD_FILE_WRITE) {
    if (!fwAuthOk) return;
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk) return;
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk) return;
#if defined(ESP8266)
    Update.end(false);   // the ESP8266 Updater has no abort(): end(false) resets the
                         // updater state without staging the image
#else
    Update.abort();
#endif
    Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working). If
// neither connects, fall through to the config portal.
static bool hasCreds() {
#if !defined(ESP8266)
  prefs.begin("wifi", true);
  bool nvs = prefs.getString("ssid", "").length() > 0;
  for (int i = 0; i < 5; ++i) nvs = nvs || prefs.getString((String("s") + i).c_str(), "").length() > 0;
  prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
#else
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
#endif
}
static bool connectNetwork(const char* ssid, const char* pass, unsigned timeoutMs) {
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;
  Serial.printf("WiFi: connecting to \"%s\"\n", ssid);
  WiFi.mode(WIFI_STA); WiFi.setSleep(false);
  WiFi.disconnect();
  if (WIFI_SSID && strcmp(ssid, WIFI_SSID) == 0) {
    IPAddress ip(192, 168, 1, 30), gateway(192, 168, 1, 1);
    IPAddress subnet(255, 255, 255, 0), dns(9, 9, 9, 9);
    if (!WiFi.config(ip, gateway, subnet, dns)) return false;
  } else {
    IPAddress dhcp(0, 0, 0, 0);
    if (!WiFi.config(dhcp, dhcp, dhcp)) return false;
  }
  WiFi.begin(ssid, pass);
#if defined(WIFI_TX_POWER) && !defined(ESP8266)
  WiFi.setTxPower((wifi_power_t)WIFI_TX_POWER);
#endif
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < timeoutMs) { updateStatusLed(); delay(250); }
#if CONFIG_IDF_TARGET_ESP32C3 && !defined(WIFI_TX_POWER)
  if (WiFi.status() != WL_CONNECTED) {
    WiFi.disconnect(); delay(200); WiFi.begin(ssid, pass); WiFi.setTxPower(WIFI_POWER_8_5dBm);
    t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { updateStatusLed(); delay(250); }
  }
#endif
  return WiFi.status() == WL_CONNECTED;
}
#if !defined(ESP8266)
static const int MAX_WIFI_NETWORKS = 5;
static String wifiKey(char type, int slot) { return String(type) + slot; }
// Copy legacy portal credentials once, retaining the original keys as a recovery backup.
static void migrateNetworks() {
  if (!prefs.begin("wifi", false)) return;
  if (!prefs.getBool("multiInit", false)) {
    String ss = prefs.getString("ssid", ""), pw = prefs.getString("pass", "");
    bool ok = true;
    if (ss.length() && !prefs.getString("s0", "").length()) {
      prefs.putString("p0", pw);
      ok = prefs.isKey("p0") && prefs.getString("p0", "") == pw && prefs.putString("s0", ss) == ss.length();
    }
    if (ok) prefs.putBool("multiInit", true);
  }
  prefs.end();
}
static bool saveNetwork(const String& ss, const String& pw) {
  if (!prefs.begin("wifi", false)) return false;
  int slot = -1, freeSlot = -1;
  for (int i = 0; i < MAX_WIFI_NETWORKS; i++) {
    String saved = prefs.getString(wifiKey('s', i).c_str(), "");
    if (saved == ss) { slot = i; break; }
    if (!saved.length() && freeSlot < 0) freeSlot = i;
  }
  if (slot < 0) slot = freeSlot;
  bool ok = false;
  if (slot >= 0) {
    String passKey = wifiKey('p', slot), ssidKey = wifiKey('s', slot);
    prefs.putString(passKey.c_str(), pw);
    ok = prefs.isKey(passKey.c_str()) && prefs.getString(passKey.c_str(), "") == pw &&
         prefs.putString(ssidKey.c_str(), ss) == ss.length();
  }
  prefs.end();
  return ok;
}
static bool validNetwork(const String& ss, const String& pw) {
  if (!ss.length() || ss.length() > 32 || (pw.length() && (pw.length() < 8 || pw.length() > 64))) return false;
  if (pw.length() == 64) for (unsigned i = 0; i < pw.length(); ++i) if (!isxdigit((unsigned char)pw[i])) return false;
  for (unsigned i = 0; i < ss.length(); ++i) if ((unsigned char)ss[i] < 32) return false;
  return true;
}
#endif
static bool connectWiFi() {
#if !defined(ESP8266)
  migrateNetworks();
  prefs.begin("wifi", true);
  int preferred = prefs.getInt("preferred", 0);
  bool migrated = prefs.getBool("multiInit", false);
  String legacySsid = prefs.getString("ssid", ""), legacyPass = prefs.getString("pass", "");
  if (preferred < 0 || preferred >= MAX_WIFI_NETWORKS) preferred = 0;
  String ss[MAX_WIFI_NETWORKS], pw[MAX_WIFI_NETWORKS];
  for (int i = 0; i < MAX_WIFI_NETWORKS; ++i) {
    ss[i] = prefs.getString(wifiKey('s', i).c_str(), "");
    pw[i] = prefs.getString(wifiKey('p', i).c_str(), "");
  }
  prefs.end();
  for (int n = 0; n < MAX_WIFI_NETWORKS; ++n) {
    int i = (preferred + n) % MAX_WIFI_NETWORKS;
    if (ss[i].length() && connectNetwork(ss[i].c_str(), pw[i].c_str(), 15000)) {
      prefs.begin("wifi", false); prefs.putInt("preferred", i); prefs.end(); return true;
    }
  }
  if (!migrated && legacySsid.length() && connectNetwork(legacySsid.c_str(), legacyPass.c_str(), 15000)) return true;
  return connectNetwork(WIFI_SSID, WIFI_PASS, 30000);
#else
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  return connectNetwork(ssid, pass, 30000);
#endif
}

static void handlePortalRoot() {
  String html =
    "<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>C3 AdBlock setup</title>"
    "<body style='font:16px system-ui,sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>&#128737; C3 AdBlock &mdash; WiFi setup</h2>"
    "<p style='color:#8b949e'>Pick your network and enter its password. The device restarts and joins it.</p>"
    "<form method=POST action=/wifisave>"
    // A real <select> is usable on every phone; the datalist this used to be
    // renders an affordance in several in-app browsers but no list, so picking
    // a network looked impossible. Typing the name still covers hidden APs.
    "<select name=s style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>" + portalOpts + "</select>"
    "<input name=s2 placeholder='or type the WiFi name' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<input name=p type=password placeholder='Password' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>Connect</button>"
    "</form></body>";
  web.send(200, "text/html", html);
}
static void handleWifiSave() {
  String ss = web.arg("s2"); ss.trim();          // typed name wins
  if (!ss.length()) ss = web.arg("s");           // ...otherwise the picked one
  String pw = web.arg("p");
  if (!ss.length()) { web.send(400, "text/plain", "missing WiFi name"); return; }
#if !defined(ESP8266)
  if (!validNetwork(ss, pw)) { web.send(400, "text/plain", "Invalid SSID or password length."); return; }
  if (!saveNetwork(ss, pw)) { web.send(500, "text/plain", "Could not save network; storage may be full."); return; }
  prefs.begin("wifi", false);
  for (int i = 0; i < MAX_WIFI_NETWORKS; i++) if (prefs.getString(wifiKey('s', i).c_str(), "") == ss) { prefs.putInt("preferred", i); break; }
  prefs.end();
#else
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.end();
#endif
  web.send(200, "text/html", "<!doctype html><meta charset=utf-8><body style='font:16px system-ui;text-align:center;margin-top:60px'>"
                             "&#9989; Saved. Restarting and joining <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "Reconnect your phone to your normal WiFi, then find the box at <b>c3adblock.local</b>.</body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
#ifdef STATUS_LED_PIN
  statusLedPortal = true;
  updateStatusLed();
#endif
  // Bring the radio up before the first scan. An unconfigured device gets here
  // straight from connectWiFi() without any WiFi call, and the first scan right
  // after boot can come back empty - which left the network list with no
  // entries at all. Start the station, then retry a few times.
  WiFi.mode(WIFI_STA);
  delay(200);
  int n = 0;
  for (int attempt = 1; attempt <= 3 && n <= 0; attempt++) {
    if (attempt > 1) delay(700);
    n = WiFi.scanNetworks();
    Serial.printf("[setup] scan %d/3: %d networks\n", attempt, n);
  }
  portalOpts = "<option value=''>-- pick your network --</option>";
  for (int i = 0; i < n && i < 15; i++) {
    const String s = WiFi.SSID(i);
    portalOpts += "<option value='" + htmlEscape(s) + "'>" + htmlEscape(s) + "</option>";
  }
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
#if !defined(ESP8266)
  WiFi.setTxPower(WIFI_POWER_8_5dBm);          // the phone is right next to it; also avoids the
#endif                                         // C3 SuperMini antenna quirk that hides the AP (#50)
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    updateStatusLed(); dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

void setup() {
  loadStatusLed();
  initStatusLed();
  updateStatusLed();
  Serial.begin(115200); delay(300);
  Serial.println("\n[c3-adblock] booting");
#if defined(ESP8266)
  if (!LittleFS.begin()) Serial.println("LittleFS FAILED");  // ESP8266's begin() takes no args and auto-formats
#else
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
#endif
  loadBlocklistTimestamp();
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  if (blocklist) {
    numHashes = blocklist.size() / HASH_BYTES;
    Serial.printf("blocklist: %u domains\n", numHashes);
    buildFlashIndex();
  }
  loadCustom(); loadBanned(); loadUpdateCfg(); upstreamLoad();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);
  Serial.printf("[mem] free heap %u bytes\n", (unsigned)ESP.getFreeHeap());

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
#if defined(ESP8266)
  const int BOOT_PIN = 0;     // ESP8266 FLASH button (GPIO0)
#elif CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;     // C3 BOOT button
#else
  const int BOOT_PIN = 0;     // classic ESP32 BOOT button (GPIO9 is a flash pin there)
#endif
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  if (!connectWiFi()) startConfigPortal();   // portal blocks + reboots on save; returns only when connected
  configTime(0, 0, "pool.ntp.org", "time.google.com");
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  upstreamApply();                              // DHCP is up now (matters for "router" mode)
  Serial.printf("upstream DNS: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
  if (MDNS.begin("c3adblock")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://c3adblock.local"); }

  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0)
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  dnsServer.begin(DNS_PORT); upstreamCli.begin(0);
#if defined(ESP8266)
  web.collectHeaders(CSRF_HEADER);       // ESP8266's collectHeaders is variadic
#else
  { const char* hdrs[] = { CSRF_HEADER }; web.collectHeaders(hdrs, 1); }
#endif  // needed for requireAuth()'s CSRF check
  web.on("/", []() { web.send_P(200, "text/html", PAGE); });
  web.on("/stats.json", handleStats);
  web.on("/clients.json", handleClients);
  web.on("/querylog", HTTP_GET, []() {
    if (!requireAuth()) return;
    String j = String("{\"enabled\":") + (queryLogEnabled ? "true" : "false") + ",\"entries\":[";
    uint32_t now = millis();
    for (size_t i = 0; i < queryLogCount; i++) {
      const QueryLogEntry& e = queryLog[(queryLogNext + QUERY_LOG_CAPACITY - 1 - i) % QUERY_LOG_CAPACITY];
      if (i) j += ',';
      j += "{\"domain\":\"" + jesc(String(e.domain)) + "\",\"blocked\":" + (e.blocked ? "true" : "false") +
           ",\"age\":" + (uint32_t)(now - e.when) / 1000 + "}";
    }
    j += "]}"; web.sendHeader("Cache-Control", "no-store"); web.send(200, "application/json", j);
  });
  web.on("/querylog/control", HTTP_POST, []() {
    if (!requireAuth()) return;
    String action = web.arg("action");
    if (action == "enable") queryLogEnabled = true;
    else if (action == "disable") { queryLogEnabled = false; clearQueryLog(); }
    else if (action == "clear") clearQueryLog();
    else { web.send(400, "text/plain", "Invalid query log action"); return; }
    web.send(200, "text/plain", "ok");
  });
  web.on("/updateca", HTTP_POST, []() {
    if (!requireAuth()) return;
    String ca = web.arg("ca"); ca.trim();
    if (ca.length() > 8192 || !ca.startsWith("-----BEGIN CERTIFICATE-----") ||
        ca.indexOf("-----END CERTIFICATE-----") < 0 || ca.indexOf("PRIVATE KEY") >= 0) {
      web.send(400, "text/plain", "Provide a PEM CA certificate, not a private key (maximum 8192 bytes)."); return;
    }
    File f = LittleFS.open("/update-ca.new", "w");
    if (!f) { web.send(500, "text/plain", "Cannot save trusted CA."); return; }
    size_t written = f.print(ca); f.close();
    if (written != ca.length()) { LittleFS.remove("/update-ca.new"); web.send(500, "text/plain", "Could not write trusted CA."); return; }
    // LittleFS rename does not replace an existing file on all targets.
    LittleFS.remove("/update-ca.pem");
    if (!LittleFS.rename("/update-ca.new", "/update-ca.pem")) { LittleFS.remove("/update-ca.new"); web.send(500, "text/plain", "Could not activate trusted CA."); return; }
    web.send(200, "text/plain", "Trusted CA saved.");
  });
#if !defined(ESP8266)
  web.on("/networks", HTTP_GET, []() {
    if (!requireAuth()) return;
    if (!prefs.begin("wifi", true)) { web.send(500, "text/plain", "Wi-Fi storage unavailable"); return; }
    String j = "{\"networks\":["; bool first = true;
    for (int i = 0; i < MAX_WIFI_NETWORKS; ++i) {
      String ss = prefs.getString(wifiKey('s', i).c_str(), "");
      if (!ss.length()) continue;
      if (!first) j += ","; first = false;
      j += "{\"slot\":" + String(i) + ",\"ssid\":\"" + jesc(ss) + "\",\"connected\":" +
           ((WiFi.status() == WL_CONNECTED && WiFi.SSID() == ss) ? "true" : "false") + "}";
    }
    prefs.end();
    j += "],\"current\":\"" + jesc(WiFi.status() == WL_CONNECTED ? WiFi.SSID() : String("")) + "\"}";
    web.sendHeader("Cache-Control", "no-store"); web.send(200, "application/json", j);
  });
  web.on("/network/save", HTTP_POST, []() {
    if (!requireAuth()) return;
    String ss = web.arg("ssid"), pw = web.arg("password");
    if (!validNetwork(ss, pw)) { web.send(400, "text/plain", "SSID must be 1–32 bytes; password must be empty, 8–63 bytes, or 64 hex digits."); return; }
    if (!saveNetwork(ss, pw)) { web.send(500, "text/plain", "Could not save network; five slots may already be occupied."); return; }
    web.send(200, "text/plain", "Network saved; current connection unchanged.");
  });
  web.on("/network/remove", HTTP_POST, []() {
    if (!requireAuth()) return;
    String value = web.arg("slot");
    if (value.length() != 1 || value[0] < '0' || value[0] >= '0' + MAX_WIFI_NETWORKS) { web.send(400, "text/plain", "Invalid slot"); return; }
    int i = value[0] - '0';
    if (!prefs.begin("wifi", false)) { web.send(500, "text/plain", "Wi-Fi storage unavailable"); return; }
    String ss = prefs.getString(wifiKey('s', i).c_str(), "");
    if (!ss.length() || (WiFi.status() == WL_CONNECTED && WiFi.SSID() == ss)) { prefs.end(); web.send(409, "text/plain", "Cannot remove an empty or currently connected network."); return; }
    bool ok = prefs.remove(wifiKey('s', i).c_str());
    if (ok) prefs.remove(wifiKey('p', i).c_str());
    prefs.end(); web.send(ok ? 200 : 500, "text/plain", ok ? "Network removed." : "Could not remove network.");
  });
  web.on("/network/connect", HTTP_POST, []() {
    if (!requireAuth()) return;
    String value = web.arg("slot");
    if (value.length() != 1 || value[0] < '0' || value[0] >= '0' + MAX_WIFI_NETWORKS) { web.send(400, "text/plain", "Invalid slot"); return; }
    int i = value[0] - '0';
    if (!prefs.begin("wifi", false)) { web.send(500, "text/plain", "Wi-Fi storage unavailable"); return; }
    bool ok = prefs.getString(wifiKey('s', i).c_str(), "").length() && prefs.putInt("preferred", i) == sizeof(int32_t);
    prefs.end();
    if (!ok) { web.send(500, "text/plain", "Could not select network."); return; }
    web.send(200, "text/plain", "Restarting to connect; DNS will be briefly unavailable."); delay(500); ESP.restart();
  });
#endif
#if defined(STATUS_LED_PIN) && !defined(ESP8266)
  web.on("/led", HTTP_POST, []() {
    if (!requireAuth()) return;
    String enabled = web.arg("enabled"), effect = web.arg("effect"), brightness = web.arg("brightness");
    if ((enabled != "0" && enabled != "1") || effect.length() != 1 || effect[0] < '0' || effect[0] > '3' ||
        brightness.length() < 1 || brightness.length() > 3) { web.send(400, "text/plain", "Invalid LED settings."); return; }
    for (unsigned i = 0; i < brightness.length(); ++i) if (!isDigit(brightness[i])) { web.send(400, "text/plain", "Invalid brightness."); return; }
    int level = brightness.toInt();
    if (level < 1 || level > 100) { web.send(400, "text/plain", "Brightness must be 1–100."); return; }
    Preferences led;
    if (!led.begin("led", false)) { web.send(500, "text/plain", "LED storage unavailable."); return; }
    bool ok = led.putBool("enabled", enabled == "1") && led.putUChar("effect", effect[0] - '0') && led.putUChar("brightness", level);
    led.end();
    if (!ok) { loadStatusLed(); web.send(500, "text/plain", "Could not save all LED settings."); return; }
    statusLedEnabled = enabled == "1"; statusLedEffect = effect[0] - '0'; statusLedBrightness = level;
    updateStatusLed(); web.send(200, "text/plain", "LED settings saved.");
  });
#endif
  web.on("/ban", handleBan);
  web.on("/addblock", []() { if (!requireAuth()) return; addCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/unblock", []() { if (!requireAuth()) return; removeCustom(web.arg("d")); web.send(200, "text/plain", "ok"); });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    blockingOn = false; resumeAt = (s > 0) ? millis() + (uint32_t)s * 1000UL : 0;
    web.send(200, "text/plain", "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; blockingOn = true; resumeAt = 0; web.send(200, "text/plain", "resumed"); });
  web.on("/restart", []() {
    if (!requireAuth()) return;
    web.send(200, "text/plain", "Restarting ESP32; stored data is unchanged.");
    delay(350); ESP.restart();
  });
  web.on("/factoryreset", []() {
    if (!requireAuth()) return;
    if (blocklist) blocklist.close();
    if (!LittleFS.format()) {
      reopenBlocklist();
      web.send(500, "text/plain", "Could not erase LittleFS; reset cancelled.");
      return;
    }
    numHashes = 0; numCustom = 0; numBanned = 0;
    prefs.begin("wifi", false); prefs.clear(); prefs.end();
  #if defined(STATUS_LED_PIN) && !defined(ESP8266)
    { Preferences led; if (led.begin("led", false)) { led.clear(); led.end(); } }
  #endif
    web.send(200, "text/plain", "Stored data erased; restarting ESP32.");
    delay(500); ESP.restart();
  });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, "text/plain", "Saved networks cleared; rebooting. Compiled fallback may reconnect.");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() { if (!requireAuth()) return; fetchBlocklist(updateUrl); web.send(200, "text/plain", updateStatus); });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u")) updateUrl = web.arg("u");
    if (web.hasArg("h")) { updateIntervalH = web.arg("h").toInt(); if (updateIntervalH < 1) updateIntervalH = 1; }
    saveUpdateCfg(); web.send(200, "text/plain", "ok");
  });
  web.on("/setdns", []() {               // /setdns?ip=x.x.x.x | ?router=1 | ?reset=1 (built-in)
    if (!requireAuth()) return;
    if (web.hasArg("reset")) upstreamMode = UP_BUILTIN;
    else if (web.hasArg("router")) upstreamMode = UP_ROUTER;
    else {
      IPAddress v;
      if (!v.fromString(web.arg("ip"))) { web.send(400, "text/plain", "not an IPv4 address"); return; }
      if (!usableResolver(v)) { web.send(400, "text/plain", "0.0.0.0 / broadcast is not a resolver"); return; }
      if (v == WiFi.localIP()) { web.send(400, "text/plain", "that is this device; pick another resolver"); return; }
      upstreamSaved = v; upstreamMode = UP_CUSTOM;
    }
    upstreamSave(); upstreamApply();
    Serial.printf("[dns] upstream -> %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
    web.send(200, "text/plain", upstreamDns.toString());
  });
  web.begin();
  ArduinoOTA.setHostname("c3adblock");   // pio run -t upload --upload-port c3adblock.local
  ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
  ArduinoOTA.begin();
#ifdef STATUS_LED_PIN
  statusLedServicesReady = true;
#endif
  Serial.println("DNS :53 + dashboard :80 + OTA up");
}

void loop() {
  updateStatusLed();
#if !defined(ESP8266)
  static uint32_t disconnectedAt = 0;
  if (WiFi.status() == WL_CONNECTED) disconnectedAt = 0;
  else if (!disconnectedAt) disconnectedAt = millis();
  else if (millis() - disconnectedAt > 60000UL) { Serial.println("WiFi: disconnected; restarting to try saved networks"); ESP.restart(); }
#endif
  ArduinoOTA.handle();
  web.handleClient();
  handleDnsUpstream();
  bool busy = handleDns();
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; }
  if (updateUrl.length()) {               // periodic remote blocklist auto-update
    uint32_t now = millis();
    if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
    else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; fetchBlocklist(updateUrl); }
  }
  if (!busy) delay(1);   // sleep only when idle: full speed under load, cool when quiet
}
