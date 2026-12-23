// Host regression tests for the actual firmware's blocklist swap functions.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

struct String : std::string {
  using std::string::string;
  String(const std::string& value) : std::string(value) {}
  String(unsigned value) : std::string(std::to_string(value)) {}
};
struct SerialMock { template<class... T> void printf(const char*, T...) {} } Serial;
static std::map<std::string, std::vector<uint8_t>> files;
static bool failRead = false, failRename = false, failTimestampRemoval = false;
static size_t freeBytes = 100000;
struct File {
  std::string path; size_t pos = 0; bool opened = false;
  explicit operator bool() const { return opened; }
  size_t size() const { return files.at(path).size(); }
  int read(uint8_t* out, size_t count) {
    if (failRead) return -1;
    const auto& data = files.at(path);
    size_t n = count < data.size() - pos ? count : data.size() - pos;
    for (size_t i = 0; i < n; ++i) out[i] = data[pos++];
    return static_cast<int>(n);
  }
  void close() { opened = false; }
};
struct LittleFSMock {
  File open(const char* path, const char*) { return {path, 0, files.count(path) != 0}; }
  bool exists(const char* path) { return files.count(path) != 0; }
  bool remove(const char* path) {
    if (failTimestampRemoval && std::string(path) == "/blocklist.time") return false;
    return files.erase(path) != 0;
  }
  bool rename(const char* from, const char* to) {
    if (failRename || !files.count(from)) return false;
    files[to] = files[from]; files.erase(from); return true;
  }
  size_t totalBytes() { return freeBytes; }
  size_t usedBytes() { return 0; }
} LittleFS;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static File blocklist;
static uint32_t numHashes = 0, blocklistUpdatedAt = 0;
static void buildFlashIndex() {}
static void saveBlocklistTimestamp() { blocklistUpdatedAt = 123; }
static uint64_t unpackHash(const uint8_t* bytes) {
  uint64_t hash = 0;
  for (int i = 0; i < HASH_BYTES; ++i) hash = (hash << 8) | bytes[i];
  return hash;
}
#include "firmware_swap.inc"

static const std::vector<uint8_t> oldList = {0, 0, 0, 0, 1};
static const std::vector<uint8_t> newList = {0, 0, 0, 0, 2, 0, 0, 0, 0, 3};
static void reset() {
  files.clear(); files[BLOCKLIST_PATH] = oldList; files["/blocklist.time"] = {1};
  failRead = failRename = failTimestampRemoval = false; freeBytes = 100000;
  blocklistUpdatedAt = 42; reopenBlocklist();
}
int main() {
  String why;
  reset(); freeBytes = 16384; assert(!beginBlocklistSwap(5, why));
  assert(files[BLOCKLIST_PATH] == oldList);
  reset(); assert(beginBlocklistSwap(10, why)); files["/blocklist.new"] = newList;
  assert(commitNewBlocklist(10, why)); assert(files[BLOCKLIST_PATH] == newList);
  assert(numHashes == 2 && blocklistUpdatedAt == 123);
  reset(); files["/blocklist.new"] = newList; assert(!commitNewBlocklist(15, why));
  assert(files[BLOCKLIST_PATH] == oldList && blocklistUpdatedAt == 42);
  reset(); files["/blocklist.new"] = {0,0,0,0,2, 0,0,0,0,2};
  assert(!commitNewBlocklist(10, why)); assert(files[BLOCKLIST_PATH] == oldList);
  reset(); files["/blocklist.new"] = newList; failRead = true;
  assert(!commitNewBlocklist(10, why)); assert(files[BLOCKLIST_PATH] == oldList);
  reset(); files["/blocklist.new"] = newList; failTimestampRemoval = true;
  assert(!commitNewBlocklist(10, why)); assert(files[BLOCKLIST_PATH] == oldList && blocklistUpdatedAt == 42);
  reset(); files["/blocklist.new"] = newList; failRename = true;
  assert(!commitNewBlocklist(10, why)); assert(files[BLOCKLIST_PATH] == oldList && numHashes == 1);
  assert(!files.count("/blocklist.new"));
  std::puts("Blocklist swap regression tests passed.");
}