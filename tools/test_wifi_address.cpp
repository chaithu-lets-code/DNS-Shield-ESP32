// Host tests for the actual firmware's installation-time Wi-Fi IP selection.
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

struct IPAddress {
  uint8_t bytes[4] = {};
  IPAddress() = default;
  IPAddress(uint8_t a, uint8_t b, uint8_t c, uint8_t d) : bytes{a,b,c,d} {}
  uint8_t operator[](int i) const { return bytes[i]; }
  bool fromString(const char* s) {
    unsigned a,b,c,d; char tail;
    if (std::sscanf(s, "%u.%u.%u.%u%c", &a,&b,&c,&d,&tail) != 4 ||
        a>255 || b>255 || c>255 || d>255) return false;
    bytes[0]=a; bytes[1]=b; bytes[2]=c; bytes[3]=d; return true;
  }
};
struct WifiMock {
  int calls = 0; bool result = true; IPAddress ip, gateway, subnet, dns;
  bool config(IPAddress a, IPAddress b, IPAddress c, IPAddress d = {}) {
    ++calls; ip=a; gateway=b; subnet=c; dns=d; return result;
  }
} WiFi;

#if defined(TEST_STATIC)
#define WIFI_STATIC_ENABLED 1
#define WIFI_STATIC_SSID "Home"
#define WIFI_STATIC_ADDRESS "192.168.0.50"
#if defined(TEST_INVALID_GATEWAY)
#define WIFI_STATIC_GATEWAY "192.168.1.1"
#elif defined(TEST_INVALID_ADDRESS)
#define WIFI_STATIC_GATEWAY "not-an-address"
#else
#define WIFI_STATIC_GATEWAY "192.168.0.1"
#endif
#if defined(TEST_INVALID_MASK)
#define WIFI_STATIC_SUBNET "255.0.255.0"
#else
#define WIFI_STATIC_SUBNET "255.255.255.0"
#endif
#define WIFI_STATIC_DNS "9.9.9.9"
#endif
#include "../src/wifi_ip_config.h"

int main() {
  assert(configureWifiAddress("Other"));
  assert(WiFi.calls == 1 && WiFi.ip[0] == 0); // other SSID always uses DHCP
  WiFi.calls = 0;
#if defined(TEST_INVALID_GATEWAY) || defined(TEST_INVALID_ADDRESS) || defined(TEST_INVALID_MASK)
  assert(!configureWifiAddress("Home"));
  assert(WiFi.calls == 0); // no silent DHCP fallback on invalid static settings
#elif defined(TEST_STATIC)
  assert(configureWifiAddress("Home"));
  assert(WiFi.calls == 1 && WiFi.ip[0] == 192 && WiFi.ip[2] == 0 && WiFi.ip[3] == 50);
  assert(WiFi.gateway[3] == 1 && WiFi.dns[0] == 9);
  WiFi.result = false; assert(!configureWifiAddress("Home"));
#else
  assert(configureWifiAddress("Home"));
  assert(WiFi.calls == 1 && WiFi.ip[0] == 0); // old configs also default to DHCP
#endif
  std::puts("Wi-Fi IP configuration test passed.");
}