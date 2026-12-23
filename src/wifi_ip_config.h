#pragma once
// Included after the platform WiFi headers and secrets.h. Older secrets files
// without these options use DHCP. Static settings apply only to the named SSID.
#ifndef WIFI_STATIC_ENABLED
#define WIFI_STATIC_ENABLED 0
#endif
#if WIFI_STATIC_ENABLED != 0 && WIFI_STATIC_ENABLED != 1
#error "WIFI_STATIC_ENABLED must be 0 (DHCP) or 1 (static)"
#endif

static bool configureWifiAddress(const char* ssid) {
#if WIFI_STATIC_ENABLED
  if (!WIFI_STATIC_SSID[0]) return false;
  if (strcmp(ssid, WIFI_STATIC_SSID) == 0) {
    IPAddress ip, gateway, subnet, dns;
    if (!ip.fromString(WIFI_STATIC_ADDRESS) || !gateway.fromString(WIFI_STATIC_GATEWAY) ||
        !subnet.fromString(WIFI_STATIC_SUBNET) || !dns.fromString(WIFI_STATIC_DNS)) return false;
    // Reject empty addresses, invalid subnet masks, and gateways on another subnet.
    uint32_t mask = 0;
    for (int i = 0; i < 4; ++i) mask = (mask << 8) | subnet[i];
    uint32_t hostMask = ~mask;
    if (!mask || !hostMask || (hostMask & (hostMask + 1)) ||
        ip[0] == 0 || ip[0] >= 224 || gateway[0] == 0 || gateway[0] >= 224 ||
        dns[0] == 0 || dns[0] >= 224) return false;
    for (int i = 0; i < 4; ++i)
      if ((ip[i] & subnet[i]) != (gateway[i] & subnet[i])) return false;
    return WiFi.config(ip, gateway, subnet, dns);
  }
#else
  (void)ssid;
#endif
  IPAddress dhcp(0, 0, 0, 0);
  return WiFi.config(dhcp, dhcp, dhcp);
}