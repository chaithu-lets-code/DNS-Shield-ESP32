#pragma once
// Copy this file to secrets.h and fill in your WiFi credentials.
// secrets.h is gitignored so your credentials never get committed.
static const char* WIFI_SSID = "YOUR_WIFI_SSID";
static const char* WIFI_PASS = "YOUR_WIFI_PASSWORD";

// Installation choice: 0 = get an address from the router (DHCP), 1 = static IP.
// If 1, fill in ALL fields below for your own network before building. The SSID
// can be entered here even when its password is supplied through the setup portal.
// Static settings apply only to this exact SSID; other networks still use DHCP.
#define WIFI_STATIC_ENABLED 0
#define WIFI_STATIC_SSID ""
#define WIFI_STATIC_ADDRESS ""
#define WIFI_STATIC_GATEWAY ""
#define WIFI_STATIC_SUBNET ""
#define WIFI_STATIC_DNS ""

// Auth for the dashboard's state-changing endpoints (/ban, /addblock, /upload,
// /update, /setupdate, /forgetwifi) and for network OTA (ArduinoOTA). These used
// to be wide open to anyone who could reach the device on the LAN — pick real
// values here, ideally not the same as your WiFi password.
static const char* WEB_USER = "admin";
static const char* WEB_PASS = "CHANGE_ME_WEB_PASSWORD";
static const char* OTA_PASS = "CHANGE_ME_OTA_PASSWORD";
