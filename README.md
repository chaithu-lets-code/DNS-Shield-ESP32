# DNS Shield for ESP32

**Maintainer:** [chaithanya](https://github.com/chaithu-lets-code)

**Project:** a personalized fork of [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock), originally by Zed and contributors. The upstream copyright and MIT license are retained in [LICENSE](LICENSE).

DNS Shield is a small, network-wide DNS blocker with a local dashboard. This fork focuses on classic ESP32 support, visibility, privacy, and safe updates while retaining ESP32-C3 and ESP8266 build targets.

### Features in this fork

- DNS blocklist stored as compact, sorted hashes in flash; custom blocked domains and client blocking.
- Dashboard for DNS activity, device status, upstream DNS, and firmware and blocklist management.
- Bounded DNS response cache and nonblocking upstream forwarding.
- Optional recent-query log: up to eight domains in RAM, disabled by default and cleared on disable or restart.
- Blocklist size, update age and missing/outdated warnings; authenticated actions with improved error feedback.
- HTTPS certificate verification for remote blocklist downloads, using user-configured trusted CA certificates.
- Host regression tests for DNS parsing, cache, forwarding and dashboard interactions.

DNS filtering cannot reliably remove first-party ads, YouTube ads, or cosmetic page overlays. Dashboard HTTP and DNS traffic are not encrypted; use a trusted network. Firmware behavior and TLS downloads should be verified on each target device before deployment.

### Proposed roadmap

1. Make updates safer: test blocklist recovery on hardware and improve firmware upload diagnostics.
2. Expand privacy controls: optional query-log filters and clear retention settings within the memory budget.
3. Improve DNS management: allowlist controls, clearer troubleshooting, and configurable listening/network settings.
4. Explore a larger-blocklist partition layout, clearly documenting the tradeoff with firmware OTA updates.
5. Add on-device integration tests for HTTPS certificates, authentication, update failures, and target-specific memory usage.
6. Make first-time setup and documentation easier, including an independently verified browser installer.

### Before publishing or flashing

- Never commit real Wi-Fi, dashboard, or OTA credentials. The local secrets file is ignored; publishing an existing Git history still requires checking every prior commit for secrets.
- Wi-Fi uses DHCP by default. An optional static address can be configured at installation for one chosen Wi-Fi network; check the network settings before flashing.
- The current Git `origin` may still point to the upstream repository. Check it and configure your own repository before pushing; no remote has been changed automatically.
- The included browser-installer files are inherited and not validated for this fork; do not use them to flash devices without rebuilding and testing their artifacts.

[日本語 README（旧版）](README_JP.md)

A **Pi-hole-style DNS ad-blocker** that runs on an **ESP32-C3** — *no PSRAM required*.
Also builds for the **ESP8266** (NodeMCU / D1 mini, 4 MB flash) — see [ESP8266 notes](#esp8266-notes).

> 📰 The upstream project was featured on [Tom's Hardware](https://www.tomshardware.com/networking/clever-hacker-fits-537-000-domains-in-a-tiny-usd5-esp32-ad-blocking-dongle-firmware-uses-only-around-50kb-of-ram-and-can-answer-blocked-lookups-in-10-milliseconds), [XDA Developers](https://www.xda-developers.com/this-tiny-esp32-powered-gadget-blocks-537000-domains-only-uses-50kb-of-ram/), and [Korben](https://korben.info/en/half-million-ad-blocking-domains-50kb-ram-esp32.html). Those articles describe upstream builds, not measurements of this fork.

The trick everyone misses: you don't need to keep the blocklist in RAM. Store the
domains as **sorted 40-bit hashes in flash** and binary-search them. 140,000+ domains
fit in ~0.7 MB of flash. The upstream article reports ~10 ms lookups and ~50 KB of RAM for an earlier build; memory and timing vary by firmware and board.

```
query in ──▶ extract domain ──▶ FNV-1a hash (+ parent suffixes)
         ──▶ binary-search the flash hash table
              ├─ hit  ──▶ answer 0.0.0.0   (sinkholed)
              └─ miss ──▶ forward to upstream resolver, relay the reply
```

## Why this is interesting

Most ESP32 DNS sinkholes load the blocklist (domain *strings*) into RAM, so they
demand PSRAM. This project stores fixed **5-byte (40-bit) hashes in flash** instead:

| | string-in-RAM approach | this (hash-in-flash) |
|---|---|---|
| Hardware | ESP32 + PSRAM (~$8) | ESP32-C3, no PSRAM (~$2) |
| 141k domains | ~2.5 MB of RAM | **0.67 MB of flash** |
| RAM used | most of it | depends on board and firmware |
| Lookup | string compare | indexed flash lookup; timing varies by device |
| Collisions | n/a | 0 at 141k (1 at 537k) |

**Why 40 bits?** It's the sweet spot for this flash budget. Collisions follow the
birthday bound — at 141k domains you get ~0, at 537k about 1 (i.e. one unlucky
domain gets over-blocked). Dropping to 32 bits would save 20% of the flash but
cost ~7 collisions at 250k; going to 64 bits wastes 3 bytes per domain to solve
a problem you don't have.

The same trick works on bigger chips — it isn't a C3 workaround. On a 16 MB
ESP32-S3 these hashes hold **~2.7M domains** vs ~466k for strings in 8 MB of
PSRAM. Hashes in flash beat strings in PSRAM basically everywhere; the C3 just
makes it undeniable.

## Hardware

- Any **ESP32-C3** board (tested on a C3 SuperMini), 4 MB flash, **no PSRAM needed**
- Classic **ESP32** (DevKit / WROOM, 4 MB) also builds: `pio run -e esp32dev -t upload` and `pio run -e esp32dev -t uploadfs` (confirmed on real hardware in #40; the C3 is the main tested target). Its temperature reading is uncalibrated, so treat it as approximate.
- **ESP8266** (NodeMCU / D1 mini / any ESP8266EX with 4 MB flash) also builds: `pio run -e esp8266 -t upload` — see [ESP8266 notes](#esp8266-notes) for what changes
- Power it from a **stable USB source** (a phone charger or your router's USB port).
  Cheap/loose USB-C→A adapters can brown out the radio during WiFi transmit.
- A **USB-A → USB-C dongle** lets it plug straight into the spare USB port on the
  back of most routers — no power supply, no extra box.

### ESP8266 notes

The ESP8266 runs the blocker too — it never had PSRAM to begin with, and the whole
blocklist lives in flash as 40-bit hashes either way. It is the slowest and most
cramped target, but it is the cheapest board you can plug into a router.

```bash
pio run -e esp8266 -t upload
pio run -e esp8266 -t uploadfs
```

What changes on the ESP8266 (the C3 and classic-ESP32 builds are untouched):

| | ESP32-C3 | ESP8266 |
|---|---|---|
| Flash used | varies by build | varies by build; 1,044,464-byte app slot |
| Static RAM | varies by build | varies by build; 80 KB total |
| Flash index (`INDEX_ENTRIES`) | 4096 | 1024 |
| Hash cache (`CACHE_SIZE`) | 256 | 64 |
| Tracked clients / custom domains | 96 / 200 | 32 / 50 |
| Client identification | IP + MAC (lwIP ARP table) | IP only (no ARP table exposed) |
| Temperature reading | internal sensor | 0 °C (no sensor) |
| Filesystem | 1.3 MB LittleFS | 1 MB LittleFS |

The smaller index still resolves the 112,556-domain default list with no misses: the
widest bucket is 112 hashes, well inside the 256-hash scan window, so every stored
hash stays reachable. If you load a much larger list, raise `INDEX_ENTRIES` and keep
`MAX_RANGE >= ceil(domains / INDEX_ENTRIES)` — `inFlash()` clamps the bucket it scans
to `MAX_RANGE`, so a too-small value silently misses hashes.

Two shims make it work: `src/prefs_shim.h` backs the ESP32's NVS `Preferences` API
with the ESP8266's EEPROM, and `getMac()` is stubbed out (the ESP8266 exposes no ARP
table). Firmware OTA stages the image in the free sketch space between the app and
the filesystem, and verified HTTPS blocklist fetches use BearSSL instead of mbedTLS.
The ESP8266 has limited free RAM, so TLS downloads can fail if memory is exhausted.

### Enclosure

A printable case for the C3 SuperMini: [`hardware/esp32-c3-supermini-enclosure.stl`](hardware/esp32-c3-supermini-enclosure.stl)

Printing notes:
- No supports needed; 0.2 mm layers, ~15% infill is plenty.
- **Keep the antenna end clear.** The C3's PCB antenna is the zig-zag trace on the
  short edge opposite the USB-C port — don't bury it in solid plastic or put metal
  near it, or your RSSI will suffer.
- Leave the vents open: the board idles around 45–55 °C.

The C3 case does **not** fit an ESP8266 dev board (it is 44 × 25 mm, sized for
the SuperMini footprint). For NodeMCU / D1 mini class boards use the parametric
case: [`hardware/esp8266-enclosure.py`](hardware/esp8266-enclosure.py) writes the
STL itself (no CAD tool needed), and
[`hardware/esp8266-enclosure.scad`](hardware/esp8266-enclosure.scad) is the same
geometry for OpenSCAD. Pre-generated for the 30 × 58 mm NodeMCU:
[`hardware/esp8266-nodemcu-enclosure.stl`](hardware/esp8266-nodemcu-enclosure.stl)

Measure the board first — width across the two header rows, and length from the
USB end to the antenna end — then regenerate:

```
python3 hardware/esp8266-enclosure.py --board-w 30 --board-l 58 --out case.stl
```

It is a tray: the board drops in from the top, the side ribs catch the header
strips, the end wall leaves a slot for the USB plug, and the antenna end is left
open. Same printing notes as above.

## Install on an ESP32: step by step

This guide is for a **classic ESP32 DevKit / WROOM with 4 MB flash**. An ESP32-C3
or ESP8266 needs its own PlatformIO environment and firmware; the images are not
interchangeable. Follow the steps in order for a new installation. For other boards,
use the [board-specific commands](#other-boards-esp32-c3-and-esp8266).

> **Already using DNS Shield?** Jump to [Update an existing ESP32](#update-an-existing-esp32).
> Uploading a filesystem replaces the current blocklist and other stored files.

### Step 1: Get the things you need

1. A classic ESP32, a USB **data** cable, and a 2.4 GHz Wi-Fi network.
2. [VS Code](https://code.visualstudio.com/), the [PlatformIO IDE extension](https://platformio.org/install/ide?install=vscode), and Python 3.
3. This project downloaded or cloned onto your computer. Open its folder in VS Code.
4. Internet access to install build dependencies and download blocklist sources.

### Step 2: Set your passwords

1. In the VS Code Explorer, open the `src` folder.
2. If `secrets.h` does not already exist, copy `secrets.example.h` and name the
  copy `secrets.h`. **Do not overwrite an existing secrets file.**
3. Open `secrets.h` and set your own `WEB_USER`, `WEB_PASS`, and `OTA_PASS`.
  These protect the dashboard and network firmware updates; do not keep the
  example passwords.
4. For the simplest Wi-Fi setup, leave `WIFI_SSID` and `WIFI_PASS` as placeholders.
  You will enter Wi-Fi details on the ESP32's setup page later.
5. Save the file. It is ignored by Git; **never publish your real passwords**.
  Compiled firmware contains the configured dashboard and OTA passwords, as well
  as any compiled-in Wi-Fi credentials, so keep that firmware image private too.

### Choose the IP address (before building)

In `secrets.h`, choose **one** option:

- **No static IP:** Leave `WIFI_STATIC_ENABLED` set to `0`. The router assigns
  an address using DHCP. For a stable DNS address, reserve that address for the
  ESP32 in the router's DHCP settings.
- **Yes, static IP:** Set `WIFI_STATIC_ENABLED` to `1`, then fill in
  `WIFI_STATIC_SSID`, `WIFI_STATIC_ADDRESS`, `WIFI_STATIC_GATEWAY`,
  `WIFI_STATIC_SUBNET`, and `WIFI_STATIC_DNS` between their quotation marks. Enter
  the exact Wi-Fi name in `WIFI_STATIC_SSID`, even if you will enter the password
  later in the setup portal. For example, on a `192.168.0.x` network a router
  might use gateway `192.168.0.1` and subnet `255.255.255.0`; your network may
  differ. Choose an unused address outside the router's DHCP pool, and use a
  reachable DNS server for `WIFI_STATIC_DNS`.

Static settings apply **only** to the named Wi-Fi network; other saved networks
use DHCP. Incorrect static settings can make the ESP32 unreachable. If it cannot
connect, its setup hotspot appears; correct the file, rebuild, and upload the new
firmware. These options are build-time settings, not fields in the Wi-Fi portal.

**Upgrading an existing device:** This version defaults to DHCP when these settings
are absent, including with an older `secrets.h`. If your router relies on a fixed
ESP32 DNS address, configure your existing static settings before building or reserve
the address in your router. Confirm the settings before flashing; otherwise DNS
service may be interrupted.

### Step 3: Build the firmware and blocklist

Open a **PlatformIO terminal** in VS Code, with the project folder as its current
directory. Run these commands one at a time:

```bash
pio run -e esp32dev
python3 tools/build_blocklist.py data/blocklist.bin
```

Wait for both commands to finish successfully. The first builds the firmware; the
second downloads and prepares the default blocklist. If a download fails, check
your internet connection and try again. The ESP32's dashboard CA setting is not
needed for this local build; Python still needs its normal HTTPS trust setup.

### Step 4: Connect and flash the ESP32

1. Connect the ESP32 to your computer with the USB data cable.
2. Close any serial monitor that is using the board's port.
3. For a **new installation**, run these commands one at a time:

  ```bash
  pio run -e esp32dev -t upload
  pio run -e esp32dev -t uploadfs
  ```

4. Wait for each command to report success, and keep the board powered.

**Warning:** `uploadfs` replaces the ESP32's LittleFS filesystem, including its
existing blocklist, custom domains, bans, and other stored files. Do not use it for
a routine firmware update. USB firmware flashing can also rewrite the partition
table. If the device already contains data, back it up and verify its existing
partition layout matches `partitions.csv` before flashing; repartitioning can make
data inaccessible.

If the board is not detected, check the USB cable and serial driver, select the
correct port in PlatformIO, and close other serial monitors. Some boards require
holding **BOOT** while the upload starts.

### Step 5: Connect the ESP32 to Wi-Fi

1. After the ESP32 starts, look for a Wi-Fi hotspot named **C3-AdBlock-XXXX**.
2. Connect to it. If the setup page does not appear automatically, open
  **http://192.168.4.1** while still connected to the setup hotspot. If that
  address does not work, check the setup address printed in the serial monitor.
3. Select your normal Wi-Fi network, enter its password, and save. The ESP32 will
  restart and connect. The setup hotspot is open, so use it in a trusted place.
4. Reconnect your phone or computer to the normal Wi-Fi network.

If you configured Wi-Fi in the secrets file or the board already has saved Wi-Fi,
it may connect directly instead of starting the setup hotspot.

### Step 6: Find and open the dashboard

In the PlatformIO terminal, open the serial monitor:

```bash
pio device monitor -e esp32dev
```

Look for the IP address printed after Wi-Fi connects. On a device on the same
network, open **http://&lt;ESP32-IP&gt;** in a browser. For example, if the monitor
shows `192.168.1.30`, open **http://192.168.1.30**. Alternatively, try
**http://c3adblock.local** if your network supports mDNS. Use your dashboard
username and password when prompted.

Check that the dashboard shows a blocklist and is online. When ready, configure
your router or a test device to use the ESP32's reachable IP as DNS, then check
the dashboard's **Request activity**. A DHCP address can change; for a reliable
DNS address, reserve the device's address on the router or configure a suitable
static address. Dashboard HTTP and DNS are unencrypted; use a trusted network.

![DNS Shield dashboard preview showing example statistics](docs/dashboard-preview.png)

*Dashboard preview with fictional sample data; values on your device will differ.*

### Other boards: ESP32-C3 and ESP8266

Follow the same password and Wi-Fi setup steps above, but use the matching commands
below in place of the classic ESP32 commands. These target 4 MB boards. Check your
board model before flashing; firmware binaries are **not interchangeable**.

**ESP32-C3** (such as C3 SuperMini):

```bash
pio run -e c3
python3 tools/build_blocklist.py data/blocklist.bin
pio run -e c3 -t upload
pio run -e c3 -t uploadfs
pio device monitor -e c3
```

**ESP8266** (NodeMCU / D1 mini):

```bash
pio run -e esp8266
python3 tools/build_blocklist.py data/blocklist.bin
pio run -e esp8266 -t upload
pio run -e esp8266 -t uploadfs
pio device monitor -e esp8266
```

Only run `uploadfs` for a new installation or when intentionally replacing all
filesystem data; it erases the existing blocklist and saved files. Check the existing
partition layout before flashing an already-used device. The ESP8266 has a smaller
filesystem, so a large generated blocklist may not fit. For a dashboard firmware
update, select the matching `.pio/build/c3/firmware.bin` or
`.pio/build/esp8266/firmware.bin`, not another board's image. The existing browser
installer has not been verified for this fork; use PlatformIO instead.

### Update an existing ESP32

1. Build the new firmware with `pio run -e esp32dev`.
2. Open the dashboard and select **Blocklist & firmware updates → Firmware update**.
3. Choose `.pio/build/esp32dev/firmware.bin` and select **Flash firmware**.
  The `.pio` folder may be hidden in your file chooser. Do **not** choose the
  similarly named firmware from the `c3` folder.
4. Keep the ESP32 powered while it updates and restarts. DNS pauses briefly.

This dashboard firmware update does not replace the blocklist filesystem. For a
manual blocklist update, use **Blocklist upload** in the dashboard. Scheduled
downloads require the HTTPS CA configuration described below.

### Your own blocklists

`build_blocklist.py OUT.bin [SOURCE ...]` takes any mix of URLs and local files, in any of
these formats:

- **hosts files** — `0.0.0.0 ads.example.com tracker.example.com` (all domains on the line are included)
- **plain domain lists** — one domain per line
- **AdGuard / Adblock basic rules** — `||ads.example.com^` blocks, `@@||ok.example.com^`
  removes a domain (e.g. to mirror an AdGuard Home allowlist)

A blocked domain also blocks its subdomains. Rules a DNS hash list can't express (regex,
wildcards, `$` modifiers, cosmetic `##` rules) are skipped and counted. An `@@` rule only
un-blocks that exact entry — it can't carve a subdomain out of a blocked parent. If a source
can't be downloaded the build stops instead of silently producing a smaller list
(`--allow-missing` to override).

### WiFi setup (no re-flash needed)

If it can't connect (or you never set `secrets.h`), it starts an open access point
**`C3-AdBlock-XXXX`** with a captive portal — join it from a phone, pick your network,
type the password, done. To move it to a new network later: click **Forget WiFi** on
the dashboard, or hold the **BOOT** button while powering on, and the setup portal
comes back. (`/forgetwifi` requires auth now, so it's no longer a bare URL you can
just visit — see Security below.)

Some C3 SuperMini boards have a poorly matched antenna and misbehave at full TX power
(#50). The setup AP always runs at 8.5 dBm, and if the C3 can't join your WiFi at full
power it retries once at 8.5 dBm. To pin a power level, build with e.g.
`-DWIFI_TX_POWER=WIFI_POWER_8_5dBm` in `build_flags`.

## Over-the-air updates (no more USB)

The dashboard at **http://c3adblock.local** does it all:

- **Blocklist** — drop a freshly built `blocklist.bin` into *Blocklist → Upload*, or set a
  URL under *Remote auto-update* and the device pulls a prebuilt `blocklist.bin`
  on a schedule. This fork's blocklist workflow publishes it at:
  `https://github.com/chaithu-lets-code/DNS-Shield-ESP32/releases/download/blocklist/blocklist.bin`
  This URL works only after the GitHub Actions blocklist workflow runs successfully and
  publishes the release. Remote downloads require the trusted CA configuration below.
- **Firmware** — for a classic ESP32, upload `.pio/build/esp32dev/firmware.bin` under *Firmware → OTA update*; the
  device verifies it and reboots into the new image. Or push over WiFi from the CLI:
  ```bash
  pio run -t upload --upload-port c3adblock.local --upload-protocol espota
  ```

**Remote update security:** HTTPS certificate and hostname verification is required;
plain HTTP and redirects to non-HTTPS URLs are rejected. In the dashboard's
**Trusted HTTPS certificate** section, paste PEM CA certificates obtained through a
trusted source for the download server and every redirect host. Multiple PEM
certificates may be pasted together (maximum 8192 bytes). Do not paste private keys.
GitHub releases redirect to another host, which may need a different CA. The device
also needs time to synchronize after connecting to Wi-Fi. Fetch now reports an error
if the clock, CA, certificate chain, or hostname cannot be verified; there is no
insecure fallback. Existing HTTP update URLs must be changed to HTTPS and existing
installations must configure trusted CAs before automatic downloads will work.

**Blocklist health** shows installed bytes and the last successful upload or remote
update when the clock was synchronized. A list is marked outdated after 30 days;
preinstalled lists and updates made before time synchronization show an unknown age.
Updates stage and validate the new file before replacing the active list. If the
filesystem cannot hold both lists, the update is rejected and the current list is
kept; use a smaller list or free space and retry. This protection applies to dashboard
uploads and remote fetches, not `uploadfs` or a factory reset. Power-loss recovery
and filesystem replacement should still be verified on each target device.

**Recent DNS queries** is optional and disabled after every restart. When enabled it
keeps at most eight normalized domain names in RAM, without client IPs; clear removes
the entries and disabling also clears them. Access and controls require dashboard
credentials. “Allowed” means the filter did not block a request, not that the
upstream resolved it successfully. Dashboard HTTP, including credentials and log
contents, is not encrypted; use it only on a trusted network.

**4 MB flash tradeoff:** firmware OTA needs *two* app slots, which leaves ~1.3 MB for the
blocklist (**~250k domains max**). The aggressive 537k "ultimate" list only fits the
single-app partition table (no firmware OTA). Pick your tradeoff in `partitions.csv`.

## Security

The dashboard's read-only view (`/`, `/stats.json`) stays open, but every
state-changing endpoint requires **HTTP Basic Auth** (`WEB_USER`/`WEB_PASS` from
`secrets.h`):

- `/ban`, `/addblock`, `/unblock`, `/forgetwifi`
- `/upload`, `/update` (blocklist and firmware OTA)
- `/setupdate`, `/fetchnow`, `/updateca`
- `/querylog`, `/querylog/control` (query-log read and controls)

Network OTA (`ArduinoOTA`, e.g. `pio run -t upload --upload-port c3adblock.local
--upload-protocol espota`) requires `OTA_PASS` from the same file.

Without this, anyone who could reach the device on the LAN could reflash it
with arbitrary firmware or rewrite the blocklist with zero credentials — worth
knowing given the device sits in the path of every DNS query on your network.
Custom blocked-domain names are also HTML-escaped before being rendered on the
dashboard, closing a stored-XSS path where a domain string containing markup
(added via `/addblock`) would otherwise execute in the viewing browser.

**Basic Auth here is a LAN-trust-boundary control, not encryption.** Everything
is plain HTTP on :80 — this chip has no realistic budget to run a TLS server.
Basic Auth credentials are base64 (not encrypted) and sent on every authenticated
request; anyone who can already sniff your LAN traffic (open/guest WiFi, ARP
spoofing) can read them off the wire. This hardens against the common case —
another device on your network hitting the API with no credentials at all, or a
browser tab CSRF'ing it — not against an on-path network attacker.

**CSRF via cached Basic Auth:** browsers auto-attach cached Basic Auth
credentials to *any* subsequent request to an already-authenticated origin —
including one triggered by a totally unrelated page the same browser visits
later (e.g. `<img src="http://c3adblock.local/forgetwifi">`, no JS required).
That would let any webpage silently drive this API once you've logged into the
dashboard once, regardless of who's on your LAN. Every mutating endpoint above
now also requires a custom `X-Requested-With: c3-adblock` header, which a plain
`<img>`/auto-submitted `<form>` CSRF can't attach (only same-origin `fetch()`
can, which is what the dashboard's own JS does) — this is why `/forgetwifi` is
no longer a bare URL you can visit directly; use the dashboard button instead.

**Default credentials:** if `secrets.h` still has the placeholder
`CHANGE_ME_WEB_PASSWORD` / `CHANGE_ME_OTA_PASSWORD` values from
`secrets.example.h`, the device boots with a "password" that's public (it's
sitting in this repo's example file). The firmware logs a warning over serial
and shows a banner on the dashboard when this is the case — but it will still
boot and run, so don't skip setting real values in `secrets.h` before trusting
this on a network you don't fully control.

Out of scope for now: the WiFi setup portal's access point (`C3-AdBlock-XXXX`)
is still open (unencrypted) by design — it needs to be joinable without knowing
a password first. The real WiFi password you type into the portal is only as
safe as that local radio link during the brief setup window.

## Use it

Point a device's DNS at the C3's IP, or add it as a **secondary resolver** behind
your main DNS.

**DNS diagnostics:** the dashboard's Request activity panel shows when the last
valid DNS request arrived and how many tracked clients sent requests in the last
five minutes. No requests since restart or no recent requests may mean clients
are bypassing this resolver, but it can also mean they are idle. A router that
forwards DNS may appear as the only client. The device does not log domain names
for these diagnostics; activity resets on restart.

**Upstream resolver:** allowed lookups go to Quad9 by default. You can change it under
**UPSTREAM DNS** on the dashboard (presets, any IPv4, or "use router's DNS"). Keep a public
resolver if this box is the *backup* for a Pi-hole/AdGuard your router hands out, because
forwarding to it would fail exactly when the backup is needed. (From China, AliDNS
`223.5.5.5` is much faster than Quad9; see #47.)

**IPv6:** this resolver answers over IPv4. If your router also advertises an IPv6 DNS
server (RDNSS/DHCPv6), devices may use that and bypass the blocker, so turn it off or point
it elsewhere on the router.

Test:

```bash
dig @<c3-ip> doubleclick.net   # -> 0.0.0.0  (blocked)
dig @<c3-ip> github.com        # -> real IP  (forwarded)
```

## Gotchas (learned the hard way)

- **ModemManager** (default on Fedora/Ubuntu) grabs `/dev/ttyACM0` and toggles
  DTR/RTS, which **resets the C3** and blocks serial. Fix:
  ```bash
  sudo systemctl stop ModemManager
  echo 'ATTRS{idVendor}=="303a", ENV{ID_MM_DEVICE_IGNORE}="1"' | sudo tee /etc/udev/rules.d/99-esp-no-modemmanager.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- The C3's USB-Serial-JTAG console can swallow early boot output until the host
  connects (`while(!Serial)` helps).
- DNS clients add an **EDNS OPT** record; a blocked reply must contain only the
  question + answer (ANCOUNT=1, NSCOUNT=ARCOUNT=0) or it's malformed.

## Done / how it could grow

- ✅ Web dashboard — per-client block/allow counts, ban a client, add custom domains
- ✅ mDNS (`c3adblock.local`) for discovery
- ✅ OTA — firmware + blocklist update over WiFi, plus scheduled remote blocklist pulls
- ✅ Captive-portal WiFi setup (no hardcoded creds)
- ✅ Blocklist validation; when space is insufficient, an update can remove the old list before the replacement is validated
- ✅ Configurable upstream resolver
- ✅ DNS answer cache + non-blocking forwarding
- ⬜ Independently built and tested browser web-installer
- ⬜ Smaller on-flash format (#3/#21): 3-byte suffixes, ~40% more domains per MB
- ⬜ Act as the DHCP server (hand itself out as DNS) for true plug-and-play

## Credits

Based on [M-Abozaid/esp32-c3-adblock](https://github.com/M-Abozaid/esp32-c3-adblock) by Zed and contributors. The upstream project credits [s60sc/ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker) for the idea of answering 0.0.0.0 for blocklisted domains. This fork retains the upstream MIT copyright notice.

## License

MIT — see [LICENSE](LICENSE).
