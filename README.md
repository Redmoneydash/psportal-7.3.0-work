# PlayStation Portal 7.3.0 Temporary Root (Windows Local Method)

Achieves **temporary (RAM-only) root** on the PlayStation Portal (firmware 7.3.0) using a Windows PC as the MITM server over Mobile Hotspot. No ESP32 hardware needed. Installs a custom launcher (PFP) and enables wireless ADB. Rebooting the Portal returns it to stock.


## Acknowledgments

Thanks to milh0usec and Sylens for the exploit research.


## How It Works

1. Windows Mobile Hotspot creates an isolated WiFi network
2. `pspp_server.py` runs DNS + SNTP + HTTP/HTTPS on the hotspot interface, intercepting all Portal traffic
3. Portal connects to hotspot, hits a PlayStation URL, gets served the exploit page instead
4. Exploit page triggers GPU-based PTE capture → kernel physical memory read/write
5. Stage 2 shellcode: sets SELinux permissive, zeroes cred UIDs/GIDs, grants full capabilities
6. Post-root script (`install_strb.sh`): installs APK via `pm install`, sets HOME role, restores ADB

## Firmware Compatibility

- **7.3.0:** Verified working (full root + PFP install achieved Dec 26 2026)
- **5.1.0 / 6.x.x:** Use the original ESP32 method or adapt addresses

## Prerequisites

- **Windows 10/11** with Mobile Hotspot capability
- **Python 3** (for pspp_server.py)
- **ADB** (`platform-tools` in PATH or at `C:\Users\<you>\platform-tools\`)
- **TLS certs** in `certs/` (eMudhra chain leaf — `make_certs.py` generates these)
- No ESP32 board needed

## Quick Start — Full Root + Install

### 1. Start the hotspot

Windows Settings → Network → Mobile Hotspot → **On**
- SSID: `PS5-OFFLINE` (or any name, just connect Portal to it)
- Note the gateway IP (usually `192.168.137.1`)

### 2. Start the MITM server

```powershell
cd C:\Users\Owner\psportal-root
python scripts/pspp_server.py --root . --gw 192.168.137.1 --dns-bind 192.168.137.1
```

This starts DNS (:53), SNTP (:123), HTTP (:80), HTTPS (:443) all bound to the hotspot interface.

### 3. Connect the Portal to the hotspot WiFi

On the Portal: Settings → Network → Set Up Internet Connection → pick your hotspot SSID.

### 4. Trigger the exploit

On the Portal: Settings → System → Software Update → **View details**.
The Portal fetches a PlayStation URL, DNS redirects to pspp_server, exploit page loads automatically.

Watch pspp_server output — it shows the exploit stages running.

### 5. Prepare your ADB key

The install script (`install_strb.sh`) injects your ADB public key into the Portal so you can reconnect after root. You **must** push your own key — the repo does not include one.

```powershell
# Your key is typically at:
#   C:\Users\<you>\.android\adbkey.pub
#
# Copy it so it can be pushed alongside the other files:
copy "$env:USERPROFILE\.android\adbkey.pub" adbkeys
```

### 6. Obtain PFP launcher APK

The PFP launcher APK (`pfp.apk`, ~72 MB) is not included in this repo. Download it from [PlayFieldPortal](https://github.com/JohnnyCollado/PlayFieldPortal) and place it at:

```
serve_www/pfp.apk
```

### 7. Once rooted, push files and run the install chain via ADB

```powershell
# Find Portal IP
arp -a | Select-String "192.168.137"

# Connect
adb connect <Portal-IP>:5555

# Push exploit DEX + install script + APK + your ADB key
adb push r6z_strb.dex /data/local/tmp/r6z.dex
adb push install_strb.sh /data/local/tmp/zz.sh
adb push serve_www/pfp.apk /data/local/tmp/pfp.apk
adb push adbkeys /data/local/tmp/adbkeys

# Fire the install chain
adb shell 'cd /data/local/tmp; nohup sh -c "CLASSPATH=/data/local/tmp/r6z.dex ANDROID_ROOT=/system ANDROID_DATA=/data app_process64 /system/bin RootAdb run > /data/local/tmp/adb_rb.log 2>&1" </dev/null >/dev/null 2>&1 &'

# Wait ~35 seconds, then check
adb shell cat /data/local/tmp/fin.txt
# Expected: FORBID=1, PMRC=0, AMRC=0, HOMERC=0
```

All changes are RAM-only. `/data/local/tmp` is wiped every boot — re-push all files each time.

## Key Files

| File | Description |
|---|---|
| `r6z_strb.dex` | Working exploit DEX (STRB fix at offset 0x5A08) |
| `install_strb.sh` | Post-root script: pm install, HOME role, ADB key inject |
| `scripts/pspp_server.py` | Windows MITM server (DNS + SNTP + HTTP + HTTPS) |
| `certs/` | TLS certs for HTTPS interception (eMudhra chain) |
| `payloads/info.json.jwt` | Fake update manifest JWT |
| `serve_www/` | Exploit page + JS payloads served to Portal |
| `scripts/patch_dex.py` | DEX patcher (embeds stage2 binary into DEX) |

## What a Successful Run Looks Like

```
ROOT_STAT hit=1 ...
S2                  <- stage2 entered
OK                  <- swapper/0 validated at init_task
FK                  <- task found in walk
C2                  <- cred pointer validated
C3                  <- cred writes completed
UID 00000000        <- getuid returned 0 = ROOT
SID                 <- SELinux set to permissive
AB                  <- fork+exec child spawned
DN / CH             <- child running post-root script
```

Hit rate ~2/3 on fresh boot. GPU degrades after ~7 runs — reboot Portal and retry.

## Device Info

- **SoC:** Qualcomm SM6225 (bengal), Cortex-A53/A55
- **Kernel:** 5.15.74-android13-8-g2f20af97847f (GKI)
- **Android:** 13
- **GPU:** Adreno (Qualcomm KGSL)
- **Display:** BOE 1280p DSI, 1080x1920
- **init_task PA:** `0x42b61280`
- **selinux_enforcing PA:** `0x42cbd8b8`

## Project Layout

- **`myroot/`** — Pre-DEX native shellcode (superseded by `r6z_strb.dex` but kept as reference)
  - `myroot.c` — v229 stage2: kernel phys R/W via GPU PTE, cred zeroing, SELinux disable, fork+exec ADB setup
  - `myroot_v200_template.c` — frozen known-working template (b64=30552, pad seed=7) — do not modify, copy to myroot.c
  - `myroot.ld` — linker script: stage1 at 0x543c, stage2 at 0x6000
  - `myroot_s1.bin` / `myroot_s2.bin` — compiled stage1 + stage2 binaries
- **`scripts/`** — Build and runtime tools
  - `pspp_server.py` — Windows MITM server (DNS + SNTP + HTTP + HTTPS on hotspot interface)
  - `patch_dex.py` — embeds stage2 binary into a DEX at the correct offset
  - `splice_package.py` — builds ABX packages.xml with injected package entry (pre-STRB workaround)
- **`serve_www/`** — Exploit page served to Portal over HTTPS
  - `index.html` — entry point, loads the JS exploit chain
  - `v8prim.js` — V8 heap primitives (ArrayBuffer corruption, addrOf/fakeObj)
  - `payload_730.js` — 7.3.0-specific kernel addresses and offsets
  - `root_adb.js` / `root_adb_payload.js` — GPU PTE capture → kernel R/W → root + ADB
  - `root_ui.js` — UI overlay for exploit status display
  - `rc.sh` — post-root shell script (older version, superseded by `install_strb.sh`)
  - `magisk` — Magisk binary (pushed to device for `magiskpolicy` use)
- **`certs/`** — TLS certs for HTTPS interception (eMudhra CA chain)
  - `chain.pem` — full CA chain, `leaf_cert.pem` / `leaf_key.pem` — server cert+key, `server.pem` — combined
- **`docs/`** — Research notes
  - `INSTALL_AND_ADB_NOTES.md` — full install + ADB auth timeline, gate logic, packages.xml ABX format, scan-drop method
  - `PUP_DECRYPT_ANALYSIS.md` — PUP firmware decryption via skyapp TZ trustlet
  - `SKYAPP_ORACLE_ANALYSIS.md` — HIDL ISecure interface, cryo_ota API, key rotation
  - `UNTETHERED_ADB.md` — persistent wireless ADB setup
  - `USB_DATA_COM5.md` — USB data connection notes
- **`payloads/`** — Fake update manifest JWTs served by pspp_server to trigger the exploit page
- **`tools/`** — `make_certs.py` (generates the eMudhra chain certs)

## Important Rules

- **NEVER reboot to slot B** — stay on slot A (known-good)
- **Portal caches JS aggressively** — bump `?v=` query strings in index.html after changes

## Lessons Learned

### Why STRB matters (the whole exploit hinges on this)

The original DEX used `STR wzr, [x8, #352]` — a 4-byte zero write to `selinux_enforcing`. But the kernel's `selinux_state` struct packs `enforcing` (1 byte) next to `initialized` (1 byte). STR zeroed both, which:

- Killed binder service registration — `service list` returned 0 services on post-exploit boots
- Made `pm install`, `am`, `cmd`, `settings` all dead — no PackageManager, no ActivityManager
- Caused `SELinux.restorecon` in system_server to fail with ENODATA (NULL context from corrupted sidtab)

`r6z_strb.dex` changes that single instruction to `STRB wzr, [x8, #352]` — a 1-byte write that zeroes only `enforcing` and preserves `initialized`. Services work, pm install works, everything works.

**Brick #2 (STR):** With `initialized` zeroed, every file written after the exploit lands gets the `unlabeled` SELinux context instead of its proper label. Those files become undeletable and unopenable by normal processes (`delete()`/`open()` fail). On reboot the framework chokes on the mislabeled files it can't clean up → boot loop. **Recovery:** if ADB is still authorized, connect and delete the mislabeled files. Without ADB, there is no known recovery — watchdog never fires and Rescue Party never triggers. The STRB fix prevents this entirely.

### packages.xml ABX injection (pre-STRB workaround)

Before the STRB fix, with pm/am dead on rooted boots, the only install path was file-level:

1. **Scan-drop** the APK into `/data/app/~~<22-char-b64>==/<pkg>-<22-char-b64>==/base.apk` with `system:system` ownership, mode 755/644, label `apk_data_file`
2. **Splice a `<package>` entry** into `/data/system/packages.xml` (ABX binary XML format) with `privateFlags="131080"` (0x20008 = HIDDEN_API_ENFORCEMENT_DEFAULT + FLAG_PERSISTENT) to pass the ProcessList launch gate
3. **Include the APK's signing cert** as `<sigs><cert index=N key=DER>` — pm verifies stored cert against the actual APK signature at boot and rejects mismatches

This worked for passing the launch gate with PFP's own cert extracted from its APK signature block. What did NOT work was injecting the **platform cert** to get true privileged status — the cert must match what actually signed the APK, and Sony's production key (`CN=SIE DWC APK Pkg Key`, 4096-bit RSA) is obviously not available.

The STRB fix made all of this unnecessary — `pm install -r -g` works directly under root with the FORBID prop poked.

**Brick #1 (cert injection):** Injecting PFP's cert into the ABX cert table shifted or corrupted the existing cert index entries that framework packages depend on. On reboot, `framework-res.apk` (signed by Sony's platform key) failed its stored-cert-vs-APK verification → boot loop. **Recovery:** open the Portal, short the test points to the left of the screen ribbon cable while booting — watchdog triggers and boots to recovery mode, where you can factory reset.

**Theoretical fix:** If every system APK (all 96 packages) had been pulled, re-signed with the same cert as PFP, and `packages.xml` updated with that cert consistently, the signature checks would pass and the Portal would boot with PFP persistent. In practice not feasible — one missed APK or hardcoded signature check and you're back to a brick.
