# PS Portal USB-C data path on Windows — how we got COM5 + USB adb enumerated

Device: PS Portal 7.3.0-20261002.r1-rel, SM6225 (Bengal), Android 13.
Host: Windows PC (this machine), `adb` from LocalAppData platform-tools.
Reference: `ps-portal-shared\28-usb-c-data-and-adb.md` (the canonical writeup).

## What worked

1. **Rooted run** (one `uid0` exploit landing) — `rc.sh` sets:
   ```
   echo 1 > /sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl
   settings put global development_settings_enabled 1
   settings put global adb_enabled 1
   setprop persist.sys.usb.config adb       # also mtp via svc usb setFunctions
   setprop persist.adb.tcp.port 5555        # wireless adb at every boot? (testing)
   svc usb setFunctions mtp                 # binds mtp + Adb (18d1:4ee2)
   ```
2. **Cable**: non-PD path required — **USB-A-to-USB-C** (or USB-C hub → A-to-C adapter).
   Straight C-to-C fails: Sony hardcodes `usb_comm = 0` in USB-PD (`policy_engine.c`),
   so the PC powers off USB2/USB3 ~1.7 s after plug — before the Portal's 2.5 s
   `USB_HUB_RESET_EXCUTE_MS` timer switches `4e00000.dwc3` to peripheral mode.
3. After ~3-4 s the internal **CH334 hub (`1a86:8091`)** enumerates with:
   - Port 1: `054c:0ce6` DualSense grips
   - Port 2: `054c:0ecc` PlayStation Link adapter
   - Port 4: `18d1:4ee2` Snapdragon gadget (mtp + Adb) = `KHAJEG-QRD_CID` node

## What showed up on this PC (2026-12-24)

- `USB Serial Device (COM5)` = `USB\VID_054C&PID_0ECC&MI_04` — the **PS Link
  adapter's** CDC-ACM serial interface. Silent on open: no boot log, no response
  to `\r\n` / `help` / `AT` / Ctrl-C at 115200. Likely needs Sony's protocol or a
  gated activation. Research avenues: baud/DTR sweep, DFU channel
  (Qmaster does `PSWirelessFirmwareUpdateClient` DFU over USB with
  `VERIFY_UPDATE_IMAGE_*` CMAC checks), HID vendor-defined MI_00 control pipe.
- `KHAJEG-QRD_CID:043A_SN:689E3112` — the Snapdragon `4e00000.dwc3` gadget node.
- `c8ee5bfc  offline` in `adb devices -l` — USB adb gadget function is bound
  but `adbd` doesn't serve on that transport (zombie/half-bound). Wireless
  `192.168.137.218:5555` is the working adb path (uid 2000 shell).

## Important details

- `hubPowerCtrl` (`gpio75`) is the retail USB-data gate in
  `extcon-hub-gpio.c` — its sysfs `store` has **no `release_version` check**, so
  a root write of `1` flips it immediately. **It does NOT persist** — resets to
  `0` at every boot; needs a rooted run to re-enable each time.
- Side effect of `hubPowerCtrl=1`: the CH334's upstream switches to the external
  PC, so the Portal **loses its DualSense grips + PS Link** (they belong to the
  PC while attached). Unplugging or `echo 0 > hubPowerCtrl` returns them.
- `persist.sys.usb.config` / `adb_enabled` DO persist (`settings` db +
  `/data/property`), and `/data/misc/adb/adb_keys` persists — so USB adb may
  come up on its own at boot once a rooted run has set hubPowerCtrl=1 again.
- OTG/host-mode for card readers is a confirmed dead end: `smb5-lib.c` forces
  `EN_SNK_ONLY_BIT` (0 V VBUS) AND the PCB mux only routes the external port to
  the CH334 upstream — no path for SoC-as-host to external peripherals.

## Status

- Wired 480 Mbps USB enumeration: **works** (verified on Mac in doc28; the
  Windows equivalents observed here).
- USB adb transport `c8ee5bfc`: bound but `offline` — because the chain's adbd
  is started TCP-only and never attaches `ffs.adb`. Fix in v305: `setcon
  u:r:usbd:s0` + `setprop ctl.restart adbd` after `svc usb setFunctions mtp`
  → fresh adbd binds both TCP and the usb function. (`ctl.restart` needs the
  `usbd` SELinux ctx — plain `kernel` ctx gets denied by init's perm check.)
- COM5: enumerated, silent — parked for protocol research.
