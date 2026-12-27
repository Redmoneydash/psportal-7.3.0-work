# Untethered wireless adb on the PS Portal (7.3.0)

Goal: `adb connect <portal-ip>:5555` works at every boot with **no exploit**.
This is the combination of 4 persistent pieces — all verified on this unit
(2026-12-24): after reboot, port 5555 answers and the shell authorizes.

## The 4 pieces

### 1. Persistent TCP port — makes adbd listen on TCP every boot
```
setprop persist.adb.tcp.port 5555
```
`persist.*` props live in `/data/property` — survive reboot. adbd reads
`persist.adb.tcp.port` at start and opens the TCP listener by itself.

### 2. Persistent usb config — makes adbd START at boot
```
setprop persist.sys.usb.config mtp,adb      # or just 'adb'
svc usb setFunctions mtp                    # binds mtp + Adb functions now
settings put global adb_enabled 1
settings put global development_settings_enabled 1
```
adbd is `disabled` in init.rc — started by trigger on `sys.usb.config`
containing `adb`. `sys.usb.config` seeds from `persist.sys.usb.config`, so
this makes init start adbd every boot.

### 3. Authorized key — makes YOUR adb server accepted
```
mkdir -p /data/misc/adb
echo '<your adbkey.pub line>' > /data/misc/adb/adb_keys
chown system:system /data/misc/adb/adb_keys
chmod 644        /data/misc/adb/adb_keys
chcon u:object_r:adb_keys_file:s0 /data/misc/adb/adb_keys
```
Your public key is `C:\Users\<you>\.android\adbkey.pub`. ALL of perms+owner+
label matter: root-owned or unlabeled → adbd gets EACCES/ENODATA → device
shows `unauthorized`. (What we hit: dex wrote it root-owned → `unauthorized`
until rc.sh fixed ownership.)

### 4. adbd restart — so the running adbd binds both transports (optional now)
```
setprop ctl.restart adbd
```
Only needed in the rooted session that set things up, so USB `ffs.adb` binds
too. At subsequent boots adbd starts fresh with everything in place.

## Verify (no exploit)

After reboot:
```
adb connect 192.168.137.<ip>:5555
adb devices -l    →  should show "device" (not "unauthorized"/"offline")
adb shell id      →  uid=2000(shell) context=u:r:shell:s0
```

Note: post-boot wireless adb runs as uid 2000 shell — NOT root. Root commands
still need the exploit (or the su daemon once it's staying up on 5556).

## USB wired adb — the optional second path

Non-PD **USB-A-to-C** cable + rooted-run `hubPowerCtrl=1`:
```
echo 1 > /sys/devices/platform/soc/soc:qcom,usb-hub-data/hubPowerCtrl
```
- `hubPowerCtrl` does NOT persist (sysfs gpio, resets at boot) — needs a rooted
  run each boot, so it's a bonus path, not the primary.
- Device shows as `18d1:4ee2` (Google MTP+debug composite) — Windows binds
  WinUSB; adb sees transport `c8ee5bfc`.
- Side effect: Portal loses its DualSense grips/PS Link while plugged (they
  route to the PC).
- Without a rooted run, cable = charging only.

## What does NOT persist / still needs exploit

- `hubPowerCtrl=1` (USB gadget data path) — sysfs, per-boot.
- The prop flips (`forbid_installapk`, `app_install_only`, `debuggable`) —
  RAM-only, needed only to RUN installs/launches, not for adb.
- Root itself — adbd is shell uid 2000.
