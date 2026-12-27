# PlayFieldPortal install + persistent adb — working notes (2026-12-24)

Device: PS Portal 7.3.0-20261002.r1-rel, SM6225 (Bengal), Android 13.
Exploit: root_adb.js chain → init-managed adbd TCP:5555 → rooted `rc.sh` runs.

## UNTETHERED WIRELESS ADB — CONFIRMED WORKING (stock boot, no exploit)

`persist.adb.tcp.port=5555` + `persist.sys.usb.config` + `adb_enabled=1` +
`development_settings_enabled=1` all persist. Verified 2026-12-24 13:50: after a
plain reboot, `adb connect 192.168.137.218:5555` → `device` state, authorized,
`uid=2000(shell)` shell — zero exploit needed.

Auth details that mattered:
- `/data/misc/adb/adb_keys` must be `system:system` mode `644`, label
  `u:object_r:adb_keys_file:s0`, byte-exact copy of `~/.android/adbkey.pub`
  (md5 `0dc5afe8f12a6150f928cd913a207ba5`, 723 B).
- `unauthorized` persisted until `setprop ctl.restart adbd` (as `u:r:usbd:s0`)
  forced a key reload — a running adbd doesn't re-read keys on its own.
- adbd binary is `/apex/com.android.adbd/bin/adbd` (APEX module).
- Log proof of auth: `adbd_auth: loading keys from /data/misc/adb/adb_keys` →
  `adb client authorized`.

### adb_temp_keys.xml (AdbDebuggingManager) — the second auth layer

Per AOSP `AdbDebuggingManager` javadoc: adbd reads `adb_keys` directly, BUT
`adb_temp_keys.xml` holds (a) keys "allowed to connect without user
interaction as long as a subsequent connection occurs within the allowed
duration" (gated by `Settings.Global.ADB_ALLOWED_CONNECTION_TIME`) and
(b) `<wifiAP bssid="..."/>` = **trusted WiFi networks for wireless debugging**.

The device file is ABX (binary XML) but `Xml.resolvePullParser` accepts text
XML — schema:

```xml
<keyStore version="1">
  <adbKey key="<full pubkey line incl comment>" lastConnection="<ms epoch>"/>
  <wifiAP bssid="aa:bb:cc:dd:ee:ff"/>
</keyStore>
```

v308 rc.sh rewrites it (text XML) with our key, `lastConnection=4102444800000`
(year 2100 = always within window) + `<wifiAP>` for the hotspot BSSID grabbed
from `dumpsys wifi`, then `restorecon -R /data/misc/adb/` (both files showed
`?` label — AdbDebuggingManager's AtomicFile rewrites drop the xattr, and an
unlabeled file is unreadable to adbd under enforcing SELinux).

Also set: `adb_wifi_enabled=1`, `adb_allowed_connection_time=3153600000000`.

### RESOLVED: how stock-boot auth finally worked (2026-12-24 ~15:55)

Auth model (modern adbd): `framework_keys_` (pushed by AdbDebuggingManager over
the `adbd` unix socket) takes precedence — when non-empty, `adb_keys` FILE is
ignored. `AdbDebuggingManager` parses `adb_temp_keys.xml` ONCE into `mKeyMap`
at system_server start — mid-session file edits are invisible to it.

Timeline:
- 13:46 rooted run → adbd restart under permissive read the FILE → authorized;
  AdbDebuggingManager recorded our key into `adb_temp_keys.xml` with
  `connectionDeadline ≈ now + 1h` (default `adb_allowed_connection_time`).
- ~14:46 deadline expired → pushed set no longer contained our key →
  `unauthorized` on every later boot. File-key path masked by non-empty
  framework set.
- 15:14/15:21 rooted runs rewrote `adb_temp_keys.xml` (our key +
  `lastConnection=4102444800000` + `<wifiAP bssid>`), BUT the running
  AdbDebuggingManager kept its stale in-memory map.
- Device kept CRASHING (15:37, 15:45) → no clean shutdown → **the framework
  never flushed `mKeyMap` back over our file** → the text-XML entry survived.
- This boot: AdbDebuggingManager parsed OUR entry at init → pushed our key →
  `device` state, authorized — untethered wireless adb CONFIRMED.

Takeaway: the temp-key entry must be in the FILE when system_server boots —
and a crash-reboot (no orderly shutdown) is what let it survive. A clean
shutdown may re-flush a stale map over it; if auth is ever lost again,
re-write + crash-cycle (or trigger the RSA dialog and tap Always allow — that
writes mKeyMap permanently, no expiry).

### FINAL FIX (2026-12-24 ~16:1x): RSA dialog "Always allow"

The "Allow USB debugging?" dialog eventually popped and STAYED — user tapped
**"Always allow from this computer" + OK**. That writes the key into
`AdbDebuggingManager`'s confirmed `mKeyMap` → flushed to `adb_keys` as a
permanent entry → authorized at every boot, no expiry, survives clean
shutdowns. **Wireless adb is now bulletproof** — no exploit, no expiry, no
file tricks.

(If the dialog ever closes too fast on this device, `input tap <x> <y>` from
a still-authorized second transport can hit the checkbox/OK — screen is
1920x1080 landscape, ~280dpi.)

### Auth flapped again (~16:3x) — "Always allow" tapped but unauthorized later

Sequence: dialog tapped WITH "Always allow" checked → authorized immediately
on the next stock boot (`uid=2000` shell) → mid-session flapped back to
`unauthorized` — host keyfile unchanged (same md5/content, 12/21).

Best suspect: the year-2100 `lastConnection=4102444800000` we wrote into
`adb_temp_keys.xml` — `AdbDebuggingManager` likely prunes future-dated entries
as corrupt, so the pushed framework set lost our key mid-boot (framework set
non-empty-but-missing-us overrides the permanent file entry in modern adbd).

v315 fix: `lastConnection=$(date +%s%3N)` (real timestamp) — combined with
persisted `adb_allowed_connection_time=3153600000000` (~100 yr), a real
timestamp stays valid forever and can't be pruned. Fallback if still
flapping: `rm /data/misc/adb/adb_temp_keys.xml` + rewrite `adb_keys` in rc.sh
so the next stock AUTH registers as a brand-new fingerprint → RSA dialog
guaranteed → checkbox + OK → permanent confirm.

### "Always allow" confirmed does NOT persist across reboots (twice)

Tapped with checkbox checked → authorized that session + first subsequent
stock boot — then flapped back to `unauthorized` on later boots/connects
(host key unchanged). ⇒ the framework's confirmed-key file write is not
durably persisting on this build (likely SELinux enforcing blocks the
`adb_keys` AtomicFile write for system_server on stock boots — works during
rooted sessions under permissive, lost on reboot).

**Dialog path is a DEAD END.** Robust path instead: wipe
`/data/misc/adb/adb_temp_keys.xml` in rc.sh (keep `adb_keys` populated) →
`AdbDebuggingManager` loads empty `mKeyMap` at boot → pushes an EMPTY
framework key set → adbd falls back to FILE keys → our `adb_keys` key
authorizes every boot, nothing to expire or clobber.

Host-key rotation tested too (`adb keygen` + `ADB_VENDOR_KEYS`): a new
fingerprint DOES trigger the dialog, but same non-persistence — pointless.

### Reliable dialog-trigger recipe (verified ~17:0x)

- Portal sits ON the exploit webview page (qmaster webview idle — no
  AppTransitionService steals → dialog stays visible).
- Fire `adb disconnect`/`connect` in a loop; rotating host fingerprints
  (`adb keygen` → `ADB_VENDOR_KEYS`) forces a fresh AUTH fingerprint per
  connect — one of them pops the RSA dialog.
- Checkbox + OK → authorized (`uid=2000(shell)`) — takes 1-2 extra
  connects to settle.
- Caveat: even "Always allow" has flapped later on this build — treat the
  dialog as a per-session recovery tool, not a permanent fix.

### Full sepolicy pulled (~17:2x) — offline audit possible

World-readable on stock shell: `/system/etc/selinux/plat_sepolicy.cil` (2MB),
`/vendor/etc/selinux/vendor_sepolicy.cil` (907KB),
`/odm/etc/selinux/precompiled_sepolicy` (1MB binary). Copies at
`C:\Users\Owner\psportal-root\sepolicy\`.

Key findings:
- `system_server` HAS `apk_data_file file relabelfrom/relabelto`
  (plat:26391-26482) — restorecon perms exist. The ENODATA is NOT a missing
  rule: it's the dex's `selinux_state` poke breaking kernel-side context
  **validation** — `magiskpolicy` injects can't repair that; `permissive
  system_server` (v319) may still bypass it.
- `(type su)` + `(type su_exec)` exist (plat:3941-3944) but there is NO
  `typetransition * su_exec → su` anywhere and
  `neverallow domain su_exec file execute_no_trans` — su only reachable via
  the dex's init-context child, not a domain transition.
- `adbd → shell` transition on `shell_exec` confirmed (plat:adbd rules).
- `/sys/fs/selinux/policy` is NOT shell-readable (Permission denied) — but
  the on-disk CIL/precompiled files are.

### `am start` usable via authorized shell (stock boot)

`uid=2000` shell has START_ANY_ACTIVITY — can launch non-exported activities:
- `com.playstation.qlite.updaterui/.MainActivity` — LAUNCHED → **immediately
  rebooted the Portal** (update-mode entry point — do not call casually;
  potential intentional-reboot primitive)
- `com.android.systemui/.tuner.TunerActivity` — declared but class stripped
  ("does not exist"); most systemui Activities stripped similarly
- `com.android.settings` — **not installed** (only `settings.intelligence`,
  `settings.overlay.*` stubs) — no Settings app on this device
- `pm list packages -3` empty — zero third-party apps on stock;
  `qmaster/.MainActivity` is the only LAUNCHER activity.

## THE GATE LOGIC (services.jar disasm verified)

`VerificationParams.needForbidInstallApk` (classes2.dex):
```
if (get("ro.vendor.disable.forbid_installapk","0").equals("1")) return false;  // allow
if (getBoolean("ro.vendor.app_install_only.enable", false))      return false;  // allow
else compare signature to "android" package
```
Both props live in `/dev/__properties__/u:object_r:vendor_audio_prop:s0`:
- `ro.vendor.disable.forbid_installapk` name@0xd58  → value byte at name−92
- `ro.vendor.app_install_only.enable`   name@0xb2c  → value byte at name−92
- `ro.debuggable` (build_prop area)     name@0x108c → value byte at name−92
Write ASCII '1' via `dd seek=$((N-92))`. RAM-only, needs re-run per boot.

`ProcessList.startProcessLocked` (classes.dex) launch gate:
```
allowed = (app.privateFlags & 0x402E0000) != 0   // PRODUCT|SYSTEM_EXT|PARTIALLY_DBE|HIDDEN_API_DEF|ISOLATED_SPLIT_LOADING
       || (app.flags & FLAG_SYSTEM) != 0 || pkg=="android"
       || getBoolean("ro.vendor.disable.forbid_installapk", false)
       || sig matches platform
else → forceStop "doesn't match platform signature"
```
privateFlags is persisted per-package in `/data/system/packages.xml` — inject
`privateFlags="131072"` (0x20000 = PRIVATE_FLAG_HIDDEN_API_ENFORCEMENT_DEFAULT,
the mildest in-mask bit) → data app passes the launch gate at every boot
WITHOUT the prop. rc.sh does the sed; entry only exists after pm registers.

## pm install — DEAD END (restorecon ENODATA)

- `pm install` shell path: `cmd` segfaults in `selinux_check_access`
  (sidtab_context_to_sid, NULL tcon) on the staged vmdl file.
- `adb install` streamed path: verify passes (prop open — "Integrity check
  passed"), then `SELinux.restorecon` on the renamed tree fails:
  `Could not set context for /data/app/~~X/pkg-Y/base.apk: No data available`
  → `Failed to restorecon` → `Failed rename` → `INSTALL_FAILED_INSUFFICIENT_STORAGE`.
- All candidate contexts validate fine in `/sys/fs/selinux/context` and our
  shell `chcon` works — only system_server's JNI restorecon path fails.
- **CONFIRMED exploit-induced**: on a STOCK boot, `adb install` reaches the
  signature check and fails with `INSTALL_FAILED_BAD_SIGNATURE` — restorecon
  succeeded. On a ROOTED boot it fails earlier at `Failed rename`. ⇒ the dex's
  `selinux_state` byte-clear hits a wrong field on the 7.3.0 kernel layout →
  `system_server` lsetxattr returns ENODATA. Fixing the dex's offset would
  make `pm install` work fully under root.
- `--force-sdk`/`-d`, install-staged: don't bypass it.
- No testkey shortcut: `framework-res.apk` (from `out_600/system.img`, raw
  ext4, 7-Zip readable) is signed by **`CN=SIE DWC APK Pkg Key`**, a Sony
  production 4096-bit RSA key — private key obviously not in firmware.
- Shell-side installs are fully closed: `pm install`/`adb install` gated by
  sig check (stock), `/data/app` needs root for mkdir+chown+chcon,
  `pm install-existing` only re-installs preinstalled pkgs for other users,
  `pm disable` refused ("Shell cannot change component state").

## THE WORKING INSTALL PATH — /data/app scan-drop

pm boot-scans `/data/app`. Structure + **ownership of BOTH dirs** matter:

```
/data/app/~~<22-char base64url>==/<pkgname>-<22-char base64url>==/base.apk
```

- OUTER: `~~` + 22 random base64url chars + `==`  — must be `system:system`,
  mode 755, label `apk_data_file` (pm's `listFiles()` on a root-owned outer
  returns nothing → "No packages found in split" → deleted)
- INNER: `<pkg>-` + 22 random base64url chars + `==` — `system:system` 755
- `base.apk` 644 `apk_data_file`

rc.sh (v306):
```
O=/data/app/~~vK3mR9tY2wXqN8bZ4fH6sA==
P=$O/com.playfieldportal.launcher-vK3mR9tY2wXqN8bZ4fH6sA==
mkdir -p $P; cp APK $P/base.apk
chmod 755 $O $P; chmod 644 $P/base.apk
chown system:system $O $P $P/base.apk
chcon u:object_r:apk_data_file:s0 $O; chcon -R u:object_r:apk_data_file:s0 $P
```

Observed failures to date:
- v295 short names (`~~AbCdEfGhIjKlMnOp==`, `…-ZzYyXxWwVvUuTs==`) → deleted.
- v303/v305 correct names but outer dir stayed `root:root` → `listFiles()`
  null → "No packages found in split" → deleted. (pm's own leftover dirs fail
  differently — "Failed to parse base.apk" — truncated stale apks.)

## FULL SEQUENCE (v314)

ONE clean rooted landing does everything:
1. Prop flips ×4 (forbid, AIO, debuggable, misc dump)
2. `su` daemon — copies to /data/local/tmp + exec + netstat check + su.log
3. `/data/app` scan-drop — outer+inner `system:system`, 755/644,
   `apk_data_file`, 22-char base64url names (no `pm install` call)
4. `adb_keys` write + `adb_temp_keys.xml` rewrite (key + year-2100
   lastConnection + `<wifiAP>` BSSID auto-grabbed) + `restorecon` —
   NOTE: permanent auth now comes from the tapped "Always allow" dialog;
   the temp_keys rewrite is a backup layer.
5. `ctl.restart adbd` under `usbd` ctx (AFTER temp_keys write — ordering
   matters: restart must come after the file so the pushed set includes it)
6. `am stop-service QmasterAppTransitionService` + disable it in
   `package-restrictions.xml` (foreground-steal fix)
7. `packages.xml` sed: PFP `privateFlags="131080"` (PRIV + PERSISTENT —
   0x20000 launch-gate bit + 0x8 FLAG_PERSISTENT)
8. Reboot → pm boot-scan registers PFP → `pm list packages` shows it →
   `cmd package set-home-activity com.playfieldportal.launcher/.MainActivity`

## QMASTER (stock HOME) — verified via authorized adb (stock boot)

- HOME resolves to `com.playstation.qlite.qmaster/.BootWallpaperActivity`
  (`priority=10, isDefault=true`).
- `dumpsys package` privateFlags: `RESIZEABLE_VIA_SDK_VERSION,
  ALLOW_AUDIO_PLAYBACK_CAPTURE, PARTIALLY_DIRECT_BOOT_AWARE, PRIVILEGED,
  SYSTEM_EXT, ALLOW_NATIVE_HEAP_POINTER_TAGGING` + `pkgFlags=[SYSTEM,
  HAS_CODE, ALLOW_CLEAR_USER_DATA]`.
- **NOT FLAG_PERSISTENT** — its foreground dominance is `PRIVILEGED` +
  default-HOME, not auto-restart. Once PFP is registered and set HOME,
  qmaster naturally loses the seat.
- Confirms `ALLOW_NATIVE_HEAP_POINTER_TAGGING` = bit 0x20000 — matches the
  ProcessList gate mask bit we sed into PFP's privateFlags (131072).
- PFP privateFlags target: `131080` (0x20008) also adds FLAG_PERSISTENT as
  belt-and-suspenders — makes PFP auto-restart if killed.

### Foreground-steal mechanism = QmasterAppTransitionService

`dumpsys activity services` shows a **bound** service
`com.playstation.qlite.qmaster/.QmasterAppTransitionService` (action `wc.d`,
`allowStartForeground=PROC_STATE_TOP`) started at boot by
`.BootBroadcastReceiver` on `BOOT_COMPLETED`. It watches task transitions and
re-launches qmaster's activity whenever something else takes foreground —
this is what buried the RSA dialog before we could tap it (dialog stays up
when the device is idle — the service only fires on transitions).

Countermeasures (v314 rc.sh):
- Runtime: `am stop-service -n com.playstation.qlite.qmaster/.QmasterAppTransitionService`
  (kills the service only; it re-arms at next boot via BootBroadcastReceiver)
- Persistent: append
  `<disabled-components><item name="com.playstation.qlite.qmaster.QmasterAppTransitionService"/></disabled-components>`
  inside qmaster's `<pkg>` block in `/data/system/users/0/package-restrictions.xml`
  (scoped sed — qmaster pkg-range only; backup at
  `/data/local/tmp/package-restrictions.xml.bak`). `pm disable` is refused
  for shell uid ("Shell cannot change component state") — root only.

Other confirmed stock-boot facts:
- Screen 1920x1080 landscape @ ~280dpi (for `input tap` dialog coords).
- WiFi `SSID="PS5-OFFLINE"` BSSID `b2:47:e9:c3:23:ec` (auto-grabbed by rc.sh
  `dumpsys wifi` for the `wifiAP` entry).
- `adb_allowed_connection_time=3153600000000` persisted (100-yr temp-key
  window); `adb_wifi_enabled` key refused to set (unused anyway — our path
  is the legacy `service.adb.tcp.port` listener, not the mDNS feature).
- `ro.adb.secure=1`, `ro.debuggable=0`, `ro.build.type=user`, adbd ctx
  `u:r:adbd:s0` on stock boot.

## BREAKTHROUGH (~17:2x): dex runs standalone via app_process — NO webview

`/dev/kgsl-3d0` is `crw-rw-rw-` (world RW) and `perf_event_paranoid=-1` — the
dex's kernel exploit needs no privileges to start. Therefore the ENTIRE
webview/JS chain is bypassable:

    CLASSPATH=/data/local/tmp/root_adb.dex app_process / RootAdb run

On a landed run (17:3x): `SELinux=Permissive` + root child (`uid=0`) ran the
embedded script (`adb_keys` write, adbd setup, `id>rc_out.txt`).

Behavior:
- FIRST run of a boot: runs deep (kgsl open→mkctx→buffers→cpus→fork).
- SECOND run on same boot: panics device (stale exploit state) OR dex
  self-deletes then `Aborted` instantly (must re-push dex each attempt —
  `adb push root_adb.dex /data/local/tmp/root_adb.dex`).
- Same ~50% crash odds as the webview path, but SCRIPTABLE — retry loop on
  the PC: wait for 5555 → connect → push dex → run → check `getenforce`.
- `auto_root.ps1` (`~/psportal-root/scripts/`) does this loop for up to 20
  attempts, stopping on `getenforce=Permissive`.
- `Aborted` (instant, no output) = dex deleted/stale or ART issue — re-push
  and re-run.
- `mode=` arg is cosmetic (`run`, `shell` all run the same exploit).

- magisk/magiskpolicy/init-ld/magiskboot/boot_patch.sh pushed to
  `/data/local/tmp/mk/` — `boot_patch.sh init_boot.img` **proven working
  under plain shell** (produces patched `new-boot.img` with magiskinit as
  init + `.backup` + `overlay.d`).
- `setenforce 0`, `run-as`, `setprop ro.*` all still denied under Permissive
  (uid checks, not SELinux). `magisk resetprop` also can't touch `ro.*` as
  shell (uid gate in property_service, not MAC).
- Under Permissive, `/sys/fs/selinux/policy` becomes shell-readable
  (copied to /data/local/tmp/pol_test.bin).
- rc.sh didn't run on the dex landing — dex's child execs
  `sh /data/user/0/com.playstation.qlite.qmaster/rc.sh`; the file content
  there is whatever the last webview-run wrote.

## 2026-12-24 ~19:0x — packages.xml ABX injection (the install path)

**`/data/local/tmp` IS WIPED EVERY BOOT** — all staged files (`packages_new.xml`,
`rrrr…sh`, dexes) must be re-pushed per boot before landing the exploit.

- Scan-drop alone does NOT register packages — modern pm boot-scan only
  re-registers entries already in `packages.xml`; orphan `/data/app` dirs are
  ignored (verified: drop landed twice at 18:09/18:16, `pm list` still empty).
- Post-exploit boots have `service list` = **0 services** (dex's selinux_state
  corruption kills binder service registration) → `pm`/`am`/`cmd`/`settings`
  all dead on rooted boots → ALL post-exploit work must be file-level.
- **`packages.xml` is ABX** (magic `ABX\0`, `com.android.internal.util.BinaryXml*`
  — `android.util.BinaryXml*` doesn't exist; `dalvikvm` can't link
  `CharsetUtils` native; `app_process` won't run custom dex's `main` at all).
- `Xml.resolvePullParser` auto-detects ABX vs text — a TEXT packages.xml is
  accepted, but we keep ABX to avoid mass-rewrite risk.
- **ABX format** (from `pngouin/android-abx`, byte-exact vs AOSP
  `BinaryXmlSerializer`): header `ABX\0`; event byte = `(type<<4)|token`;
  tokens: `2`=START_TAG `3`=END_TAG `0xF`=ATTRIBUTE `1`=END_DOC; types:
  `0x20` string(u16len+utf8) `0x40` bytes-hex `0x60` int32-BE `0x80` long-BE
  `0xC0` bool-T `0xD0` bool-F; names interned: `FF FF`=raw(u16len+utf8) else
  `u16` table idx. File ends `33 00 00`(=`</packages>` idx 0)+`0x11` END_DOC
  → splice new `<package>` element before it; `FF FF` raw strings appended
  mid-file take NEW table slots, existing idx refs unaffected.
- **Entry needs `<sigs><cert index=N key=DER>`** — pm verifies stored cert
  against the actual APK at boot (per michalbednarski/AbxOverflow writeup,
  CVE-2024-34740 — same technique, proven). Cert extracted from PFP's APK
  Signature Scheme v2 block → `~/psportal-root/pfp_cert.der` (916B DER).
  `key` attr = TYPE_BYTES_HEX (0x4F) + raw DER bytes.
- `scripts/splice_package.py` builds the spliced file on the PC from a pulled
  snapshot → push as `packages_new.xml` → v324 rc.sh does
  `cp packages_new.xml /data/system/packages.xml` + fixes owner/mode +
  writes `pxcheck.txt` (666) with md5+grep verify.
- **CAUTION — snapshot staleness**: pm rewrites packages.xml on changes;
  splice from the freshest pxml.txt pull. `packages.xml.bak` is kept for
  restore. A malformed entry may be dropped gracefully OR could break boot
  — keep the pristine snapshot locally.
- Read-path artifact: under post-exploit corruption, `/data/system/packages.xml`
  reads as ALL-ZEROS (md5 `fc99df74…`=md5 of 134818 zeros) while
  `adb_keys` reads fine — NOT real corruption; device boots fine.

## OTHER STANDING FACTS

- `runShellCmd` arg limit = 0x700 chars — silent truncation; writes must be
  chunked (rc.sh chunked write works, `wrote=ok`).
- Exploit reliability: repeated taps degrade the Qmaster heap → later taps
  fail earlier (ARB_READ_BAD, T1_INJECT_FAIL). Reboot restores clean heap.
- Rooted sessions can self-reboot ~9–45 min (H1) — keep device awake.
- `su` daemon file lands (1472B) but doesn't stay running — check why
  (`./su 2>/data/local/tmp/su_log.txt &` for next run).
- 96 packages baseline; pm reports `Finished scanning non-system apps: packageCount: 0`.
