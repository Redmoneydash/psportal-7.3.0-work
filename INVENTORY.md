# psportal-root — File Inventory
Updated 2026-12-26 — consolidated from psportal-root + Desktop\bricked + Desktop\share + Desktop\portal_extract.

## Exploit pipeline (what actually roots)

| Layer | File | Role |
|---|---|---|
| WebView JS | `serve_www\root_adb*.js` | runShellCmd bridge — writes dex + `qmaster/adbkey.pub`, launches `app_process64 RootAdb run`, supervises retries |
| Payload config | `serve_www\payload_730.js` | dex gzip + `adbPubKey` (currently `Owner@DESKTOP-MQG2UHE` — injected 12/26) |
| DEX wrapper | `r6z_strb.dex` etc. | dalvik shim; embeds stage-2 native blob (`~0x5580`); child mbuf string execs a `/data/local/tmp/*.sh` script |
| Native stage-2 | `myroot\` → embedded | GPU L2 write-primitive → uid0 child; `s2` patch toggles `selinux_enforcing` flag |
| Root script | `/data/local/tmp/zz.sh` (device) | drop staged by dex; runs as uid0 root child |

## DEX variants (all 49460B; differ only in child mbuf string @0x5c66 + s2 blob patch)

| File | mbuf script | s2 SELinux patch | Notes |
|---|---|---|---|
| `sylens_original.dex` | (native code, not string) | stock | milh0usec reference |
| `root_adb.dex` / `root_adb_patched.dex` | `oom_score_adj + cp adbkey.pub>adb_keys` | old | ORIGINAL — adb_keys cp is what bricks auth when staged pub is stale |
| `r3.dex` | same + path swap | old | — |
| `r4.dex` | `rc.sh + adbkey.cp` | old | **BROKEN** — string-clobbered (`XE`/bin/sh); DO NOT USE |
| `r5.dex` | `rc.sh + adbkey.cp` | old | works but **caused Dec-25 22:1x auth loss** — cp'd stale pub |
| `r6.dex` | `rc.sh` ONLY | old | SAFE — no adb_keys write, no adbd bounce |
| `r6x.dex` | `rx.sh` | old | r6 + alt script name |
| `r6z.dex` | `zz.sh` | **OLD str wzr** | zz.sh (tmp-cleaner workaround) BUT kills services via 4B selinux write → unlabeled /data damage |
| `r6p.dex` | `p9.sh` | old | p9.sh variant (other AI's dex name string) |
| **`r6z_strb.dex`** | `zz.sh` | **`strb wzr` @0x5a09** | **WORKING PREFERRED** — 1-byte flag write, no service kill, no unlabeled damage |
| `dex_730.dex` / `root_adb_730.dex` | — | — | 58908B, earlier 7.3.0-targeted build (different size) |

**PERMANENT RULE**: for adb-launched runs, never include `cp adbkey.pub>adb_keys` / `setprop ctl.restart adbd` in the child mbuf. Use r6z_strb + put adb_keys work in the `.sh` script instead.

## Native sources & blobs
- `myroot\`: `myroot_v267_final.c`, `myroot.c` + `myroot_s1.bin`/`myroot_s2.bin` stage blobs, `myroot_v200_template.c`, `myroot_v229_test.c`, `blob730_disasm.txt`
- `payload.bin` — local only (gitignored; 6.0.0 OTA payload extract, ~1GB)
- `blob_510.bin` / `blob_730.bin` / `blob730_raw|asm.bin` — stage-2 variants (5.1.0/7.3.0)
- `data_dump.bin` (5.7MB) — kernel phys dump
- `area.bin`, `policy.bin` — prop-area + sepolicy dumps
- `gate.hex` — runtime sig-gate reference bytes
- `PS_Portal_*.pup` — local only (gitignored; too large for repo)
- `winusb_4e11.inf` — Windows WinUSB driver for Portal VID_18D1 PID_4E11 (ADB) + VID_05C6 PID_9008 (EDL)

## Extracted device files (`extracted\`)
- `apks\` — Qmaster (94MB), Updater, updater-ui (95MB), webview (206MB)
- `framework\` — svc.jar/vdex + classes.dexes (decompiled for package-manager internals)
- `kernel\` — cmdline, dmesg, getprop, hw/fw lists, iomem, kallsyms
- `partitions\` — devinfo, frp, misc(ABBL), oeminfo (serials), pol2, secdata, spunvm, uefivarstore
- `prop_areas\` — 11 memory dumps of /dev/__properties__ regions
- `props\` — full getprop list + serial-formatted dump
- `registry\` — packages.xml + variants (cert/cert2/new/share/tmp), package-restrictions.xml
- `trustlets\` — 54 TA firmware blobs (adsp/cdsp/gptest/hdcpsrm/ic4.*)
- `vendor\` — libota_decryption, libqmaster_secure_uniqueid, libQSEEComAPI, libsec_client, sectrace_svc + HIDL service binaries
- `manifest.txt` + `SHA256SUMS`

## Tooling (`tools\`)
- `make_certs.py` — mints Portal-trusted leaf via disclosed eMudhra intermediate (SAN list now incl. feature.api)
- `build_and_flash.py` — ESP32 firmware flasher (sylens port)
- magisk suite: `magisk`, `magiskboot`, `magiskinit`, `magiskpolicy`, lib*.so, `boot_patch.sh`, `util_functions.sh`
- `apksig-8.7.3.jar`, `SignApk`/`VerifyApk` (PFP re-signing)
- `make_web_content.py` — serves root_adb_ours.js
- `init-ld` + `libinit-ld.so`

## Scripts (`scripts\`)
- `pspp_server.py` — DNS+NTP+HTTP+HTTPS appliance (selective intercept + MITM feature.api)
- `splice_package.py` — packages.xml splice (publicFlags=0, privateFlags=131072)
- `abx_dump/abx_parse.py` — ABX registry parsing
- `patch_dex.py` — dex mbuf/string patcher
- `disasm_*`, `extract_*`, `dwcp_decrypt.py`, `payload_dumper.py`, `stitch_dump.py`, `find_*` — RE tooling
- `magisk_persist.sh` — slot-B persistence attempt
- `auto_root*.ps1`, `hotspot_*.ps1` — host automation
- `watch_com8.py`, `baud_scan.py`, `com8.log` — UART capture work
- `polling.log`, `access.log`, `feature_api.log` — server-side traffic logs
- `exfil_*.bin` (82 files) — device exfil archive: trustlet firmware (skyapp,
  smplap32/64, soter64, ic4, adsp/cdsp, gptest, hdcpsrm, loadalgo, modem,
  rticm, widevine, wlanmdsp), partition dumps (devinfo/frp/misc/oeminfo/
  secdata/spunvm/uefivarstore), system state (packages.xml 270KB, getprop,
  kallsyms 17.5MB, cmdline, iomem, fw/hw lists), vendor libs + HIDL binaries
- `dump\` (74MB) — prop-area dumps, services.jar, svc classes.dexes, dmesg,
  misc(1MB), pol2 sepolicy

## serve_www (exploit page assets)
- `index*.html` + `v8prim.js` — WebView shell + primitives
- `root_adb*.js` — orchestrator variants (ours/main/730/branch/apk)
- `payload_730.js` — dex+key payload (adbPubKey = our .android key)
- `pfp.apk` (73MB), `magisk` binary, `rc.sh`
- `root_adb.js.bak-splice-era` — pre-splice backup

## Registry XMLs (root)
- `packages.xml` — stock pull (134,818B)
- `packages_new_fixed.xml` — **LIVE splice** (136,233B, cert2 — publicFlags=0/privateFlags=131072)
- `packages_recovery.xml` — recovery variant
- `packages_new.xml.DISABLED` — first splice (broke the boot)
- `abx_full.txt`/`abx_new.txt` — decoded ABX dumps

## Signing
- `platform_cert.der` — platform cert (extracted from framework-res.apk)
- `pfp_cert.der`, `pfp_rekey.{jks,der,pem}`, `pfp_signed.apk` — PFP resigned with our key

## Other dirs
- `kernelsu` — KernelSU research
- `openexploit\` — Android app project (AdbKeyManager.kt etc.) + Magisk-v31.1.apk asset
- `out_600\` — 6.0.0 decrypted output
- `payload_parts\`, `fracture\`, `dump\`, `main\`, `www\`, `sepolicy\`, `magisk_extract\`, `fw_extract\` — intermediate work dirs
- `sylens_repo\` — milh0usec public ESP32 repo
- `public_release\` — the 7_3_0_WIP public drop mirror
- `docs\` — consolidated notes (UNTETHERED_ADB, USB_DATA_COM5, INSTALL_AND_ADB_NOTES, PUP_DECRYPT_ANALYSIS, SKYAPP_ORACLE_ANALYSIS)
- `certs\` — server.pem chain (leaf+intermediate+cross-root)
- `.cache\` — emudhra_chain.pem
- `uart_log.txt` — live UART capture (42KB)

## Reference docs (root)
- `AI_HANDOFF.md` — THE canonical work-log for the other AI's chain
- `milh0usec_*.md` — status/handoff for the milh0usec public repo author
- `MYROOT_STATUS.md`, `GPU_WRITE_PATH.md`, `MESSAGE_FOR_SYLENS.txt`
- `abxoverflow_readme.md` — ABX splicing notes

## KEY WARNINGS
1. **`r4.dex` is broken** (string-clobbered) — never reuse
2. **`r5.dex` causes adb auth loss** — adbkey cp with stale pub; superseded by r6z_strb
3. **`r6z.dex` kills services** — old str-wzr selinux write corrupts the state struct; use r6z_strb
4. **Never write `adb_keys` from the dex child mbuf** — do it in the `.sh` script
5. `packages.xml` splice must keep `privateFlags` bit `0x402E0000`-mask — wrong flags brick boot (previous incident)
6. `packages_new.xml.DISABLED` = the DOA first splice — don't restore it

## Current state (2026-12-26)

**FULLY ROOTED + PFP INSTALLED** (Dec 26 ~06:30 via r6z_strb.dex + install_strb.sh):
- SELinux = Permissive, 243 services alive
- FORBID=1 (prop poke succeeded), pm install = Success (PMRC=0)
- PFP launched (AMRC=0), HOME role set (HOMERC=0)
- PFP is persistent across reboots (HOME role survives)

**Current issue:** ADB unauthorized — dex's built-in code at offset 0x8100+ copies qmaster's adbkey.pub to /data/misc/adb/adb_keys, overwriting our authorized key. The matching private key was generated by the other AI and doesn't exist on this PC. Portal is currently boot-looping (UART log shows repeated UEFI→kernel→restart cycles).

**Next steps:** Recover ADB access (either via MITM re-root to inject correct keys, or factory reset via recovery mode), then re-run r6z_strb.dex chain with corrected adbkeys file.
