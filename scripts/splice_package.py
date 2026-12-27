#!/usr/bin/env python3
"""Splice a <package> element into ABX packages.xml before </packages>."""
import struct, sys, time, os

CERT_DER = open(os.path.join(os.path.dirname(__file__), "..", "pfp_rekey.der"), "rb").read()
PLAT_DER = open(os.path.join(os.path.dirname(__file__), "..", "platform_cert.der"), "rb").read()

def utf8(s):
    b = s.encode("utf-8")
    return struct.pack(">H", len(b)) + b

def iutf(s):
    return b"\xff\xff" + utf8(s)

def attr_str(name, val):
    return b"\x2f" + iutf(name) + utf8(val)

def attr_bytes_hex(name, val_bytes):
    return b"\x4f" + iutf(name) + struct.pack(">H", len(val_bytes)) + val_bytes

def attr_int(name, val):
    return b"\x6f" + iutf(name) + struct.pack(">i", val)

def attr_long(name, val):
    return b"\x8f" + iutf(name) + struct.pack(">q", val)

def start_tag(name):
    return b"\x32" + iutf(name)

def end_tag(name):
    return b"\x33" + iutf(name)

def package_el():
    now_ms = int(time.time() * 1000)
    codepath = "/data/local/tmp/pfp.apk" if TMP_CODEPATH else "/data/app/~~vK3mR9tY2wXqN8bZ4fH6sA==/com.playfieldportal.launcher-vK3mR9tY2wXqN8bZ4fH6sA=="
    e = start_tag("package")
    e += attr_str("name", "com.playfieldportal.launcher")
    e += attr_str("codePath", codepath)
    e += attr_str("nativeLibraryPath", codepath + "/lib")
    e += attr_str("primaryCpuAbi", "arm64-v8a")
    e += attr_str("secondaryCpuAbi", "armeabi-v7a")
    e += attr_int("publicFlags", 0)
    e += attr_int("privateFlags", 131072)
    e += attr_int("privateFlagsSecondary", 0)
    e += attr_long("ft", now_ms)
    e += attr_long("it", now_ms)
    e += attr_long("ut", now_ms)
    e += attr_int("version", 13)
    e += attr_int("userId", 10250)
    e += attr_str("volumeUuid", "primary_physical")
    e += attr_str("installer", "com.android.shell")
    e += attr_str("installSource", "com.android.shell")
    if not NO_SIGS:
        # <sigs count="1" schemeVersion="3"><cert index="100" key="<PFP DER>"/></sigs>
        e += start_tag("sigs")
        e += attr_int("count", 1)
        e += attr_int("schemeVersion", 3)
        e += start_tag("cert")
        e += attr_int("index", 100)
        e += attr_bytes_hex("key", CERT_DER)
        e += end_tag("cert")
        e += end_tag("sigs")
    e += end_tag("package")
    return e

def find_android_sigs_range(data):
    """Walk ABX events; return (start,end) byte range of <sigs>..</sigs>
    inside the <package> whose name attr == 'android'."""
    strings = []
    def rd_str(p):
        ni = (data[p] << 8) | data[p+1]; p += 2
        if ni == 0xFFFF:
            ln = struct.unpack(">H", data[p:p+2])[0]; p += 2
            s = data[p:p+ln].decode("utf-8", "replace"); p += ln
            strings.append(s)
            return s, p
        return (strings[ni] if ni < len(strings) else None), p
    pos = 4
    in_android = False
    pending_name = None
    sigs_start = None
    sigs_end = None
    while pos < len(data):
        off = pos
        ev = data[pos]; pos += 1
        tok = ev & 0x0F; typ = ev >> 4
        if ev == 0x10:
            continue
        if ev == 0x11:
            break
        if tok == 2:
            nm, pos = rd_str(pos)
            if nm == "package" and in_android is False:
                pass  # name attr determines
            pending_name = None
            if nm == "sigs" and in_android:
                sigs_start = off
            if nm == "package" and pending_name == "android":
                in_android = True
            depth_flag = nm
        elif tok == 3:
            nm, pos = rd_str(pos)
            if nm == "sigs" and sigs_start is not None and sigs_end is None:
                sigs_end = pos
            if nm == "package" and in_android and sigs_end:
                return sigs_start, sigs_end
            if nm == "package":
                in_android = False
        elif tok == 0xF:
            nm, pos = rd_str(pos)
            if typ in (0x2,):
                ln = struct.unpack(">H", data[pos:pos+2])[0]; pos += 2
                val = data[pos:pos+ln].decode("utf-8", "replace"); pos += ln
            elif typ == 0x3:
                ni = (data[pos] << 8) | data[pos+1]; pos += 2
                val = strings[ni] if ni < len(strings) else None
            elif typ in (0x4, 0x5):
                ln = struct.unpack(">H", data[pos:pos+2])[0]; pos += 2 + ln
                val = None
            elif typ in (0x6, 0x7, 0xA):
                pos += 4; val = None
            elif typ in (0x8, 0x9, 0xB):
                pos += 8; val = None
            else:
                val = None
            if nm == "name" and val == "android":
                in_android = True
    return None, None

NO_SIGS = "--no-sigs" in sys.argv
TMP_CODEPATH = "--tmp-codepath" in sys.argv
src = sys.argv[1] if len(sys.argv) > 1 else "packages.xml"
dst = sys.argv[2] if len(sys.argv) > 2 else "packages_new.xml"
data = open(src, "rb").read()

# find LAST `33 00 00` (</packages>, interned idx 0) followed by `11` (END_DOCUMENT)
needle = b"\x33\x00\x00"
pos = data.rfind(needle)
assert pos > 0, "</packages> end-tag not found"
tail = data[pos:pos + 4]
print("splice offset=0x%x tail=%s" % (pos, tail.hex()))

el = package_el()
out = data[:pos] + el + data[pos:]

if "--no-android-swap" not in sys.argv:
    # --- patch 'android' package's <sigs> so getPackageInfo("android")
    # reports OUR cert -> appSigs.containsAll(androidSigs) == true ---
    s0, s1 = find_android_sigs_range(out)
    assert s0 is not None, "android sigs range not found"
    new_sigs = start_tag("sigs")
    new_sigs += attr_int("count", 1)
    new_sigs += attr_int("schemeVersion", 3)
    new_sigs += start_tag("cert")
    new_sigs += attr_int("index", 100)
    new_sigs += attr_bytes_hex("key", CERT_DER)
    new_sigs += end_tag("cert")
    new_sigs += end_tag("sigs")
    print("android sigs splice at 0x%x..0x%x (%dB -> %dB)" % (s0, s1, s1 - s0, len(new_sigs)))
    out = out[:s0] + new_sigs + out[s1:]

open(dst, "wb").write(out)
print("wrote %d bytes (+%d el) -> %s" % (len(out), len(el), dst))
