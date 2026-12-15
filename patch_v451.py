#!/usr/bin/env python3
"""
GameViewer (网易UU远程) 4.51.0.7252 VIP unlock patcher.

Same 14-patch logic as the 4.49.0.6162 patcher, relocated for the
2026-12-11 build (bin\\GameViewer.exe, 80,210,936 bytes,
SHA256 ED9461080308DB61AF98AD886FCEAC776B411994CB4159183A82709ADBADE4EB).

Usage:
  python patch_v451.py apply  [path/to/GameViewer.exe]
  python patch_v451.py check  [path/to/GameViewer.exe]
  python patch_v451.py revert [path/to/GameViewer.exe]
"""
import os
import shutil
import sys

import pefile

TARGET_SHA256 = "ed9461080308db61af98ad886fceac776b411994cb4159183a82709adbade4eb"

# (rva, original bytes, patched bytes, description)
PATCHES = [
    (0x939AD0, bytes.fromhex("80B9B408000000"), bytes.fromhex("B802000000C3"),
     "UserInfoModel::GetMemberType -> 2 (SVIP)"),
    (0x939AB0, bytes.fromhex("80B9B408000000"), bytes.fromhex("B801000000C3"),
     "UserInfoModel::GetMemberDisplayStatus -> 1"),
    (0x106D49C, bytes.fromhex("0F95C0"), bytes.fromhex("30C090"),
     "FeatureEntitlementDecision status := 0 (found)"),
    (0x106D4A4, bytes.fromhex("E8448B02FF"), bytes.fromhex("B001909090"),
     "FeatureEntitlementChecker::BuildDecision allowed := true"),
    (0x1154900, bytes.fromhex("40534883EC40"), bytes.fromhex("B001C39090"),
     "VideoRule::CheckRefreshRate constraint -> always allowed"),
    (0x1154970, bytes.fromhex("40534883EC50"), bytes.fromhex("B001C39090"),
     "VideoRule::CheckQuality constraint -> always allowed"),
    (0x1152FDA, bytes.fromhex("0F8E02010000"), bytes.fromhex("E90301000090"),
     "VideoRule::CheckCustomBitrate limit compare -> always allowed"),
    (0xD2BA33, bytes.fromhex("753A"), bytes.fromhex("9090"),
     "EvaluateFeatureEnabled: drop status gate"),
    (0xD2BA39, bytes.fromhex("7434"), bytes.fromhex("9090"),
     "EvaluateFeatureEnabled: drop constraint-present gate"),
    (0xD2BA44, bytes.fromhex("80782802"), bytes.fromhex("EB099090"),
     "EvaluateFeatureEnabled: jump to allowed branch"),
    (0xD2BA4F, bytes.fromhex("8B520C"), bytes.fromhex("31D290"),
     "EvaluateFeatureEnabled: block_reason := 0"),
    (0x11546C0, bytes.fromhex("80B998000000007419488D"), bytes.fromhex("48B800CA9A3B00000000C3"),
     "bitrate limit -> 1000 Mbps"),
    (0x1154515, bytes.fromhex("750D"), bytes.fromhex("EB0D"),
     "fps deny-list bypass -> comparator"),
    (0x115553E, bytes.fromhex("750D"), bytes.fromhex("EB0D"),
     "quality deny-list bypass -> comparator"),
    (0xBAD440, bytes.fromhex("48895C2410"), bytes.fromhex("C6420400C3"),
     "file transfer VIP prompt decision -> show=false"),
    (0x10C2C50, bytes.fromhex("4055535657"), bytes.fromhex("C6415000C3"),
     "connection membership prompt (terminal/file transfer) -> no prompt"),
    (0x13755E2, bytes.fromhex("0F8485000000"), bytes.fromhex("E98600000090"),
     "file transfer rate limiter consume -> always no wait (full speed)"),
]

DEFAULT_EXE = r"D:\Program Files\Netease\GameViewer\bin\GameViewer.exe"


def rva_to_off(pe, rva):
    for s in pe.sections:
        start = s.VirtualAddress
        end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if start <= rva < end:
            return s.PointerToRawData + (rva - start)
    raise ValueError("RVA 0x%X not in any section" % rva)


def read_at(data, pe, rva, n):
    off = rva_to_off(pe, rva)
    return off, data[off:off + n]


def do_check(path):
    data = open(path, "rb").read()
    pe = pefile.PE(path, fast_load=True)
    ok = True
    count = 0
    for rva, orig, patched, desc in PATCHES:
        n = max(len(orig), len(patched))
        off, cur = read_at(data, pe, rva, n)
        if cur[:len(patched)] == patched:
            state = "PATCHED"
            count += 1
        elif cur[:len(orig)] == orig:
            state = "original"
        else:
            state = "UNKNOWN %s" % cur.hex().upper()
            ok = False
        print("  RVA 0x%07X  %-9s  %s" % (rva, state, desc))
    print("  %d/%d patched" % (count, len(PATCHES)))
    return ok and count == len(PATCHES)


def do_apply(path):
    if not os.path.exists(path):
        print("missing: %s" % path)
        return 2
    data = open(path, "rb").read()
    import hashlib
    sha = hashlib.sha256(data).hexdigest()
    if sha != TARGET_SHA256:
        print("WARNING: SHA256 %s does not match target 4.51.0.7252" % sha)
    bak = path + ".vipbak"
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
        print("backup -> %s" % bak)

    pe = pefile.PE(path, fast_load=True)
    with open(path, "r+b") as f:
        applied = 0
        for rva, orig, patched, desc in PATCHES:
            n = max(len(orig), len(patched))
            off, cur = read_at(data, pe, rva, n)
            if cur[:len(patched)] == patched:
                print("  skip (already patched) 0x%07X" % rva)
                continue
            if cur[:len(orig)] != orig:
                print("  !! mismatch at 0x%07X: %s (expected %s) — aborted"
                      % (rva, cur.hex().upper(), orig.hex().upper()))
                return 3
            f.seek(off)
            f.write(patched)
            applied += 1
            print("  patched 0x%07X  %s" % (rva, desc))
        f.flush()
    print("applied %d patch(es) to %s" % (applied, path))
    return 0


def do_revert(path):
    bak = path + ".vipbak"
    if not os.path.exists(bak):
        print("no backup found: %s" % bak)
        return 2
    shutil.copy2(bak, path)
    print("reverted %s from %s" % (path, bak))
    return 0


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else "check"
    path = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_EXE
    print("target: %s" % path)
    if cmd == "check":
        return 0 if do_check(path) else 1
    if cmd == "apply":
        return do_apply(path)
    if cmd == "revert":
        return do_revert(path)
    print("unknown command: %s" % cmd)
    return 2


if __name__ == "__main__":
    sys.exit(main())
