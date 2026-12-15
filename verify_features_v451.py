#!/usr/bin/env python3
"""Verify 4.51.0.7252 patches and exercise live entitlement functions."""
import ctypes
import ctypes.wintypes as wt
import struct
import subprocess

TARGET = "GameViewer.exe"

PATCHES = [
    (0x939AD0, "B802000000C3", "GetMemberType -> SVIP(2)"),
    (0x939AB0, "B801000000C3", "GetMemberDisplayStatus -> 1"),
    (0x106D49C, "30C090", "entitlement decision status := 0"),
    (0x106D4A4, "B001909090", "entitlement decision allowed := true"),
    (0x1154900, "B001C39090", "fps comparator -> true"),
    (0x1154970, "B001C39090", "quality comparator -> true"),
    (0x1152FDA, "E90301000090", "custom bitrate compare -> allowed"),
    (0xD2BA33, "9090", "feature grant: status gate dropped"),
    (0xD2BA39, "9090", "feature grant: constraint gate dropped"),
    (0xD2BA44, "EB099090", "feature grant: jump to allowed"),
    (0xD2BA4F, "31D290", "feature grant: block_reason := 0"),
    (0x11546C0, "48B800CA9A3B00000000C3", "bitrate limit -> 1 GB/s"),
    (0x1154515, "EB0D", "fps deny-list bypass"),
    (0x115553E, "EB0D", "quality deny-list bypass"),
    (0xBAD440, "C6420400C3", "file transfer VIP prompt suppressed"),
    (0x10C2C50, "C6415000C3", "terminal/file transfer connection prompt suppressed"),
    (0x13755E2, "E98600000090", "file transfer rate limiter bypassed (full speed)"),
]

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenProcess.restype = wt.HANDLE
k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k.CloseHandle.argtypes = [wt.HANDLE]
k.ReadProcessMemory.argtypes = [wt.HANDLE, wt.LPCVOID, wt.LPVOID, ctypes.c_size_t,
                                ctypes.POINTER(ctypes.c_size_t)]
k.WriteProcessMemory.argtypes = [wt.HANDLE, wt.LPVOID, wt.LPCVOID, ctypes.c_size_t,
                                 ctypes.POINTER(ctypes.c_size_t)]
k.VirtualAllocEx.restype = ctypes.c_void_p
k.VirtualAllocEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k.CreateRemoteThread.restype = wt.HANDLE
k.CreateRemoteThread.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t,
                                 ctypes.c_void_p, ctypes.c_void_p, wt.DWORD,
                                 ctypes.POINTER(wt.DWORD)]
k.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
k.GetExitCodeThread.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
k.CreateToolhelp32Snapshot.restype = wt.HANDLE
k.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k.Module32First.argtypes = [wt.HANDLE, ctypes.c_void_p]
k.Module32Next.argtypes = [wt.HANDLE, ctypes.c_void_p]


class MODULEENTRY32(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("th32ModuleID", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("GlblcntUsage", wt.DWORD), ("ProccntUsage", wt.DWORD),
                ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)), ("modBaseSize", wt.DWORD),
                ("hModule", wt.HMODULE), ("szModule", ctypes.c_char * 256),
                ("szExePath", ctypes.c_char * 260)]


def find_pid():
    out = subprocess.check_output(["tasklist", "/FI", "IMAGENAME eq GameViewer.exe",
                                   "/FO", "CSV", "/NH"]).decode("mbcs", "ignore")
    for line in out.splitlines():
        parts = [x.strip('"') for x in line.split('","')]
        if len(parts) > 1 and parts[0].lower() == "gameviewer.exe":
            return int(parts[1])
    return None


def module_base(pid):
    snap = k.CreateToolhelp32Snapshot(0x18, pid)
    me = MODULEENTRY32()
    me.dwSize = ctypes.sizeof(MODULEENTRY32)
    base = None
    ok = k.Module32First(snap, ctypes.byref(me))
    while ok:
        if me.szModule.decode("mbcs", "ignore").lower() == "gameviewer.exe":
            base = ctypes.cast(me.modBaseAddr, ctypes.c_void_p).value
            break
        ok = k.Module32Next(snap, ctypes.byref(me))
    k.CloseHandle(snap)
    return base


def read_mem(h, addr, n):
    buf = (ctypes.c_char * n)()
    got = ctypes.c_size_t(0)
    k.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got))
    return bytes(buf[:got.value])


def write_mem(h, addr, data):
    buf = ctypes.create_string_buffer(data)
    wrote = ctypes.c_size_t(0)
    ok = k.WriteProcessMemory(h, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(wrote))
    return ok and wrote.value == len(data)


def call_stub(h, stub_addr, func, rcx=0, rdx=0, r8=0, r9=0):
    code = bytearray()
    code += b"\x48\xB9" + struct.pack("<Q", rcx)
    code += b"\x48\xBA" + struct.pack("<Q", rdx)
    code += b"\x41\xB8" + struct.pack("<I", r8 & 0xFFFFFFFF)
    code += b"\x41\xB9" + struct.pack("<I", r9 & 0xFFFFFFFF)
    code += b"\x48\xB8" + struct.pack("<Q", func)
    code += b"\x48\x83\xEC\x28"
    code += b"\xFF\xD0"
    code += b"\x48\x83\xC4\x28"
    code += b"\xC3"
    if not write_mem(h, stub_addr, bytes(code)):
        raise RuntimeError("stub write failed")
    tid = wt.DWORD(0)
    th = k.CreateRemoteThread(h, None, 0, ctypes.c_void_p(stub_addr), None, 0, ctypes.byref(tid))
    if not th:
        raise RuntimeError("CreateRemoteThread failed %d" % ctypes.get_last_error())
    k.WaitForSingleObject(th, 5000)
    code_out = wt.DWORD(0)
    k.GetExitCodeThread(th, ctypes.byref(code_out))
    k.CloseHandle(th)
    return code_out.value


def main():
    pid = find_pid()
    if not pid:
        print("GameViewer.exe not running")
        return 2
    base = module_base(pid)
    print("pid=%d base=0x%X" % (pid, base))
    h = k.OpenProcess(0x1F0FFF, False, pid)
    if not h:
        print("OpenProcess failed %d" % ctypes.get_last_error())
        return 2

    all_ok = True
    print("--- patch bytes ---")
    for rva, patched_hex, desc in PATCHES:
        cur = read_mem(h, base + rva, len(bytes.fromhex(patched_hex)))
        ok = cur.hex().upper() == patched_hex.upper()
        all_ok = all_ok and ok
        print("  %-8s 0x%07X  %s  %s" % ("PATCHED" if ok else "MISMATCH", rva, desc, cur.hex().upper()))

    mem = k.VirtualAllocEx(h, None, 0x3000, 0x3000, 0x40)
    stub = mem
    outbuf = mem + 0x200
    decision = mem + 0x400
    zero = bytes(0x2000)
    write_mem(h, mem, zero)

    print("--- live function calls ---")
    v = call_stub(h, stub, base + 0x939AD0, rcx=outbuf)
    print("  GetMemberType() = %d  (expect 2)" % v)
    all_ok = all_ok and v == 2
    v = call_stub(h, stub, base + 0x939AB0, rcx=outbuf)
    print("  GetMemberDisplayStatus() = %d  (expect 1)" % v)
    all_ok = all_ok and v == 1
    v = call_stub(h, stub, base + 0x11546C0, rcx=outbuf)
    print("  bitrate_limit_getter() = %d  (expect 1000000000)" % v)
    all_ok = all_ok and v == 1000000000
    v = call_stub(h, stub, base + 0x1154900, rcx=outbuf, rdx=0)
    print("  CheckRefreshRate comparator = %d  (expect 1)" % (v & 0xFF))
    all_ok = all_ok and (v & 0xFF) == 1
    v = call_stub(h, stub, base + 0x1154970, rcx=outbuf, rdx=0)
    print("  CheckQuality comparator = %d  (expect 1)" % (v & 0xFF))
    all_ok = all_ok and (v & 0xFF) == 1

    # Synthetic blocked decision: status=1, no constraint. Patched gate must allow.
    for label, decision_bytes in [
        ("status=blocked(1), no constraint", struct.pack("<II", 1, 0) + bytes(0x80)),
        ("status=found(0), no constraint", struct.pack("<II", 0, 0) + bytes(0x80)),
        ("status=found(0), bool constraint=0", struct.pack("<II", 0, 0) + bytes(0x58) +
         struct.pack("<I", 0) + bytes(0x0C) + bytes([0x02]) + bytes(0x10)),
    ]:
        write_mem(h, decision, decision_bytes)
        write_mem(h, outbuf, bytes(0x40))
        v = call_stub(h, stub, base + 0xD2BA00, rcx=outbuf, rdx=decision, r8=1, r9=0)
        res = read_mem(h, outbuf, 16)
        allowed = res[0] if res else 0
        print("  EvaluateFeatureEnabled[%s] -> allowed=%d out=%s" % (label, allowed, res.hex()))
        all_ok = all_ok and allowed == 1

    k.CloseHandle(h)
    print("RESULT:", "PASS" if all_ok else "FAIL")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
