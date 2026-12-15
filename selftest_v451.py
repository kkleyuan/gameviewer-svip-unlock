import ctypes, ctypes.wintypes as wt, struct
p=[p for p in __import__('subprocess').check_output(['tasklist','/FI','IMAGENAME eq GameViewer.exe','/FO','CSV','/NH']).decode('mbcs','ignore').splitlines() if 'GameViewer.exe' in p]
pid=int(p[0].split('","')[1].strip('"'))
print('pid',pid)
k=ctypes.WinDLL('kernel32',use_last_error=True)
k.OpenProcess.restype=wt.HANDLE; k.OpenProcess.argtypes=[wt.DWORD,wt.BOOL,wt.DWORD]
k.ReadProcessMemory.argtypes=[wt.HANDLE,wt.LPCVOID,wt.LPVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
k.VirtualAllocEx.restype=ctypes.c_void_p; k.VirtualAllocEx.argtypes=[wt.HANDLE,ctypes.c_void_p,ctypes.c_size_t,wt.DWORD,wt.DWORD]
k.WriteProcessMemory.argtypes=[wt.HANDLE,wt.LPVOID,wt.LPCVOID,ctypes.c_size_t,ctypes.POINTER(ctypes.c_size_t)]
k.CreateRemoteThread.restype=wt.HANDLE; k.CreateRemoteThread.argtypes=[wt.HANDLE,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_void_p,wt.DWORD,ctypes.POINTER(wt.DWORD)]
k.WaitForSingleObject.argtypes=[wt.HANDLE,wt.DWORD]; k.GetExitCodeThread.argtypes=[wt.HANDLE,ctypes.POINTER(wt.DWORD)]
snap=k.CreateToolhelp32Snapshot(0x18,pid)
class ME(ctypes.Structure):
    _fields_=[('dwSize',wt.DWORD),('th32ModuleID',wt.DWORD),('th32ProcessID',wt.DWORD),('GlblcntUsage',wt.DWORD),('ProccntUsage',wt.DWORD),('modBaseAddr',ctypes.POINTER(ctypes.c_byte)),('modBaseSize',wt.DWORD),('hModule',wt.HMODULE),('szModule',ctypes.c_char*256),('szExePath',ctypes.c_char*260)]
me=ME(); me.dwSize=ctypes.sizeof(ME); base=None
k.Module32First.argtypes=[wt.HANDLE,ctypes.c_void_p]; k.Module32Next.argtypes=[wt.HANDLE,ctypes.c_void_p]
ok=k.Module32First(snap,ctypes.byref(me))
while ok:
    if me.szModule.decode('mbcs','ignore').lower()=='gameviewer.exe': base=ctypes.cast(me.modBaseAddr,ctypes.c_void_p).value; break
    ok=k.Module32Next(snap,ctypes.byref(me))
k.CloseHandle(snap); print('base',hex(base))
h=k.OpenProcess(0x1F0FFF,False,pid)
def rd(addr,n):
    b=(ctypes.c_char*n)(); got=ctypes.c_size_t(0); k.ReadProcessMemory(h,ctypes.c_void_p(addr),b,n,ctypes.byref(got)); return bytes(b[:got.value])
for rva in [0x939AD0,0x939AB0,0x106D49C,0x11546C0,0xD2BA33]:
    print(hex(rva), rd(base+rva,12).hex(' ').upper())
buf=k.VirtualAllocEx(h,None,0x1000,0x3000,0x04)
z=(ctypes.c_char*0x1000)(); w=ctypes.c_size_t(0); k.WriteProcessMemory(h,ctypes.c_void_p(buf),z,0x1000,ctypes.byref(w))
def call(addr,arg):
    tid=wt.DWORD(0); th=k.CreateRemoteThread(h,None,0,ctypes.c_void_p(base+addr),ctypes.c_void_p(arg),0,ctypes.byref(tid))
    if not th: return 'fail %d'%ctypes.get_last_error()
    k.WaitForSingleObject(th,3000); code=wt.DWORD(0); k.GetExitCodeThread(th,ctypes.byref(code)); k.CloseHandle(th); return code.value
print('GetMemberType ->',call(0x939AD0,buf))
print('GetMemberDisplayStatus ->',call(0x939AB0,buf))
print('bitrate_limit_getter ->',call(0x11546C0,buf))
k.CloseHandle(h)
