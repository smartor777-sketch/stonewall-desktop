"""Чтение памяти процессов Windows через WinAPI (ctypes).

Ищем области памяти, которые:
  * закоммичены (MEM_COMMIT),
  * являются «частной» памятью процесса (MEM_PRIVATE) — то есть не принадлежат
    никакому файлу на диске,
  * при этом исполняемые.

Обычные программы загружают код из файлов (MEM_IMAGE). Исполняемая частная память
бывает у JIT-движков (браузеры, .NET, Java), а также у внедрённого вредоносного кода.
Особенно подозрительно, если в такой области лежит целый исполняемый модуль (MZ/PE).
"""
import ctypes
import ctypes.wintypes as wt
import struct

from .common import has_pe_header

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
MEM_PRIVATE = 0x20000
PAGE_GUARD = 0x100
PAGE_NOACCESS = 0x01
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
EXEC_MASK = 0x10 | 0x20 | 0x40 | 0x80

MAX_ADDR = 0x7FFFFFFFFFFF
READ_CHUNK = 1 << 20


class MBI(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wt.DWORD),
        ("PartitionId", wt.WORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wt.DWORD),
        ("Protect", wt.DWORD),
        ("Type", wt.DWORD),
    ]


class MemoryReader:
    def __init__(self):
        if struct.calcsize("P") != 8 or ctypes.sizeof(MBI) != 48:
            raise RuntimeError("нужен 64-битный Python для чтения памяти процессов")
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k.OpenProcess.restype = wt.HANDLE
        k.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.POINTER(MBI), ctypes.c_size_t]
        k.VirtualQueryEx.restype = ctypes.c_size_t
        k.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        k.ReadProcessMemory.restype = wt.BOOL
        k.CloseHandle.argtypes = [wt.HANDLE]
        k.CloseHandle.restype = wt.BOOL
        self.k = k

    def open(self, pid):
        h = self.k.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        return h or None

    def close(self, h):
        if h:
            self.k.CloseHandle(h)

    def regions(self, h):
        mbi = MBI()
        addr = 0
        size = ctypes.sizeof(mbi)
        while addr < MAX_ADDR:
            if not self.k.VirtualQueryEx(h, ctypes.c_void_p(addr), ctypes.byref(mbi), size):
                break
            yield mbi.BaseAddress, mbi.RegionSize, mbi.State, mbi.Protect, mbi.Type
            if mbi.RegionSize == 0:
                break
            addr = mbi.BaseAddress + mbi.RegionSize

    def read(self, h, addr, size):
        """Читает область кусками; нечитаемые куски пропускаются."""
        out = bytearray()
        pos = 0
        while pos < size:
            n = min(READ_CHUNK, size - pos)
            buf = ctypes.create_string_buffer(n)
            got = ctypes.c_size_t(0)
            if self.k.ReadProcessMemory(h, ctypes.c_void_p(addr + pos), buf, n, ctypes.byref(got)):
                out += buf.raw[:got.value]
            pos += n
        return bytes(out)

    def suspicious_regions(self, h):
        """Возвращает исполняемые частные области: (адрес, размер, rwx, есть_PE_заголовок)."""
        found = []
        for base, rsize, state, protect, rtype in self.regions(h):
            if state != MEM_COMMIT or rtype != MEM_PRIVATE:
                continue
            if protect & PAGE_GUARD or protect & PAGE_NOACCESS:
                continue
            if not protect & EXEC_MASK:
                continue
            head = self.read(h, base, min(4096, rsize))
            found.append((base, rsize, bool(protect & (PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)),
                          has_pe_header(head)))
        return found



def enable_debug_privilege():
    """Включает SeDebugPrivilege, чтобы читать память большего числа процессов."""
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wt.DWORD), ("HighPart", wt.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wt.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wt.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        kernel32.GetCurrentProcess.restype = wt.HANDLE
        advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        advapi32.LookupPrivilegeValueW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, ctypes.POINTER(LUID)]
        advapi32.AdjustTokenPrivileges.argtypes = [wt.HANDLE, wt.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
                                                   wt.DWORD, ctypes.c_void_p, ctypes.c_void_p]

        token = wt.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x20 | 0x8, ctypes.byref(token)):
            return False
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
            kernel32.CloseHandle(token)
            return False
        tp = TOKEN_PRIVILEGES(1, (LUID_AND_ATTRIBUTES * 1)(LUID_AND_ATTRIBUTES(luid, 2)))
        advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None)
        err = ctypes.get_last_error()
        kernel32.CloseHandle(token)
        return err == 0
    except Exception:
        return False


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
