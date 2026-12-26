#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Check that a Win32 .exe/.dll only imports things Windows 9x provides.

Modern toolchains quietly link against APIs that did not exist in 1999.
The program then fails on Windows 9x with "The ... file is linked to missing
export ..." before main() even runs. This script reads the PE import table
and flags:

  ERROR    DLLs that do not exist on Windows 9x (UCRT, api-ms-win-*, bcrypt,
           libwinpthread, ...) and functions known to be XP-or-later.
  WARNING  Unicode ("...W") functions from KERNEL32/USER32/GDI32/ADVAPI32,
           which are mostly unimplemented stubs on Windows 9x; and functions
           added in Windows 98, which are missing on Windows 95.
  NOTE     WS2_32.DLL: Windows 95 needs the free Winsock 2 update.
           MSVCRT.DLL (MinGW builds): missing from early Windows 95 installs.

It is a denylist, so passing it is necessary but not sufficient: always run
the result on Windows 9x (86Box/UTM) too. Pure standard library.

usage: check_win9x_imports.py FILE.exe [FILE.dll ...]   (exit 1 on errors)
"""
import struct
import sys

BAD_DLLS = {
    "ucrtbase.dll", "vcruntime140.dll", "msvcp140.dll", "bcrypt.dll",
    "ncrypt.dll", "libwinpthread-1.dll", "dbghelp.dll", "kernelbase.dll",
    "libgcc_s_dw2-1.dll", "libstdc++-6.dll",
}
BAD_DLL_PREFIXES = ("api-ms-win-", "ext-ms-win-", "msvcr1", "msvcr7",
                    "msvcr8", "msvcr9", "vcruntime", "msvcp")

# Functions that do not exist in the Windows 9x system DLLs (95, 98, ME).
BAD_FUNCS = {
    "ws2_32.dll": {
        "getaddrinfo", "freeaddrinfo", "getnameinfo", "GetAddrInfoW",
        "FreeAddrInfoW", "inet_pton", "inet_ntop", "InetPtonA", "InetNtopA",
        "WSAPoll", "WSAConnectByNameA", "WSAConnectByList",
    },
    "kernel32.dll": {
        "GetTickCount64", "InitializeCriticalSectionEx", "InitOnceExecuteOnce",
        "InitOnceBeginInitialize", "InitOnceComplete",
        "InitializeSRWLock", "AcquireSRWLockExclusive", "AcquireSRWLockShared",
        "ReleaseSRWLockExclusive", "ReleaseSRWLockShared",
        "InitializeConditionVariable", "SleepConditionVariableCS",
        "WakeConditionVariable", "WakeAllConditionVariable",
        "GetSystemTimePreciseAsFileTime", "CreateEventExA", "CreateEventExW",
        "CreateMutexExA", "CreateSemaphoreExA", "GetNativeSystemInfo",
        "InterlockedCompareExchange64", "FlsAlloc", "FlsGetValue",
        "FlsSetValue", "FlsFree", "GetCurrentProcessorNumber",
        "SetFilePointerEx", "GetFileSizeEx", "GetModuleHandleExA",
        "GetModuleHandleExW", "AddVectoredExceptionHandler",
        "RemoveVectoredExceptionHandler", "GetLogicalProcessorInformation",
        "GetProcessId", "GetThreadId", "WTSGetActiveConsoleSessionId",
        "QueryFullProcessImageNameA", "K32GetModuleInformation",
        "GetFileInformationByHandleEx", "SetThreadStackGuarantee",
        "CreateSymbolicLinkA", "GetFinalPathNameByHandleA",
        "LocaleNameToLCID", "GetUserDefaultLocaleName",
        "AttachConsole", "GetConsoleWindow",
        "SwitchToThread", "GetSystemWindowsDirectoryA",
        "CreateHardLinkA", "FindFirstFileExA", "GetVolumePathNameA",
        "TzSpecificLocalTimeToSystemTime", "SystemTimeToTzSpecificLocalTime",
    },
    "advapi32.dll": {
        "SystemFunction036",          # RtlGenRandom, XP+
        "CryptAcquireContextW",       # Unicode CryptoAPI: stubs on 9x
        "RegGetValueA", "RegGetValueW", "EventRegister", "EventWrite",
        "EventUnregister",
    },
    "msvcrt.dll": {
        # Windows 9x has MSVCRT 6.0 at most (original Windows 95 has none);
        # later runtime additions are missing.
        "__mb_cur_max_func", "___mb_cur_max_func", "__iob_func", "_time64",
        "_localtime64", "_gmtime64", "_mktime64", "_mkgmtime", "_mkgmtime64",
        "_ftime64", "_fstat64", "_stat64", "_wstat64", "_ctime64",
        "_difftime64", "_fseeki64", "_ftelli64", "_strtoi64", "_strtoui64",
        "_wcstoi64", "__acrt_iob_func", "_get_output_format",
        "_set_output_format", "strtoull", "strtoll", "_snprintf_s",
        "sprintf_s", "strcpy_s", "strcat_s", "memcpy_s", "_vsnprintf_s",
        "vsnprintf", "snprintf", "_aligned_malloc", "_aligned_free",
        "___lc_codepage_func", "__lconv_init", "_initterm_e",
        "_configthreadlocale", "_lock_file", "_unlock_file",
    },
}
# Present in Windows 98/ME but not in Windows 95 (or 95 OSR2 only).
WIN95_MISSING = {
    "kernel32.dll": {
        "GetFileAttributesExA", "IsDebuggerPresent", "CreateWaitableTimerA",
        "OpenWaitableTimerA", "SetWaitableTimer", "CancelWaitableTimer",
        "InterlockedCompareExchange", "InterlockedExchangeAdd",
        "GetDiskFreeSpaceExA", "CopyFileExA", "GetLongPathNameA",
        "IsProcessorFeaturePresent", "QueueUserAPC",
    },
    "user32.dll": {
        "SendInput", "TrackMouseEvent", "GetMonitorInfoA", "MonitorFromWindow",
        "MonitorFromPoint", "EnumDisplayMonitors", "AnimateWindow",
        "GetMenuInfo", "SetMenuInfo", "LockSetForegroundWindow",
    },
}

# "W" functions that do work on Windows 9x (a short, well-known list).
OK_WIDE = {
    "MultiByteToWideChar", "WideCharToMultiByte", "lstrlenW", "MessageBoxW",
    "MessageBoxExW", "TextOutW", "ExtTextOutW", "GetTextExtentPoint32W",
    "GetTextExtentPointW", "GetCharWidthW", "EnumResourceLanguagesW",
    "FindResourceW", "FindResourceExW", "GetCommandLineW", "lstrcpyW",
    "lstrcatW", "GetStringTypeW", "GetStringTypeExW", "LCMapStringW",
    "CompareStringW",
    # Imported by the Open Watcom C runtime. Win9x KERNEL32 exports it (as a
    # stub), so it does not stop the program from loading.
    "GetModuleFileNameW",
}
WIDE_DLLS = {"kernel32.dll", "user32.dll", "gdi32.dll", "advapi32.dll",
             "shell32.dll", "comdlg32.dll"}


class PEError(Exception):
    pass


def read_imports(data):
    """Return {dll_lower: [function names or '#ordinal']} for a PE32 file."""
    if data[:2] != b"MZ":
        raise PEError("not an MZ executable")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise PEError("no PE signature")
    machine, nsect, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    if machine != 0x14C:
        raise PEError("not an i386 image (machine 0x%x)" % machine)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic != 0x10B:
        raise PEError("not a PE32 (32-bit) image")
    num_dirs = struct.unpack_from("<I", data, opt + 92)[0]
    if num_dirs < 2:
        return {}
    imp_rva, _ = struct.unpack_from("<II", data, opt + 96 + 8)
    sections = []
    sh = opt + opt_size
    for i in range(nsect):
        _, vsize, vaddr, rsize, rptr = struct.unpack_from("<8sIIII", data, sh + 40 * i)
        sections.append((vaddr, max(vsize, rsize), rptr))

    def off(rva):
        for vaddr, size, rptr in sections:
            if vaddr <= rva < vaddr + size:
                return rva - vaddr + rptr
        raise PEError("RVA 0x%x not in any section" % rva)

    def cstr(o):
        end = data.index(b"\0", o)
        return data[o:end].decode("latin-1")

    result = {}
    if imp_rva == 0:
        return result
    d = off(imp_rva)
    while True:
        oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", data, d)
        if name_rva == 0 and oft == 0 and ft == 0:
            break
        dll = cstr(off(name_rva)).lower()
        funcs = result.setdefault(dll, [])
        t = off(oft or ft)
        while True:
            entry = struct.unpack_from("<I", data, t)[0]
            if entry == 0:
                break
            if entry & 0x80000000:
                funcs.append("#%d" % (entry & 0xFFFF))
            else:
                funcs.append(cstr(off(entry) + 2))
            t += 4
        d += 20
    return result


def check(path):
    with open(path, "rb") as f:
        data = f.read()
    imports = read_imports(data)
    errors, warnings, notes = [], [], []
    for dll, funcs in sorted(imports.items()):
        if dll in BAD_DLLS or dll.startswith(BAD_DLL_PREFIXES):
            errors.append("%s: DLL not present on Windows 9x" % dll)
        if dll == "ws2_32.dll":
            notes.append("ws2_32.dll: Windows 95 needs the Winsock 2 update")
        if dll == "msvcrt.dll":
            notes.append("msvcrt.dll: not in early Windows 95 installs (it came "
                         "with later releases and with applications such as IE 4)")
        bad = BAD_FUNCS.get(dll, set())
        w95 = WIN95_MISSING.get(dll, set())
        for fn in funcs:
            if fn in bad:
                errors.append("%s!%s: not available on Windows 9x" % (dll, fn))
            elif fn in w95:
                warnings.append("%s!%s: Windows 98/ME only, missing on Windows 95" % (dll, fn))
            elif (dll in WIDE_DLLS and fn.endswith("W") and fn not in OK_WIDE
                  and len(fn) > 1 and fn[-2].islower()):
                warnings.append("%s!%s: Unicode API, usually a stub on Win9x" % (dll, fn))
    return imports, errors, warnings, notes


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    rc = 0
    for path in argv[1:]:
        try:
            imports, errors, warnings, notes = check(path)
        except (OSError, PEError, struct.error, ValueError) as e:
            print("%s: cannot read imports: %s" % (path, e))
            rc = 1
            continue
        total = sum(len(v) for v in imports.values())
        print("%s: %d functions from %d DLLs" % (path, total, len(imports)))
        for dll, funcs in sorted(imports.items()):
            print("  %-14s %3d  %s" % (dll, len(funcs), ", ".join(sorted(funcs)[:6]) +
                                       (" ..." if len(funcs) > 6 else "")))
        for n in notes:
            print("  NOTE   ", n)
        for w in warnings:
            print("  WARNING", w)
        for e in errors:
            print("  ERROR  ", e)
        if errors:
            rc = 1
        else:
            print("  OK: no known Windows 9x incompatibilities")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv))
