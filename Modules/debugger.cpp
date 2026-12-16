#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <winternl.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

namespace vmdet {
enum class Category : unsigned char {
    Cpu, Firmware, Disk, Nic, Network, Ram, Process,
    Registry, Filesystem, Device, Monitor, Audio, Usb, Debugger, Timing
};
struct Finding {
    Category     category;
    std::wstring name;
    std::wstring detail;
    int          weight;
    bool         fatal;
};
using Findings = std::vector<Finding>;
inline void Add(Findings& out, Category c, std::wstring n, std::wstring d, int w, bool f = false) {
    out.push_back(Finding{ c, std::move(n), std::move(d), w, f });
}
} // namespace vmdet

namespace vmdet::mod::debugger {

namespace {

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

#ifdef _WIN64
constexpr SIZE_T kNtGlobalFlagOffset = 0xBC;
#else
constexpr SIZE_T kNtGlobalFlagOffset = 0x68;
#endif

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

bool ContainsAny(const std::wstring& hay, std::initializer_list<const wchar_t*> set) {
    for (auto s : set)
        if (hay.find(s) != std::wstring::npos) return true;
    return false;
}

bool IEquals(const std::wstring& a, const wchar_t* b) {
    return ::_wcsicmp(a.c_str(), b) == 0;
}

std::wstring ParentImageName() {
    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return {};

    DWORD parentPid = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == ::GetCurrentProcessId()) { parentPid = pe.th32ParentProcessID; break; }
        } while (::Process32NextW(snap, &pe));
    }

    std::wstring result;
    if (parentPid) {
        PROCESSENTRY32W t{};
        t.dwSize = sizeof(t);
        if (::Process32FirstW(snap, &t)) {
            do {
                if (t.th32ProcessID == parentPid) { result = t.szExeFile; break; }
            } while (::Process32NextW(snap, &t));
        }
    }
    ::CloseHandle(snap);
    return result;
}

struct WindowSearch {
    std::vector<std::wstring> hits;
};

const wchar_t* kWindowNames[] = {
    L"x64dbg", L"x32dbg", L"OllyDbg", L"WinDbg", L"IDA", L"Ghidra",
    L"Process Monitor", L"Process Hacker", L"System Informer",
    L"Immunity Debugger", L"dnSpy"
};

BOOL CALLBACK EnumProc(HWND hwnd, LPARAM lp) {
    auto* search = reinterpret_cast<WindowSearch*>(lp);
    if (!::IsWindowVisible(hwnd)) return TRUE;
    wchar_t title[256]{};
    if (!::GetWindowTextW(hwnd, title, 256)) return TRUE;
    const std::wstring t = title;
    for (auto name : kWindowNames) {
        if (t.find(name) != std::wstring::npos) {
            search->hits.push_back(t);
            break;
        }
    }
    return TRUE;
}

} // namespace

Findings Run() {
    Findings out;

    if (::IsDebuggerPresent())
        Add(out, Category::Debugger, L"IsDebuggerPresent", L"PEB->BeingDebugged = TRUE", 40, true);

    BOOL remote = FALSE;
    if (::CheckRemoteDebuggerPresent(::GetCurrentProcess(), &remote) && remote)
        Add(out, Category::Debugger, L"CheckRemoteDebuggerPresent", L"Debug port active", 40, true);

    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    auto ntQuery = ntdll
        ? reinterpret_cast<NtQueryInformationProcessFn>(::GetProcAddress(ntdll, "NtQueryInformationProcess"))
        : nullptr;

    if (ntQuery) {
        PROCESS_BASIC_INFORMATION pbi{};
        ULONG ret = 0;
        if (ntQuery(::GetCurrentProcess(), 0, &pbi, sizeof(pbi), &ret) == 0 && pbi.PebBaseAddress) {
            BYTE beingDebugged = 0;
            ::ReadProcessMemory(::GetCurrentProcess(),
                reinterpret_cast<BYTE*>(pbi.PebBaseAddress) + 2, &beingDebugged, 1, nullptr);
            if (beingDebugged)
                Add(out, Category::Debugger, L"PEB.BeingDebugged", L"Direct PEB read", 35, true);

            DWORD ntGlobalFlag = 0;
            ::ReadProcessMemory(::GetCurrentProcess(),
                reinterpret_cast<BYTE*>(pbi.PebBaseAddress) + kNtGlobalFlagOffset,
                &ntGlobalFlag, sizeof(ntGlobalFlag), nullptr);
            if (ntGlobalFlag & 0x70)
                Add(out, Category::Debugger, L"PEB.NtGlobalFlag",
                    Fmt(L"0x%08lX (heap flags)", ntGlobalFlag), 30, true);
        }

        HANDLE dbgPort = nullptr;
        if (ntQuery(::GetCurrentProcess(), 7, &dbgPort, sizeof(dbgPort), &ret) == 0 && dbgPort)
            Add(out, Category::Debugger, L"ProcessDebugPort", L"Debugger port != 0", 40, true);

        HANDLE dbgObj = nullptr;
        if (ntQuery(::GetCurrentProcess(), 0x1E, &dbgObj, sizeof(dbgObj), &ret) == 0 && dbgObj)
            Add(out, Category::Debugger, L"ProcessDebugObjectHandle", L"Debug object exists", 40, true);

        ULONG dbgFlags = 1;
        if (ntQuery(::GetCurrentProcess(), 0x1F, &dbgFlags, sizeof(dbgFlags), &ret) == 0 && dbgFlags == 0)
            Add(out, Category::Debugger, L"ProcessDebugFlags", L"Value 0 = debugged", 35, true);
    }

    const DWORD heapFlags = *reinterpret_cast<DWORD*>(
        reinterpret_cast<BYTE*>(::GetProcessHeap()) + (sizeof(void*) == 8 ? 0x70 : 0x0C));
    if (heapFlags & 0x50000060)
        Add(out, Category::Debugger, L"Heap.Flags", Fmt(L"0x%08lX", heapFlags), 20);

    CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (::GetThreadContext(::GetCurrentThread(), &ctx)) {
        if (ctx.Dr0 || ctx.Dr1 || ctx.Dr2 || ctx.Dr3)
            Add(out, Category::Debugger, L"DRx registers",
                Fmt(L"DR0=%llx DR1=%llx DR2=%llx DR3=%llx",
                    static_cast<unsigned long long>(ctx.Dr0),
                    static_cast<unsigned long long>(ctx.Dr1),
                    static_cast<unsigned long long>(ctx.Dr2),
                    static_cast<unsigned long long>(ctx.Dr3)), 25, true);
        if (ctx.Dr7 & 0xFF)
            Add(out, Category::Debugger, L"DR7 active",
                Fmt(L"0x%llx", static_cast<unsigned long long>(ctx.Dr7)), 0);
    }

    const std::wstring parent = ParentImageName();
    if (!parent.empty()) {
        if (ContainsAny(parent, { L"x64dbg", L"x32dbg", L"ollydbg", L"windbg", L"ida",
                                  L"cdb.exe", L"ntsd", L"immunity" }))
            Add(out, Category::Debugger, L"Parent: debugger", parent, 45, true);
        else if (ContainsAny(parent, { L"cmd.exe", L"powershell", L"pwsh", L"windowsterminal" }))
            Add(out, Category::Debugger, L"Parent: shell", parent, 0);
        else if (IEquals(parent, L"explorer.exe"))
            Add(out, Category::Debugger, L"Parent: explorer.exe", parent, -5);
        else
            Add(out, Category::Debugger, L"Parent process", parent, 0);
    }

    HANDLE token = nullptr;
    if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) {
        LUID luid{};
        if (::LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
            PRIVILEGE_SET ps{};
            ps.PrivilegeCount = 1;
            ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
            ps.Privilege[0].Luid = luid;
            BOOL has = FALSE;
            if (::PrivilegeCheck(token, &ps, &has) && has)
                Add(out, Category::Debugger, L"SeDebugPrivilege", L"Privilege active", 0);
        }
        ::CloseHandle(token);
    }

    WindowSearch search;
    ::EnumWindows(&EnumProc, reinterpret_cast<LPARAM>(&search));
    for (const auto& title : search.hits)
        Add(out, Category::Debugger, L"Tool window", title, 15);

    return out;
}

} // namespace vmdet::mod::debugger