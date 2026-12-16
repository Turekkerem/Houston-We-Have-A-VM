#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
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

namespace vmdet::mod::processes {

namespace {

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

struct Known { const wchar_t* name; int weight; };


const Known kReTools[] = {
    { L"procmon.exe", 25 },            { L"procmon64.exe", 25 },
    { L"procexp.exe", 25 },            { L"procexp64.exe", 25 },
    { L"processhacker.exe", 25 },      { L"systeminformer.exe", 25 },
    { L"regshot.exe", 20 },            { L"pestudio.exe", 20 },
    { L"pe-bear.exe", 18 },            { L"lordpe.exe", 18 },
    { L"peview.exe", 18 },             { L"peid.exe", 18 },
    { L"die.exe", 20 },                { L"exeinfope.exe", 18 },
    { L"cffexplorer.exe", 18 },        { L"resourcehacker.exe", 18 },
    { L"hxden.exe", 15 },              { L"hxd.exe", 15 },
    { L"010editor.exe", 15 },          { L"hexworkshop.exe", 15 },

    { L"x64dbg.exe", 30 },             { L"x32dbg.exe", 30 },
    { L"ollydbg.exe", 30 },            { L"windbg.exe", 30 },
    { L"cdb.exe", 25 },                { L"ntsd.exe", 25 },
    { L"immunitydebugger.exe", 30 },   { L"ida.exe", 25 },
    { L"ida64.exe", 25 },              { L"ghidra.exe", 20 },
    { L"radare2.exe", 20 },            { L"cutter.exe", 20 },
    { L"rizin.exe", 20 },              { L"binja.exe", 20 },
    { L"ilspy.exe", 20 },              { L"dotpeek.exe", 20 },
    { L"dnspy.exe", 25 },              { L"dnspyex.exe", 25 },
    { L"de4dot.exe", 20 },             { L"jadx-gui.exe", 20 },
    { L"bytecodeviewer.exe", 20 },     { L"apktool.exe", 18 },

    { L"cheatengine.exe", 20 },        { L"cheatengine-x86_64.exe", 20 },
    { L"apimonitor.exe", 20 },         { L"rohitabapitrace.exe", 18 },
    { L"spyxx.exe", 15 },              { L"spyxx_amd64.exe", 15 },
    { L"depends.exe", 12 },            { L"hollowshunter.exe", 18 },
    { L"vmmap.exe", 15 },              { L"rammap.exe", 15 },
    { L"handle.exe", 12 },             { L"dbgview.exe", 15 },

    { L"autoruns.exe", 18 },           { L"autorunsc.exe", 18 },
    { L"tcpview.exe", 18 },            { L"tcpview64.exe", 18 },
    { L"strings.exe", 15 },            { L"strings64.exe", 15 },
    { L"listdlls.exe", 15 },           { L"listdlls64.exe", 15 },
    { L"pslist.exe", 15 },             { L"pslist64.exe", 15 },
    { L"psservice.exe", 15 },          { L"psservice64.exe", 15 },
    { L"psloggedon.exe", 15 },         { L"psloggedon64.exe", 15 },
    { L"pskill.exe", 15 },             { L"psexec.exe", 15 },
    { L"procdump.exe", 18 },           { L"procdump64.exe", 18 },
    { L"accesschk.exe", 12 },          { L"accesschk64.exe", 12 },
    { L"sigcheck.exe", 12 },           { L"sigcheck64.exe", 12 },
    { L"dumpbin.exe", 12 },            { L"objdump.exe", 12 },
    { L"nm.exe", 12 },                 { L"readelf.exe", 12 },

    { L"floss.exe", 20 },              { L"capa.exe", 20 },
    { L"yara.exe", 18 },               { L"yarac.exe", 18 },
    { L"xorsearch.exe", 15 },          { L"xorstrings.exe", 15 },
    { L"scylla.exe", 18 },             { L"scylla_x64.exe", 18 },
    { L"imprec.exe", 15 },             { L"processdump.exe", 18 },
    { L"pe-sieve.exe", 18 },           { L"pesieve.exe", 18 },
    { L"uniextract.exe", 15 },         { L"upx.exe", 15 },
    { L"frida.exe", 20 },              { L"frida-trace.exe", 20 },
    { L"frida-ps.exe", 15 },           { L"frida-kill.exe", 15 },
    { L"radiff2.exe", 15 },            { L"rabin2.exe", 15 },
    { L"rahash2.exe", 15 },            { L"r2.exe", 15 },
};


const Known kGuestTools[] = {
    { L"vboxservice.exe", 30 }, { L"vboxtray.exe", 30 }, { L"vboxclient.exe", 30 },
    { L"vmtoolsd.exe", 30 },    { L"vmwaretray.exe", 30 }, { L"vmwareuser.exe", 30 },
    { L"vmwaretoolboxd.exe", 30 }, { L"qemu-ga.exe", 30 }, { L"vdservice.exe", 20 },
    { L"xenservice.exe", 30 },  { L"prl_tools.exe", 30 }, { L"prl_cc.exe", 30 },
};

const wchar_t* kGuestDlls[] = {
    L"vmGuestLib.dll", L"vboxhook.dll", L"vmCheck.dll", L"vmhgfs.dll"
};

bool IEquals(const std::wstring& a, const wchar_t* b) {
    return ::_wcsicmp(a.c_str(), b) == 0;
}

} // namespace

Findings Run() {
    Findings out;

    HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        Add(out, Category::Process, L"Process snapshot failed", L"", 5);
        return out;
    }

    unsigned total = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (::Process32FirstW(snap, &pe)) {
        do {
            ++total;
            const std::wstring name = pe.szExeFile;
            for (const auto& k : kReTools)
                if (IEquals(name, k.name))
                    Add(out, Category::Process, L"Analysis tool running", name, k.weight, true);
            for (const auto& k : kGuestTools)
                if (IEquals(name, k.name))
                    Add(out, Category::Process, L"VM guest process", name, k.weight);
        } while (::Process32NextW(snap, &pe));
    }
    ::CloseHandle(snap);

    Add(out, Category::Process, L"Process count", std::to_wstring(total), 0);
    if (total < 40)
        Add(out, Category::Process, L"Few processes in system", std::to_wstring(total), 12);

    HMODULE mods[512]{};
    DWORD needed = 0;
    if (::EnumProcessModules(::GetCurrentProcess(), mods, sizeof(mods), &needed)) {
        const DWORD count = needed / sizeof(HMODULE);
        for (DWORD i = 0; i < count && i < 512; ++i) {
            wchar_t path[MAX_PATH]{};
            if (!::GetModuleFileNameExW(::GetCurrentProcess(), mods[i], path, MAX_PATH)) continue;
            const std::wstring p = path;
            for (auto dll : kGuestDlls)
                if (p.find(dll) != std::wstring::npos)
                    Add(out, Category::Process, L"Loaded VM guest library", p, 30);
        }
    }

    DWORD handles = 0;
    if (::GetProcessHandleCount(::GetCurrentProcess(), &handles))
        Add(out, Category::Process, L"Process handles", std::to_wstring(handles), 0);

    DWORD threads = 0;
    HANDLE tsnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (tsnap != INVALID_HANDLE_VALUE) {
        const DWORD self = ::GetCurrentProcessId();
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (::Thread32First(tsnap, &te)) {
            do { if (te.th32OwnerProcessID == self) ++threads; } while (::Thread32Next(tsnap, &te));
        }
        ::CloseHandle(tsnap);
    }
    Add(out, Category::Process, L"Process threads", std::to_wstring(threads), 0);

    return out;
}

} // namespace vmdet::mod::processes