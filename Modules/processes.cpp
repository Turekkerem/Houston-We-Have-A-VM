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

#include "vmdet.hpp"

namespace vmdet::mod::processes {

namespace {

struct Known { const wchar_t* name; int weight; };

// Weights here double as a severity ranking: when several tools run at once, main.cpp's
// "ANALYSIS TOOLS ACTIVE" line names the single highest-weight one, so the number should
// reflect how dangerous that tool is to a running sample, not just "how common is it".
//   35  live interactive debuggers / dynamic instrumentation (attaches NOW, single-steps,
//       hooks the IAT) - the most immediate threat to a sample
//   28  memory/process dumpers (grabs the unpacked payload the moment it's in RAM)
//   22  live system monitors that can inspect or kill the process
//   15  static/format analysis tools (looked at the file, not necessarily the running process)
//    8  generic utilities, informational

const Known kReTools[] = {
    { L"procmon.exe", 22 },            { L"procmon64.exe", 22 },
    { L"procexp.exe", 22 },            { L"procexp64.exe", 22 },
    { L"processhacker.exe", 22 },      { L"systeminformer.exe", 22 },
    { L"regshot.exe", 15 },            { L"pestudio.exe", 15 },
    { L"pe-bear.exe", 15 },            { L"lordpe.exe", 15 },
    { L"peview.exe", 15 },             { L"peid.exe", 15 },
    { L"die.exe", 15 },                { L"exeinfope.exe", 15 },
    { L"cffexplorer.exe", 15 },        { L"resourcehacker.exe", 15 },
    { L"hxden.exe", 8 },               { L"hxd.exe", 8 },
    { L"010editor.exe", 8 },           { L"hexworkshop.exe", 8 },

    { L"x64dbg.exe", 35 },             { L"x32dbg.exe", 35 },
    { L"ollydbg.exe", 35 },            { L"windbg.exe", 35 },
    { L"cdb.exe", 30 },                { L"ntsd.exe", 30 },
    { L"immunitydebugger.exe", 35 },   { L"ida.exe", 30 },
    { L"ida64.exe", 30 },              { L"ghidra.exe", 15 },
    { L"radare2.exe", 15 },            { L"cutter.exe", 15 },
    { L"rizin.exe", 15 },              { L"binja.exe", 15 },
    { L"ilspy.exe", 15 },              { L"dotpeek.exe", 15 },
    { L"dnspy.exe", 30 },              { L"dnspyex.exe", 30 },
    { L"de4dot.exe", 15 },             { L"jadx-gui.exe", 15 },
    { L"bytecodeviewer.exe", 15 },     { L"apktool.exe", 8 },

    { L"cheatengine.exe", 22 },        { L"cheatengine-x86_64.exe", 22 },
    { L"apimonitor.exe", 22 },         { L"rohitabapitrace.exe", 15 },
    { L"spyxx.exe", 8 },               { L"spyxx_amd64.exe", 8 },
    { L"depends.exe", 8 },             { L"hollowshunter.exe", 22 },
    { L"vmmap.exe", 15 },              { L"rammap.exe", 15 },
    { L"handle.exe", 8 },              { L"dbgview.exe", 15 },

    { L"autoruns.exe", 15 },           { L"autorunsc.exe", 15 },
    { L"tcpview.exe", 15 },            { L"tcpview64.exe", 15 },
    { L"strings.exe", 8 },             { L"strings64.exe", 8 },
    { L"listdlls.exe", 8 },            { L"listdlls64.exe", 8 },
    { L"pslist.exe", 8 },              { L"pslist64.exe", 8 },
    { L"psservice.exe", 8 },           { L"psservice64.exe", 8 },
    { L"psloggedon.exe", 8 },          { L"psloggedon64.exe", 8 },
    { L"pskill.exe", 8 },              { L"psexec.exe", 8 },
    { L"procdump.exe", 28 },           { L"procdump64.exe", 28 },
    { L"accesschk.exe", 8 },           { L"accesschk64.exe", 8 },
    { L"sigcheck.exe", 8 },            { L"sigcheck64.exe", 8 },
    { L"dumpbin.exe", 8 },             { L"objdump.exe", 8 },
    { L"nm.exe", 8 },                  { L"readelf.exe", 8 },

    { L"floss.exe", 15 },              { L"capa.exe", 15 },
    { L"yara.exe", 15 },               { L"yarac.exe", 15 },
    { L"xorsearch.exe", 8 },           { L"xorstrings.exe", 8 },
    { L"scylla.exe", 28 },             { L"scylla_x64.exe", 28 },
    { L"imprec.exe", 28 },             { L"processdump.exe", 28 },
    { L"pe-sieve.exe", 28 },           { L"pesieve.exe", 28 },
    { L"uniextract.exe", 8 },          { L"upx.exe", 8 },
    { L"frida.exe", 35 },              { L"frida-trace.exe", 35 },
    { L"frida-ps.exe", 15 },           { L"frida-kill.exe", 15 },
    { L"radiff2.exe", 8 },             { L"rabin2.exe", 8 },
    { L"rahash2.exe", 8 },             { L"r2.exe", 15 },
    { L"wireshark.exe", 22 },          { L"fiddler.exe", 22 },
    { L"burpsuite.exe", 22 },          { L"httpdebuggerui.exe", 22 },
};

// Tier S: the guest-tools process actually running proves the guest additions are installed
// AND active, as certain as the driver-file/service checks in the other modules.
const Known kGuestTools[] = {
    { L"vboxservice.exe", 45 }, { L"vboxtray.exe", 45 }, { L"vboxclient.exe", 45 },
    { L"vmtoolsd.exe", 45 },    { L"vmwaretray.exe", 45 }, { L"vmwareuser.exe", 45 },
    { L"vmwaretoolboxd.exe", 45 }, { L"qemu-ga.exe", 45 }, { L"vdservice.exe", 25 },
    { L"xenservice.exe", 45 },  { L"prl_tools.exe", 45 }, { L"prl_cc.exe", 45 },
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
            // fatal=true + Category::Process is how vmdet::Evaluate() recognizes a running
            // analysis tool and drives the ANALYSIS TOOLS ACTIVE verdict (see vmdet.hpp).
            // This is deliberately NOT part of the VM score: a forensic tool running proves
            // someone is analyzing this process, not that the machine is virtualized.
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
    // Tier C: weak on both ends - stripped automation images can legitimately run ~30-40
    // processes, and a real minimal install isn't rare either.
    if (total < 40)
        Add(out, Category::Process, L"Few processes in system", std::to_wstring(total), 8);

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
                    Add(out, Category::Process, L"Loaded VM guest library", p, 45);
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
