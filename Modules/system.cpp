// New module: system-level heuristics that don't fit the other files - battery presence,
// uptime, known sandbox usernames, and human-input idle time. All are classic pafish/al-khaser
// style checks: individually weak, but cheap to compute and worth having for the total picture.
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

#include "vmdet.hpp"

namespace vmdet::mod::system {

namespace {

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

bool IEquals(const std::wstring& a, const wchar_t* b) {
    return ::_wcsicmp(a.c_str(), b) == 0;
}

} // namespace

Findings Run() {
    Findings out;

    // --- Battery -----------------------------------------------------------------------
    // Most malware-analysis VMs run on servers with no battery; most analyst/office laptops
    // have one. Tier C: plenty of real desktops have no battery either, so this is suggestive,
    // not proof - combine with other findings. BatteryFlag 128 = "no system battery".
    SYSTEM_POWER_STATUS pw{};
    if (::GetSystemPowerStatus(&pw)) {
        const bool noBattery = pw.BatteryFlag == 128 || pw.BatteryFlag == 255;
        Add(out, Category::System, L"Battery", noBattery ? L"not present" : L"present", 0);
        if (noBattery)
            Add(out, Category::System, L"No battery reported", L"Common on server/VM hardware", 8);
    }

    // --- Uptime --------------------------------------------------------------------------
    // Automated sandboxes typically revert to a snapshot and boot fresh for every sample, so
    // uptime is often minutes, not days. Tier C: a freshly rebooted real PC looks the same.
    const ULONGLONG uptimeMs = ::GetTickCount64();
    const double uptimeMin = static_cast<double>(uptimeMs) / 60000.0;
    Add(out, Category::System, L"System uptime", Fmt(L"%.1f minutes", uptimeMin), 0);
    if (uptimeMin < 10.0)
        Add(out, Category::System, L"Very low uptime (<10 min)", Fmt(L"%.1f minutes", uptimeMin), 8);

    // --- Username / computer name used by well-known sandboxes ---------------------------
    // WDAGUtilityAccount is Windows Sandbox's fixed built-in account name - Tier A, essentially
    // definitive for that one specific product (still not "any VM", hence not Tier S).
    wchar_t user[256]{};
    DWORD ulen = 256;
    if (::GetUserNameW(user, &ulen)) {
        const std::wstring u = user;
        Add(out, Category::System, L"User name", u, 0);
        if (IEquals(u, L"WDAGUtilityAccount"))
            Add(out, Category::System, L"Windows Sandbox default account", u, 30);
        else {
            static const wchar_t* kSandboxNames[] = {
                L"sandbox", L"malware", L"virus", L"sample", L"test", L"analyst", L"cuckoo", L"maltest"
            };
            for (auto n : kSandboxNames)
                if (IEquals(u, n)) {
                    Add(out, Category::System, L"Sandbox-typical user name", u, 10);
                    break;
                }
        }
    }

    // --- Human input idle time ------------------------------------------------------------
    // If nobody has touched the mouse/keyboard since shortly after boot, this is probably an
    // automated run rather than an analyst clicking around. Tier C: a human can legitimately
    // walk away from a real machine too.
    LASTINPUTINFO lii{};
    lii.cbSize = sizeof(lii);
    if (::GetLastInputInfo(&lii)) {
        const ULONGLONG idleMs = ::GetTickCount64() - lii.dwTime;
        Add(out, Category::System, L"Idle since last input", Fmt(L"%.1f minutes", static_cast<double>(idleMs) / 60000.0), 0);
        if (idleMs > uptimeMs - 5000 && uptimeMin > 1.0)   // never touched, and it's not just the first few seconds
            Add(out, Category::System, L"No human input since boot", L"", 8);
    }

    return out;
}

} // namespace vmdet::mod::system
