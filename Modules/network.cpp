#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <windows.h>
#include <lm.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

#pragma comment(lib, "ws2_32.lib")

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

namespace vmdet::mod::network {

namespace {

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

} // namespace

Findings Run() {
    Findings out;

    wchar_t name[MAX_COMPUTERNAME_LENGTH + 1]{};
    DWORD len = MAX_COMPUTERNAME_LENGTH + 1;
    if (::GetComputerNameW(name, &len)) {
        const std::wstring n = name;
        Add(out, Category::Network, L"Computer name", n, 0);
        if (ContainsAny(n, { L"DESKTOP-", L"WIN-", L"VM-", L"VIRTUAL", L"TEST" }))
            Add(out, Category::Network, L"Computer name pattern", n, 0);
    }

    wchar_t domain[256]{};
    DWORD dlen = 256;
    if (::GetComputerNameExW(ComputerNameDnsDomain, domain, &dlen) && *domain) {
        const std::wstring dom = domain;
        Add(out, Category::Network, L"DNS domain", dom, 0);
        if (ContainsAny(dom, { L"local", L"localdomain", L"lan", L"home", L"workgroup" }))
            Add(out, Category::Network, L"Common local DNS domain", dom, 0);
    }

    DWORD size = 0;
    ::GetIpForwardTable(nullptr, &size, FALSE);
    std::vector<BYTE> route(size + 1024);
    if (::GetIpForwardTable(reinterpret_cast<PMIB_IPFORWARDTABLE>(route.data()), &size, FALSE) == NO_ERROR) {
        auto* t = reinterpret_cast<PMIB_IPFORWARDTABLE>(route.data());
        for (DWORD i = 0; i < t->dwNumEntries; ++i) {
            if (t->table[i].dwForwardDest != 0) continue;
            const DWORD nh = t->table[i].dwForwardNextHop;
            const std::wstring gw = Fmt(L"%u.%u.%u.%u",
                nh & 0xFF, (nh >> 8) & 0xFF, (nh >> 16) & 0xFF, (nh >> 24) & 0xFF);
            Add(out, Category::Network, L"Default gateway", gw, 0);
            if (gw.compare(0, 7, L"10.0.2.") == 0)
                Add(out, Category::Network, L"QEMU/VirtualBox NAT gateway (10.0.2.2)", gw, 20);
            break;
        }
    }

    DWORD tcpSize = 0;
    ::GetExtendedTcpTable(nullptr, &tcpSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
    if (tcpSize) {
        std::vector<BYTE> tcp(tcpSize + 4096);
        if (::GetExtendedTcpTable(tcp.data(), &tcpSize, FALSE, AF_INET,
                                  TCP_TABLE_OWNER_PID_LISTENER, 0) == NO_ERROR) {
            auto* t = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(tcp.data());
            std::wstring ports;
            for (DWORD i = 0; i < t->dwNumEntries && i < 40; ++i)
                ports += Fmt(L"%u,", ::ntohs(static_cast<u_short>(t->table[i].dwLocalPort)));
            if (!ports.empty())
                Add(out, Category::Network, L"Listening TCP ports", ports, 0);
        }
    }

    PSHARE_INFO_502 shares = nullptr;
    DWORD read = 0, total = 0, resume = 0;
    if (::NetShareEnum(nullptr, 502, reinterpret_cast<LPBYTE*>(&shares), MAX_PREFERRED_LENGTH,
                       &read, &total, &resume) == NERR_Success && shares) {
        std::wstring list;
        for (DWORD i = 0; i < read; ++i) {
            list += shares[i].shi502_netname;
            list += L' ';
        }
        if (!list.empty())
            Add(out, Category::Network, L"Network shares", list, 0);
        ::NetApiBufferFree(shares);
    }

    HKEY k = nullptr;
    if (::RegOpenKeyExW(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
            0, KEY_READ, &k) == ERROR_SUCCESS) {
        wchar_t server[512]{};
        DWORD cb = sizeof(server), type = 0;
        if (::RegQueryValueExW(k, L"ProxyServer", nullptr, &type,
                               reinterpret_cast<LPBYTE>(server), &cb) == ERROR_SUCCESS)
            Add(out, Category::Network, L"Configured proxy", server, 0);
        ::RegCloseKey(k);
    }

    return out;
}

} // namespace vmdet::mod::network