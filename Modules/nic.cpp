#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstring>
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

namespace vmdet::mod::nic {

namespace {

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

std::wstring Widen(const char* s) {
    if (!s || !*s) return {};
    const int n = ::MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    ::MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n);
    return out;
}

struct Oui { BYTE prefix[3]; const wchar_t* name; int weight; };

const Oui kOui[] = {
    { { 0x08, 0x00, 0x27 }, L"VirtualBox",           5 },
    { { 0x0A, 0x00, 0x27 }, L"VirtualBox host-only", 0 },
    { { 0x00, 0x05, 0x69 }, L"VMware",               5 },
    { { 0x00, 0x0C, 0x29 }, L"VMware",               5 },
    { { 0x00, 0x1C, 0x14 }, L"VMware",               5 },
    { { 0x00, 0x50, 0x56 }, L"VMware host-only",     0 },
    { { 0x00, 0x15, 0x5D }, L"Hyper-V",              3 },
    { { 0x00, 0x16, 0x3E }, L"Xen",                  10 },
    { { 0x52, 0x54, 0x00 }, L"QEMU/KVM",             5 },
    { { 0x00, 0x1C, 0x42 }, L"Parallels",            5 },
};

std::wstring MacToStr(const BYTE* a) {
    return Fmt(L"%02X:%02X:%02X:%02X:%02X:%02X", a[0], a[1], a[2], a[3], a[4], a[5]);
}

bool ContainsAny(const std::wstring& hay, std::initializer_list<const wchar_t*> set) {
    for (auto s : set)
        if (hay.find(s) != std::wstring::npos) return true;
    return false;
}

} // namespace

Findings Run() {
    Findings out;

    ULONG size = 32 * 1024;
    std::vector<BYTE> buf(size);
    auto* aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
    ULONG rc = ::GetAdaptersAddresses(AF_UNSPEC,
        GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
        nullptr, aa, &size);
    if (rc == ERROR_BUFFER_OVERFLOW) {
        buf.resize(size);
        aa = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());
        rc = ::GetAdaptersAddresses(AF_UNSPEC,
            GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER,
            nullptr, aa, &size);
    }
    if (rc != NO_ERROR) {
        Add(out, Category::Nic, L"GetAdaptersAddresses failed", Fmt(L"code %lu", rc), 5);
        return out;
    }

    unsigned index = 0;
    for (auto* a = aa; a; a = a->Next, ++index) {
        const std::wstring desc = a->Description ? a->Description : L"";
        const std::wstring friendly = a->FriendlyName ? a->FriendlyName : L"";
        const std::wstring pnp = a->AdapterName ? Widen(a->AdapterName) : L"";

        std::wstring mac;
        if (a->PhysicalAddressLength >= 6) {
            mac = MacToStr(a->PhysicalAddress);
            for (const auto& o : kOui) {
                if (std::memcmp(a->PhysicalAddress, o.prefix, 3) == 0)
                    Add(out, Category::Nic, std::wstring(L"MAC with virtual prefix: ") + o.name,
                        Fmt(L"%ls (%ls)", mac.c_str(), desc.c_str()), o.weight);
            }
        }

        if (ContainsAny(desc, { L"VirtualBox", L"VMware", L"Hyper-V Virtual Ethernet", L"QEMU",
                                L"Xen", L"Parallels", L"VirtIO" }))
            Add(out, Category::Nic, L"Virtual adapter description", desc, 3);

        if (ContainsAny(pnp, { L"ROOT\\VBOXNET", L"VEN_15AD", L"VEN_80EE", L"VEN_1AF4", L"VEN_1234" }))
            Add(out, Category::Nic, L"PnP ID of virtual adapter", pnp, 5);

        if (a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

        Add(out, Category::Nic, Fmt(L"Adapter %u", index),
            Fmt(L"%ls [%ls] MAC=%ls MTU=%lu", friendly.c_str(), desc.c_str(),
                mac.empty() ? L"none" : mac.c_str(), a->Mtu), 0);

        if (a->PhysicalAddressLength >= 1 && (a->PhysicalAddress[0] & 0x02))
            Add(out, Category::Nic, L"Locally administered MAC", mac, 0);
    }

    return out;
}

} // namespace vmdet::mod::nic