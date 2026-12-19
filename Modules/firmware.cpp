#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <utility>
#include <cstring>
#include <cwchar>

#include "vmdet.hpp"

namespace vmdet::wmi {
using Row = std::map<std::wstring, std::wstring>;
std::vector<Row> Query(const std::wstring& wql);
bool Available();
}

namespace vmdet::mod::firmware {
namespace {

std::wstring Lower(const std::wstring& s) {
    std::wstring r(s);
    for (auto& c : r) c = static_cast<wchar_t>(::towlower(c));
    return r;
}

bool ContainsAny(const std::wstring& hay, std::initializer_list<const wchar_t*> set) {
    const std::wstring l = Lower(hay);
    for (auto s : set)
        if (l.find(Lower(s)) != std::wstring::npos) return true;
    return false;
}

std::vector<BYTE> RawSmbios() {
    constexpr DWORD RSMB = static_cast<DWORD>(L'R')
                         | (static_cast<DWORD>(L'S') << 8)
                         | (static_cast<DWORD>(L'M') << 16)
                         | (static_cast<DWORD>(L'B') << 24);
    const DWORD size = ::GetSystemFirmwareTable(RSMB, 0, nullptr, 0);
    if (!size) return {};
    std::vector<BYTE> buf(size);
    if (::GetSystemFirmwareTable(RSMB, 0, buf.data(), size) != size) return {};
    return buf;
}

std::wstring Field(const vmdet::wmi::Row& row, const wchar_t* key) {
    const auto it = row.find(key);
    return it == row.end() ? std::wstring{} : it->second;
}

} // namespace

Findings Run() {
    Findings out;
    if (!vmdet::wmi::Available()) {
        Add(out, Category::Firmware, L"WMI unavailable", L"", 5);
        return out;
    }

    for (const auto& row : vmdet::wmi::Query(
            L"SELECT Manufacturer, Model FROM Win32_ComputerSystem")) {
        const std::wstring manu = Field(row, L"Manufacturer");
        const std::wstring model = Field(row, L"Model");
        const std::wstring both = manu + L" | " + model;
        Add(out, Category::Firmware, L"Win32_ComputerSystem", both, 0);
        if (ContainsAny(both, { L"VMware", L"VirtualBox", L"innotek", L"Oracle", L"QEMU", L"Bochs",
                                L"Xen", L"Parallels", L"Virtual Machine",
                                // cloud hypervisors: sandboxes increasingly run in the cloud, not just local VMs
                                L"Amazon EC2", L"Google Compute Engine", L"Google", L"DigitalOcean",
                                L"OpenStack Compute", L"Microsoft Corporation" }))
            Add(out, Category::Firmware, L"Virtual computer manufacturer/model", both, 45);
        if (ContainsAny(manu, { L"Dell", L"HP", L"Lenovo", L"ASUS", L"MSI", L"Gigabyte", L"ASRock", L"Apple" }))
            Add(out, Category::Firmware, L"Physical manufacturer", manu, -10);
    }

    for (const auto& row : vmdet::wmi::Query(
            L"SELECT Manufacturer, SMBIOSBIOSVersion, SerialNumber FROM Win32_BIOS")) {
        const std::wstring manu = Field(row, L"Manufacturer");
        const std::wstring ver = Field(row, L"SMBIOSBIOSVersion");
        const std::wstring sn = Field(row, L"SerialNumber");
        Add(out, Category::Firmware, L"BIOS", manu + L" | " + ver + L" | SN=" + sn, 0);
        if (ContainsAny(manu + L" " + ver, { L"VBOX", L"VMware", L"SeaBIOS", L"QEMU", L"BOCHS", L"Xen", L"VirtualBox" }))
            Add(out, Category::Firmware, L"Virtual BIOS vendor", manu + L" " + ver, 45);
    }

    for (const auto& row : vmdet::wmi::Query(L"SELECT Manufacturer, Product FROM Win32_BaseBoard")) {
        const std::wstring manu = Field(row, L"Manufacturer");
        const std::wstring prod = Field(row, L"Product");
        Add(out, Category::Firmware, L"Motherboard", manu + L" | " + prod, 0);
        if (ContainsAny(manu + L" " + prod, { L"Oracle", L"VMware", L"QEMU", L"VirtualBox", L"innotek" }))
            Add(out, Category::Firmware, L"Virtual motherboard", manu + L" " + prod, 35);  // Tier A: one layer above WMI, still spoofable the same way
    }

    for (const auto& row : vmdet::wmi::Query(
            L"SELECT ChassisTypes, SMBIOSAssetTag FROM Win32_SystemEnclosure")) {
        const std::wstring tag = Field(row, L"SMBIOSAssetTag");
        Add(out, Category::Firmware, L"Chassis / asset tag", Field(row, L"ChassisTypes") + L" | " + tag, 0);
        if (ContainsAny(tag, { L"No Asset Tag", L"To Be Filled", L"Not Specified", L"Default string" }))
        Add(out, Category::Firmware, L"Placeholder asset tag", tag, 0);
    }

    const auto raw = RawSmbios();
    if (raw.empty()) {
        Add(out, Category::Firmware, L"No access to raw SMBIOS", L"", 0);
        return out;
    }

    struct Marker { const char* needle; const wchar_t* name; int weight; };
    static const Marker kMarkers[] = {
        { "vbox", L"VBOX", 45 }, { "vmware", L"VMWARE", 45 }, { "qemu", L"QEMU", 45 },
        { "bochs", L"BOCHS", 45 }, { "xen", L"XEN", 45 }, { "parallels", L"PARALLELS", 45 },
        { "seabios", L"SeaBIOS", 35 },
    };

    for (const auto& m : kMarkers) {
        const size_t len = std::strlen(m.needle);
        bool found = false;
        for (size_t i = 0; i + len <= raw.size(); ++i) {
            bool eq = true;
            for (size_t j = 0; j < len; ++j) {
                char c = static_cast<char>(raw[i + j]);
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (c != m.needle[j]) { eq = false; break; }
            }
            if (eq) { found = true; break; }
        }
        if (found)
            // Tier S: bypasses WMI entirely (reads the physical firmware table), the hardest
            // single check in this tool to spoof without touching the hypervisor config itself.
            Add(out, Category::Firmware, std::wstring(L"SMBIOS contains: ") + m.name,
                L"Raw RSMB table", m.weight);
    }

    return out;
}

} // namespace vmdet::mod::firmware