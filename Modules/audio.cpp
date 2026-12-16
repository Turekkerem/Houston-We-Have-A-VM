#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <utility>
#include <cwchar>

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

namespace vmdet::wmi {
using Row = std::map<std::wstring, std::wstring>;
std::vector<Row> Query(const std::wstring& wql);
bool Available();
}

namespace vmdet::mod::audio {

namespace {

std::wstring Field(const vmdet::wmi::Row& row, const wchar_t* key) {
    const auto it = row.find(key);
    return it == row.end() ? std::wstring{} : it->second;
}

bool ContainsAny(const std::wstring& hay, std::initializer_list<const wchar_t*> set) {
    for (auto s : set)
        if (hay.find(s) != std::wstring::npos) return true;
    return false;
}

} // namespace

Findings Run() {
    Findings out;
    if (!vmdet::wmi::Available()) return out;

    for (const auto& row : vmdet::wmi::Query(
            L"SELECT Name, Manufacturer, ProductName FROM Win32_SoundDevice")) {
        const std::wstring name = Field(row, L"Name");
        Add(out, Category::Audio, L"Audio device", name, 0);
        if (ContainsAny(name + L" " + Field(row, L"Manufacturer") + L" " + Field(row, L"ProductName"),
                { L"VirtualBox", L"VMware", L"Hyper-V", L"QEMU", L"Virtual Audio" }))
            Add(out, Category::Audio, L"Virtual audio card", name, 30);
    }

    return out;
}

} // namespace vmdet::mod::audio