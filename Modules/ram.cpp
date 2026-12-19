#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <map>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

#include "vmdet.hpp"

namespace vmdet::wmi {
using Row = std::map<std::wstring, std::wstring>;
std::vector<Row> Query(const std::wstring& wql);
bool Available();
}

namespace vmdet::mod::ram {

namespace {

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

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

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (::GlobalMemoryStatusEx(&ms)) {
        const unsigned long long gb = ms.ullTotalPhys / 1073741824ull;
        Add(out, Category::Ram, L"Physical memory", Fmt(L"%llu GB", gb), 0);
        if (gb <= 2)       Add(out, Category::Ram, L"Very little RAM (<=2 GB)", Fmt(L"%llu GB", gb), 10);
        else if (gb <= 4)  Add(out, Category::Ram, L"Little RAM (<=4 GB)", Fmt(L"%llu GB", gb), 6);
        else if (gb >= 16) Add(out, Category::Ram, L"Large RAM (>=16 GB)", Fmt(L"%llu GB", gb), -5);
    }

    if (!vmdet::wmi::Available()) return out;

    for (const auto& row : vmdet::wmi::Query(
            L"SELECT Manufacturer, PartNumber, SerialNumber FROM Win32_PhysicalMemory")) {
        const std::wstring manu = Field(row, L"Manufacturer");
        const std::wstring part = Field(row, L"PartNumber");
        const std::wstring serial = Field(row, L"SerialNumber");

        Add(out, Category::Ram, L"RAM module",
            manu + L" | " + part + L" | SN=" + serial, 0);

        if (ContainsAny(manu + L" " + part,
                { L"QEMU", L"VMware", L"VirtualBox", L"VBOX", L"Microsoft", L"Bochs", L"Xen", L"Parallels", L"VirtIO" }))
            // Tier A: SMBIOS type 17 vendor/part strings, same trust level as the motherboard check.
            Add(out, Category::Ram, L"Memory described as virtual", manu + L" " + part, 30);

        if (serial.empty() || ContainsAny(serial,
                { L"Not Specified", L"None", L"To Be Filled", L"00000000" }))
            Add(out, Category::Ram, L"Missing meaningful RAM serial number",
                serial.empty() ? L"(empty)" : serial, 0);
    }

    return out;
}

} // namespace vmdet::mod::ram