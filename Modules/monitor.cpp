#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <optional>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

#include "vmdet.hpp"

namespace vmdet::reg {
std::vector<std::wstring> SubKeys(HKEY root, const std::wstring& sub);
}

namespace vmdet::mod::monitor {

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

    DISPLAY_DEVICEW dd{};
    dd.cb = sizeof(dd);
    unsigned count = 0;
    for (DWORD i = 0; ::EnumDisplayDevicesW(nullptr, i, &dd, 0); ++i) {
        ++count;
        const std::wstring dev = dd.DeviceString;
        Add(out, Category::Monitor, Fmt(L"Adapter %lu", i), dev, 0);
        if (ContainsAny(dev, { L"VirtualBox", L"VMware SVGA", L"Microsoft Hyper-V Video",
                               L"QXL", L"Standard VGA", L"Bochs", L"Cirrus" }))
            Add(out, Category::Monitor, L"Virtual graphics card", dev, 30);
    }

    // Dropped scoring for "single adapter": the overwhelming majority of physical laptops and
    // office desktops have exactly one GPU too. Kept visible, not scored.
    if (count <= 1)
        Add(out, Category::Monitor, L"Single graphic adapter", std::to_wstring(count), 0);

    unsigned withEdid = 0;
    for (const auto& m : vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE,
             L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY")) {
        const std::wstring base = L"SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\" + m;
        for (const auto& inst : vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE, base))
            if (!vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE, base + L"\\" + inst + L"\\Device Parameters").empty())
                ++withEdid;
    }
    if (withEdid == 0)
        Add(out, Category::Monitor, L"Missing monitor EDID data",
            L"VM usually do not emit EDID", 15);

    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (::EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) {
        Add(out, Category::Monitor, L"Resolution",
            Fmt(L"%lux%lu @%lu Hz", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency), 0);
        if (dm.dmPelsWidth == 1024 && dm.dmPelsHeight == 768)
            Add(out, Category::Monitor, L"Default VM resolution 1024x768", L"", 10);
    }

    return out;
}

} // namespace vmdet::mod::monitor