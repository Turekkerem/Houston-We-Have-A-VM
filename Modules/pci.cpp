#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <initializer_list>
#include <string>
#include <utility>
#include <vector>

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

namespace vmdet::mod::pci {

namespace {

bool ContainsAny(const std::wstring& value, std::initializer_list<const wchar_t*> signatures) {
    for (const wchar_t* signature : signatures)
        if (value.find(signature) != std::wstring::npos)
            return true;
    return false;
}

} // namespace

Findings Run() {
    Findings out;

    HKEY pciKey = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                        L"SYSTEM\\CurrentControlSet\\Enum\\PCI",
                        0, KEY_READ, &pciKey) == ERROR_SUCCESS) {
        for (DWORD i = 0;; ++i) {
            wchar_t vendorKeyName[256]{};
            DWORD nameLength = static_cast<DWORD>(sizeof(vendorKeyName) / sizeof(wchar_t));
            if (::RegEnumKeyExW(pciKey, i, vendorKeyName, &nameLength,
                                nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;

            std::wstring vendorKey(vendorKeyName);
            std::wstring upper = vendorKey;
            for (wchar_t& ch : upper)
                if (ch >= L'a' && ch <= L'z') ch -= L'a' - L'A';

            if (ContainsAny(upper, {
                    L"VEN_80EE", L"VEN_15AD", L"VEN_1AF4",
                    L"VEN_1234", L"VEN_1B36", L"VEN_5842",
                    L"VEN_VBOX", L"VEN_VMWARE", L"VEN_QEMU" }))
                Add(out, Category::Device, L"Virtual PCI vendor", vendorKey, 30);
        }
        ::RegCloseKey(pciKey);
    }

    return out;
}

} // namespace vmdet::mod::pci
