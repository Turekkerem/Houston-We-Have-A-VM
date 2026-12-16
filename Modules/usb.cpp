#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <optional>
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

namespace vmdet::reg {
std::vector<std::wstring> SubKeys(HKEY root, const std::wstring& sub);
}

namespace vmdet::wmi {
using Row = std::map<std::wstring, std::wstring>;
std::vector<Row> Query(const std::wstring& wql);
bool Available();
}

namespace vmdet::mod::usb {

Findings Run() {
    Findings out;

    if (vmdet::wmi::Available()) {
        for (const auto& row : vmdet::wmi::Query(L"SELECT Name FROM Win32_USBController")) {
            const auto name = row.find(L"Name");
            if (name != row.end())
                Add(out, Category::Usb, L"USB controller", name->second, 0);
        }
    }

    const auto stor = vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR");
    Add(out, Category::Usb, L"USBSTOR history", std::to_wstring(stor.size()), 0);
    if (stor.empty())
        Add(out, Category::Usb, L"Missing USB storage history", L"", 0);

    for (const auto& dev : vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE,
             L"SYSTEM\\CurrentControlSet\\Enum\\USB")) {
        if (dev.find(L"QEMU") != std::wstring::npos ||
            dev.find(L"VBOX") != std::wstring::npos ||
            dev.find(L"VMWARE") != std::wstring::npos)
            Add(out, Category::Usb, L"Virtual USB device", dev, 25);
    }

    return out;
}

} // namespace vmdet::mod::usb