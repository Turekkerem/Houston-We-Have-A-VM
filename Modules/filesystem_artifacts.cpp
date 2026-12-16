#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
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

namespace vmdet::mod::filesystem_artifacts {

namespace {

const wchar_t* kDrivers[] = {
    L"C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
    L"C:\\Windows\\System32\\drivers\\VBoxMouse.sys",
    L"C:\\Windows\\System32\\drivers\\VBoxSF.sys",
    L"C:\\Windows\\System32\\drivers\\VBoxWddm.sys",
    L"C:\\Windows\\System32\\drivers\\vmci.sys",
    L"C:\\Windows\\System32\\drivers\\vmx86.sys",
    L"C:\\Windows\\System32\\drivers\\vmhgfs.sys",
    L"C:\\Windows\\System32\\drivers\\vmmouse.sys",
    L"C:\\Windows\\System32\\drivers\\vm3dmp.sys",
    L"C:\\Windows\\System32\\drivers\\vmusbmouse.sys",
    L"C:\\Windows\\System32\\drivers\\vioscsi.sys",
    L"C:\\Windows\\System32\\drivers\\viostor.sys",
    L"C:\\Windows\\System32\\vboxhook.dll",
    L"C:\\Windows\\System32\\vmGuestLib.dll",
};

const wchar_t* kDirs[] = {
    L"C:\\Program Files\\Oracle\\VirtualBox Guest Additions",
    L"C:\\Program Files\\VMware\\VMware Tools",
    L"C:\\Program Files\\qemu-ga",
    L"C:\\Program Files\\Parallels\\Parallels Tools",
    L"C:\\Program Files (x86)\\VMware\\VMware Tools",
};

} // namespace

Findings Run() {
    Findings out;

    for (auto path : kDrivers)
        if (::GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
            Add(out, Category::Filesystem, L"Guest driver file", path, 25);

    for (auto dir : kDirs) {
        const DWORD attr = ::GetFileAttributesW(dir);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
            Add(out, Category::Filesystem, L"Guest tools directory", dir, 30);
    }

    wchar_t vol[MAX_PATH]{};
    if (::GetVolumeInformationW(L"C:\\", vol, MAX_PATH, nullptr, nullptr, nullptr, nullptr, 0) && *vol)
        Add(out, Category::Filesystem, L"C: volume label", vol, 0);

    wchar_t windir[MAX_PATH]{};
    if (::GetWindowsDirectoryW(windir, MAX_PATH)) {
        const std::wstring pagefile = std::wstring(windir) + L"\\..\\pagefile.sys";
        if (::GetFileAttributesW(pagefile.c_str()) == INVALID_FILE_ATTRIBUTES)
            Add(out, Category::Filesystem, L"Missing pagefile.sys", L"", 0);
    }

    return out;
}

} // namespace vmdet::mod::filesystem_artifacts