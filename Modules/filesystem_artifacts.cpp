#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>

#include "vmdet.hpp"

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

    // Tier S: the driver file / tools directory existing on disk is about as certain as this
    // tool can get short of reading the raw SMBIOS table.
    for (auto path : kDrivers)
        if (::GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES)
            Add(out, Category::Filesystem, L"Guest driver file", path, 45);

    for (auto dir : kDirs) {
        const DWORD attr = ::GetFileAttributesW(dir);
        if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY))
            Add(out, Category::Filesystem, L"Guest tools directory", dir, 45);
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