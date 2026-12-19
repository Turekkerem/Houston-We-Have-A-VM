#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <optional>
#include <utility>
#include <cwchar>

#include "vmdet.hpp"

namespace vmdet::reg {
bool Exists(HKEY root, const std::wstring& sub);
std::optional<std::wstring> ReadString(HKEY root, const std::wstring& sub, const std::wstring& value);
std::vector<std::wstring> SubKeys(HKEY root, const std::wstring& sub);
}

namespace vmdet::mod::registry_artifacts {

namespace {

const wchar_t* kServices[] = {
    L"VBoxGuest", L"VBoxMouse", L"VBoxVideo", L"VBoxSF", L"VBoxWddm",
    L"vmci", L"vmx86", L"vmhgfs", L"VMTools", L"vm3dmp", L"vmxnet3",
    L"qemu-ga", L"xensvc", L"viostor", L"vioscsi"
};

const wchar_t* kAcpiTables[] = {
    L"HARDWARE\\ACPI\\DSDT\\VBOX__", L"HARDWARE\\ACPI\\FADT\\VBOX__",
    L"HARDWARE\\ACPI\\DSDT\\VMWARE", L"HARDWARE\\ACPI\\FADT\\VMWARE"
};

bool ContainsAny(const std::wstring& hay, std::initializer_list<const wchar_t*> set) {
    for (auto s : set)
        if (hay.find(s) != std::wstring::npos) return true;
    return false;
}

} // namespace

Findings Run() {
    Findings out;

    // Tier S: a driver SERVICE key existing means the driver is actually installed, not just
    // copied to disk - about as certain as the file-level check in filesystem_artifacts.cpp.
    for (auto svc : kServices) {
        const std::wstring key = std::wstring(L"SYSTEM\\CurrentControlSet\\Services\\") + svc;
        if (vmdet::reg::Exists(HKEY_LOCAL_MACHINE, key))
            Add(out, Category::Registry, L"Guest driver service", svc, 45);
    }

    for (auto tbl : kAcpiTables)
        if (vmdet::reg::Exists(HKEY_LOCAL_MACHINE, tbl))
            Add(out, Category::Registry, L"Hypervisor ACPI table", tbl, 45);

    if (vmdet::reg::Exists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Oracle\\VirtualBox Guest Additions"))
        Add(out, Category::Registry, L"VirtualBox Guest Additions", L"Software key", 45);

    if (vmdet::reg::Exists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\VMware, Inc.\\VMware Tools"))
        Add(out, Category::Registry, L"VMware Tools", L"Software key", 45);

    struct Ven { const wchar_t* id; const wchar_t* name; int weight; };
    static const Ven kVendors[] = {
        { L"VEN_80EE", L"VirtualBox", 40 }, { L"VEN_15AD", L"VMware", 40 },
        { L"VEN_1AF4", L"Red Hat virtio", 40 }, { L"VEN_1234", L"QEMU/Bochs", 40 },
        { L"VEN_5853", L"Xen", 40 },
    };

    for (const auto& v : kVendors) {
        const std::wstring path = std::wstring(L"SYSTEM\\CurrentControlSet\\Enum\\PCI\\") + v.id;
        const auto keys = vmdet::reg::SubKeys(HKEY_LOCAL_MACHINE, path);
        if (!keys.empty())
            Add(out, Category::Registry, std::wstring(L"PCI device of virtual vendor: ") + v.name,
                std::wstring(v.id) + L" (" + std::to_wstring(keys.size()) + L" instances)", v.weight);
    }

    if (auto manu = vmdet::reg::ReadString(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemManufacturer")) {
        Add(out, Category::Registry, L"BIOS\\SystemManufacturer", *manu, 0);
        if (ContainsAny(*manu, { L"VMware", L"innotek", L"Oracle", L"QEMU", L"Bochs", L"Xen", L"Microsoft" }))
            Add(out, Category::Registry, L"Virtual system manufacturer", *manu, 40);
    }

    if (auto prod = vmdet::reg::ReadString(HKEY_LOCAL_MACHINE,
            L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"SystemProductName")) {
        Add(out, Category::Registry, L"BIOS\\SystemProductName", *prod, 0);
        if (ContainsAny(*prod, { L"VirtualBox", L"VMware Virtual", L"Virtual Machine", L"Standard PC", L"Bochs" }))
            Add(out, Category::Registry, L"Virtual product name", *prod, 40);
    }

    return out;
}

} // namespace vmdet::mod::registry_artifacts