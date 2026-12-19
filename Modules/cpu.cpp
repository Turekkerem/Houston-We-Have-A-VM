#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <utility>
#include <cstring>
#include <cwchar>
#include <intrin.h>

#include "vmdet.hpp"

namespace vmdet::mod::cpu {
namespace {

struct Regs { int r[4]; };

Regs Cpuid(int leaf, int sub) {
    Regs out{};
    __cpuidex(out.r, leaf, sub);
    return out;
}

std::wstring RegsToStr(const Regs& r) {
    char bytes[13]{};
    std::memcpy(bytes, &r.r[1], 4);
    std::memcpy(bytes + 4, &r.r[2], 4);
    std::memcpy(bytes + 8, &r.r[3], 4);
    std::wstring result;
    for (const char ch : bytes) {
        if (!ch) break;
        result.push_back(static_cast<unsigned char>(ch));
    }
    return result;
}

// Windows 11 with VBS/Credential Guard/Memory Integrity (common default on modern, fully
// physical hardware) runs everything under a thin Microsoft hypervisor: CPUID's hypervisor bit
// and the "Microsoft Hv" vendor string then appear on bare metal too. Check this registry key
// first so that case doesn't get scored as "virtual machine".
bool VbsEnabled() {
    HKEY h = nullptr;
    if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", 0, KEY_READ, &h) != ERROR_SUCCESS)
        return false;
    DWORD v = 0, sz = sizeof(v), type = 0;
    const bool on = ::RegQueryValueExW(h, L"EnableVirtualizationBasedSecurity", nullptr, &type,
                                       reinterpret_cast<LPBYTE>(&v), &sz) == ERROR_SUCCESS &&
                    type == REG_DWORD && v != 0;
    ::RegCloseKey(h);
    return on;
}

} // namespace

Findings Run() {
    Findings out;
    const bool vbs = VbsEnabled();

    const Regs leaf1 = Cpuid(1, 0);
    const bool hvBit = (leaf1.r[2] & (1 << 31)) != 0;
    if (hvBit) {
        if (vbs)
            Add(out, Category::Cpu, L"CPUID hypervisor bit",
                L"present, but VBS/Credential Guard is enabled -> likely real hardware", 0);
        else
            // Tier B: a hypervisor is present, but this alone doesn't say which one, and nested
            // virtualization (WSL2, Docker Desktop, dev VMs) can also flip this bit on real hardware.
            Add(out, Category::Cpu, L"CPUID hypervisor bit", L"Hypervisor interface is present", 15);
    }

    const std::wstring hv = RegsToStr(Cpuid(0x40000000, 0));

    struct Sig { const wchar_t* sig; const wchar_t* name; int weight; };
    static const Sig kSigs[] = {
        // Tier S: no consumer/server hardware reports these by itself.
        { L"VMwareVMware", L"VMware",        45 },
        { L"VBoxVBoxVBox", L"VirtualBox",    45 },
        { L"KVMKVMKVM",    L"KVM",           45 },
        { L"XenVMMXenVMM", L"Xen",           45 },
        { L"TCGTCGTCGTCG", L"QEMU TCG",      45 },
        { L"prl hyperv",   L"Parallels",     45 },
        { L"bhyve bhyve",  L"bhyve",         45 },
        // Tier C: also shown by VBS/Credential Guard and nested Hyper-V on physical hosts.
        { L"Microsoft Hv", L"Hyper-V",        8 },
    };

    for (const auto& s : kSigs) {
        if (hv.compare(0, std::wcslen(s.sig), s.sig) == 0) {
            const bool isMs = std::wcscmp(s.sig, L"Microsoft Hv") == 0;
            const int w = (isMs && vbs) ? 0 : s.weight;
            Add(out, Category::Cpu, std::wstring(L"CPUID hypervisor vendor: ") + s.name,
                L"Vendor signature: " + hv + (isMs && vbs ? L" (VBS enabled, likely real hardware)" : L""),
                w);
        }
    }

    char brand[49]{};
    for (int i = 0; i < 3; ++i) {
        const Regs r = Cpuid(0x80000002 + i, 0);
        std::memcpy(brand + i * 16, r.r, 16);
    }
    std::wstring brandStr;
    for (const char ch : brand) {
        if (!ch) break;
        brandStr.push_back(static_cast<unsigned char>(ch));
    }
    if (!brandStr.empty())
        Add(out, Category::Cpu, L"CPU brand", brandStr, 0);

    SYSTEM_INFO si{};
    ::GetNativeSystemInfo(&si);
    const unsigned cores = si.dwNumberOfProcessors;
    // Tier C: weak on both ends. Budget/embedded physical boxes can be dual-core; analysis
    // sandboxes increasingly over-provision cores specifically to dodge this check.
    if (cores <= 2)
        Add(out, Category::Cpu, L"Low number of logical CPUs", std::to_wstring(cores), 8);
    if (cores >= 16)
        Add(out, Category::Cpu, L"High number of logical CPUs", std::to_wstring(cores), -8);

    return out;
}

} // namespace vmdet::mod::cpu
