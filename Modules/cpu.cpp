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

} // namespace

Findings Run() {
    Findings out;

    const Regs leaf1 = Cpuid(1, 0);
    if (leaf1.r[2] & (1 << 31))
        Add(out, Category::Cpu, L"CPUID hypervisor bit", L"Hypervisor interface is present", 3);

    const std::wstring hv = RegsToStr(Cpuid(0x40000000, 0));

    struct Sig { const wchar_t* sig; const wchar_t* name; int weight; };
    static const Sig kSigs[] = {
        { L"VMwareVMware", L"VMware",        40 },
        { L"VBoxVBoxVBox", L"VirtualBox",    40 },
        { L"KVMKVMKVM",    L"KVM",           40 },
        { L"Microsoft Hv", L"Hyper-V",        8 },
        { L"XenVMMXenVMM", L"Xen",           40 },
        { L"TCGTCGTCGTCG", L"QEMU TCG",      40 },
        { L"prl hyperv",   L"Parallels",     40 },
        { L"bhyve bhyve",  L"bhyve",         40 },
    };

    for (const auto& s : kSigs) {
        if (hv.compare(0, std::wcslen(s.sig), s.sig) == 0)
            Add(out, Category::Cpu, std::wstring(L"CPUID hypervisor vendor: ") + s.name,
                L"Vendor signature: " + hv, s.weight, true);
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
    if (cores <= 2)
        Add(out, Category::Cpu, L"Low number of logical CPUs",
            std::to_wstring(cores), 10);
    if (cores >= 16)
        Add(out, Category::Cpu, L"High number of logical CPUs",
            std::to_wstring(cores), -8);

    return out;
}

} // namespace vmdet::mod::cpu