#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>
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

namespace vmdet::mod::timing {

namespace {

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

unsigned long long Tsc() { return __rdtsc(); }

} // namespace

Findings Run() {
    Findings out;

    unsigned long long overshoot = 0;
    for (int i = 0; i < 30; ++i) {
        const ULONGLONG t0 = ::GetTickCount64();
        ::Sleep(1);
        overshoot += ::GetTickCount64() - t0;
    }
    const unsigned long long avg = overshoot / 30;
    if (avg >= 4)
        Add(out, Category::Timing, L"Sleep(1) overshoot", Fmt(L"average %llu ms", avg), 0);

    LARGE_INTEGER freq{}, q0{}, q1{};
    ::QueryPerformanceFrequency(&freq);
    ::QueryPerformanceCounter(&q0);
    const unsigned long long t0 = Tsc();
    ::Sleep(50);
    ::QueryPerformanceCounter(&q1);
    const unsigned long long t1 = Tsc();

    const double qpcElapsed = static_cast<double>(q1.QuadPart - q0.QuadPart);
    if (qpcElapsed > 0.0 && freq.QuadPart > 0) {
        const double tscHz = static_cast<double>(t1 - t0) / (qpcElapsed / static_cast<double>(freq.QuadPart));
        if (tscHz > 0.0 && (tscHz < 5.0e8 || tscHz > 8.0e9))
            Add(out, Category::Timing, L"Unusual TSC frequency", Fmt(L"~%.0f Hz", tscHz), 0);
    }

    FILETIME idle{}, kernel{}, user{};
    if (::GetSystemTimes(&idle, &kernel, &user)) {
        auto toU64 = [](const FILETIME& f) {
            return (static_cast<unsigned long long>(f.dwHighDateTime) << 32) | f.dwLowDateTime;
        };
        const unsigned long long total = toU64(kernel) + toU64(user);
        if (total > 0) {
            const unsigned long long ratio = toU64(idle) * 100 / total;
            Add(out, Category::Timing, L"CPU idle", Fmt(L"%llu%%", ratio), 0);
        }
    }

    return out;
}

} // namespace vmdet::mod::timing