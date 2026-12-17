#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <windows.h>
#include <algorithm>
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

enum class Verdict : unsigned char {
    BareMetal, ProbablyBareMetal, Suspicious, VirtualMachine, DebuggerAttached
};

struct Report {
    Findings findings;
    int      score = 0;
    Verdict  verdict = Verdict::BareMetal;
    bool     debuggerAttached = false;
};

inline void Evaluate(Report& r) {
    int score = 0;
    for (const auto& f : r.findings) {
        if (f.fatal && f.category == Category::Debugger)
            r.debuggerAttached = true;
        score += f.weight;
    }
    r.score = std::clamp(score, 0, 100);

    if (r.debuggerAttached)  r.verdict = Verdict::DebuggerAttached;
    else if (r.score >= 70)  r.verdict = Verdict::VirtualMachine;
    else if (r.score >= 45)  r.verdict = Verdict::Suspicious;
    else if (r.score >= 25)  r.verdict = Verdict::ProbablyBareMetal;
    else                     r.verdict = Verdict::BareMetal;
}

namespace mod {
namespace cpu                  { Findings Run(); }
namespace firmware             { Findings Run(); }
namespace disk                 { Findings Run(); }
namespace nic                  { Findings Run(); }
namespace network              { Findings Run(); }
namespace ram                  { Findings Run(); }
namespace processes            { Findings Run(); }
namespace registry_artifacts   { Findings Run(); }
namespace filesystem_artifacts { Findings Run(); }
namespace pci                  { Findings Run(); }
namespace monitor              { Findings Run(); }
namespace audio                { Findings Run(); }
namespace usb                  { Findings Run(); }
namespace debugger             { Findings Run(); }
namespace timing               { Findings Run(); }
} // namespace mod

} // namespace vmdet
