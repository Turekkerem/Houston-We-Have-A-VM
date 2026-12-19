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

// Weight tiers used across all modules (see WEIGHTS.md for the full rationale):
//   S  = 45   near-certain proof of virtualization (vendor string in SMBIOS/CPUID/driver file)
//   A  = 30   strong, vendor-specific match, but a determined admin could spoof it
//   B  = 15   suggestive / circumstantial, has known false positives
//   C  = 5-10 weak heuristic, high false-positive rate, context-dependent
//   0         informational only, never counted
//   neg       anti-indicator ("this looks like real hardware")
// fatal findings (IsDebuggerPresent, a running RE tool...) are NOT added to the score:
// they drive their own override verdicts instead (see Evaluate()).
enum class Category : unsigned char {
    Cpu, Firmware, Disk, Nic, Network, Ram, Process,
    Registry, Filesystem, Device, Monitor, Audio, Usb, Debugger, Timing, System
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
    BareMetal, ProbablyBareMetal, Suspicious, VirtualMachine,
    AnalysisToolsActive, DebuggerAttached
};

struct Report {
    Findings findings;
    int      score = 0;
    Verdict  verdict = Verdict::BareMetal;
    bool     debuggerAttached = false;
    bool     analysisToolsActive = false;
    std::wstring topAnalysisTool;        // exe name of the highest-weight tool found running
    int      topAnalysisToolWeight = -1;
};

// fatal findings are categorical overrides (a real debugger, a real RE tool running) and are
// deliberately excluded from the gradient score: mixing "this looks like a VM" with "a human
// analyst's toolbox is open" into one number made both signals harder to read.
inline void Evaluate(Report& r) {
    int score = 0;
    for (const auto& f : r.findings) {
        if (f.fatal) {
            if (f.category == Category::Debugger) {
                r.debuggerAttached = true;
            } else if (f.category == Category::Process) {
                r.analysisToolsActive = true;
                if (f.weight > r.topAnalysisToolWeight) {
                    r.topAnalysisToolWeight = f.weight;
                    r.topAnalysisTool = f.detail;
                }
            }
            continue;
        }
        score += f.weight;
    }
    r.score = std::clamp(score, 0, 100);

    if (r.debuggerAttached)          r.verdict = Verdict::DebuggerAttached;
    else if (r.analysisToolsActive)  r.verdict = Verdict::AnalysisToolsActive;
    else if (r.score >= 70)          r.verdict = Verdict::VirtualMachine;
    else if (r.score >= 45)          r.verdict = Verdict::Suspicious;
    else if (r.score >= 25)          r.verdict = Verdict::ProbablyBareMetal;
    else                             r.verdict = Verdict::BareMetal;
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
namespace system                { Findings Run(); }
} // namespace mod

} // namespace vmdet
