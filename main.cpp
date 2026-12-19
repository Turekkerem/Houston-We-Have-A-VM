#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "vmdet.hpp"
#include <io.h>
#include <fcntl.h>
#include <string>
#include <vector>
#include <utility>
#include <algorithm>
#include <iterator>
#include <cwchar>
#include <sstream>
#include <cstdio>

namespace vmdet {

const wchar_t* CategoryName(Category c) {
    switch (c) {
    case Category::Cpu:        return L"CPU";
    case Category::Firmware:   return L"FIRMWARE";
    case Category::Disk:       return L"DISK";
    case Category::Nic:        return L"NIC";
    case Category::Network:    return L"NETWORK";
    case Category::Ram:        return L"RAM";
    case Category::Process:    return L"PROCESS";
    case Category::Registry:   return L"REGISTRY";
    case Category::Filesystem: return L"FILESYSTEM";
    case Category::Device:     return L"DEVICE";
    case Category::Monitor:    return L"MONITOR";
    case Category::Audio:      return L"AUDIO";
    case Category::Usb:        return L"USB";
    case Category::Debugger:   return L"DEBUGGER";
    case Category::Timing:     return L"TIMING";
    case Category::System:     return L"SYSTEM";
    }
    return L"?";
}

const char* CategoryNameAscii(Category c) {
    switch (c) {
    case Category::Cpu:        return "CPU";
    case Category::Firmware:   return "FIRMWARE";
    case Category::Disk:       return "DISK";
    case Category::Nic:        return "NIC";
    case Category::Network:    return "NETWORK";
    case Category::Ram:        return "RAM";
    case Category::Process:    return "PROCESS";
    case Category::Registry:   return "REGISTRY";
    case Category::Filesystem: return "FILESYSTEM";
    case Category::Device:     return "DEVICE";
    case Category::Monitor:    return "MONITOR";
    case Category::Audio:      return "AUDIO";
    case Category::Usb:        return "USB";
    case Category::Debugger:   return "DEBUGGER";
    case Category::Timing:     return "TIMING";
    case Category::System:     return "SYSTEM";
    }
    return "?";
}

} // namespace vmdet

namespace vmdet::wmi {
void Shutdown();
}

namespace {

const wchar_t* VerdictName(vmdet::Verdict v) {
    switch (v) {
    case vmdet::Verdict::BareMetal:         return L"PHYSICAL MACHINE";
    case vmdet::Verdict::ProbablyBareMetal: return L"PROBABLY PHYSICAL MACHINE";
    case vmdet::Verdict::Suspicious:        return L"SUSPICIOUS";
    case vmdet::Verdict::VirtualMachine:    return L"VIRTUAL ENVIRONMENT";
    case vmdet::Verdict::AnalysisToolsActive: return L"ANALYSIS TOOLS ACTIVE";
    case vmdet::Verdict::DebuggerAttached:  return L"DEBUGGER ACTIVE";
    }
    return L"?";
}

WORD VerdictColor(vmdet::Verdict v) {
    switch (v) {
    case vmdet::Verdict::BareMetal:         return FOREGROUND_GREEN | FOREGROUND_INTENSITY;
    case vmdet::Verdict::ProbablyBareMetal: return FOREGROUND_GREEN;
    case vmdet::Verdict::Suspicious:        return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY;
    case vmdet::Verdict::VirtualMachine:    return FOREGROUND_RED | FOREGROUND_INTENSITY;
    // purple/magenta, as requested: a known forensic/RE tool is literally running right now
    case vmdet::Verdict::AnalysisToolsActive: return FOREGROUND_RED | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
    // bright white on red: the single most urgent state (an active debugger), kept visually
    // distinct from AnalysisToolsActive's purple
    case vmdet::Verdict::DebuggerAttached:
        return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY | BACKGROUND_RED;
    }
    return FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
}

enum class OutputMode {
    Detailed,
    Simple,
    HowMany
};

bool ParseMode(const wchar_t* commandLine, OutputMode& mode, bool& showHelp) {
    std::wistringstream args(commandLine ? commandLine : L"");
    std::wstring arg;
    bool modeSelected = false;
    showHelp = false;

    while (args >> arg) {
        if (arg == L"--help" || arg == L"-h") {
            showHelp = true;
        } else if (arg == L"--simple" || arg == L"--detailed" || arg == L"--howmany") {
            if (modeSelected) return false;
            modeSelected = true;
            if (arg == L"--simple") mode = OutputMode::Simple;
            else if (arg == L"--howmany") mode = OutputMode::HowMany;
            else mode = OutputMode::Detailed;
        } else if (!arg.empty() && arg[0] == L'-') {
            return false;
        }
    }

    return true;
}

void PrintUsage() {
    ::printf("Usage: vmdetect.exe [--simple | --detailed | --howmany]\n"
             "  --simple    Print 1 if VM/debugger/suspicious environment is detected; otherwise 0.\n"
             "  --detailed  Print findings grouped by category (default).\n"
             "  --howmany   Print detected indicators / reported observations per category.\n"
             "  --help      Show this help.\n");
}

void PrintDetailed(const vmdet::Report& r) {
    const HANDLE console = ::GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO info{};
    ::GetConsoleScreenBufferInfo(console, &info);

    ::wprintf(L"\n=== DETECTION REPORT ===\n\n");

    for (unsigned i = 0; i <= static_cast<unsigned>(vmdet::Category::System); ++i) {
        const auto category = static_cast<vmdet::Category>(i);
        ::SetConsoleTextAttribute(console, FOREGROUND_BLUE | FOREGROUND_GREEN | FOREGROUND_INTENSITY);
        ::wprintf(L"\n[%ls]\n", vmdet::CategoryName(category));
        ::SetConsoleTextAttribute(console, info.wAttributes);

        bool found = false;
        for (const auto& f : r.findings) {
            if (f.category != category || (f.weight == 0 && f.detail.empty())) continue;
            found = true;

            if (f.weight > 0)      ::SetConsoleTextAttribute(console, FOREGROUND_RED | FOREGROUND_INTENSITY);
            else if (f.weight < 0) ::SetConsoleTextAttribute(console, FOREGROUND_GREEN | FOREGROUND_INTENSITY);

            ::wprintf(L"  %+d  %ls", f.weight, f.name.c_str());
            if (!f.detail.empty()) ::wprintf(L"  ->  %ls", f.detail.c_str());
            ::wprintf(L"\n");
            ::SetConsoleTextAttribute(console, info.wAttributes);
        }
        if (!found) ::wprintf(L"  No reported findings\n");
    }

    ::wprintf(L"\n---\nResult: %d/100\n", r.score);
    ::SetConsoleTextAttribute(console, VerdictColor(r.verdict));
    ::wprintf(L"Verdict: %ls\n", VerdictName(r.verdict));
    if (r.verdict == vmdet::Verdict::AnalysisToolsActive)
        ::wprintf(L"  -> highest-weight running tool: %ls (weight %d)\n",
                  r.topAnalysisTool.c_str(), r.topAnalysisToolWeight);
    ::SetConsoleTextAttribute(console, info.wAttributes);
    if (r.verdict == vmdet::Verdict::AnalysisToolsActive || r.verdict == vmdet::Verdict::DebuggerAttached)
        ::wprintf(L"Note: the VM-likelihood score above (%d/100) is independent of this verdict -\n"
                  L"      it still reflects only virtualization artifacts, not tool/debugger presence.\n", r.score);
}

} // namespace

void PrintHowMany(const vmdet::Report& r) {
    ::printf("DETECTED INDICATORS / REPORTED OBSERVATIONS\n");

    unsigned totalDetected = 0;
    unsigned totalReported = 0;
    for (unsigned i = 0; i <= static_cast<unsigned>(vmdet::Category::System); ++i) {
        const auto category = static_cast<vmdet::Category>(i);
        unsigned detected = 0;
        unsigned reported = 0;

        for (const auto& f : r.findings) {
            if (f.category != category) continue;
            ++reported;
            if (f.fatal || f.weight > 0) ++detected;
        }

        totalDetected += detected;
        totalReported += reported;
        ::printf("%-12s %u / %u\n", vmdet::CategoryNameAscii(category), detected, reported);
    }

    ::printf("%-12s %u / %u\n", "TOTAL", totalDetected, totalReported);
    ::printf("Note: denominator counts observations returned by modules, not every possible internal check.\n");
}

int Run(const wchar_t* commandLine) {
    OutputMode mode = OutputMode::Detailed;
    bool showHelp = false;
    const bool validArguments = ParseMode(commandLine, mode, showHelp);
    const bool narrowOutput = !validArguments || showHelp ||
                              mode == OutputMode::Simple || mode == OutputMode::HowMany;
    ::_setmode(::_fileno(stdout), narrowOutput ? _O_TEXT : _O_U16TEXT);

    if (!validArguments) {
        PrintUsage();
        return 2;
    }
    if (showHelp) {
        PrintUsage();
        return 0;
    }

    vmdet::Report report;
    report.findings.reserve(256);

    auto collect = [&report](vmdet::Findings&& f) {
        std::move(f.begin(), f.end(), std::back_inserter(report.findings));
    };

    collect(vmdet::mod::debugger::Run());
    collect(vmdet::mod::cpu::Run());
    collect(vmdet::mod::firmware::Run());
    collect(vmdet::mod::disk::Run());
    collect(vmdet::mod::nic::Run());
    collect(vmdet::mod::network::Run());
    collect(vmdet::mod::ram::Run());
    collect(vmdet::mod::processes::Run());
    collect(vmdet::mod::registry_artifacts::Run());
    collect(vmdet::mod::filesystem_artifacts::Run());
    collect(vmdet::mod::pci::Run());
    collect(vmdet::mod::monitor::Run());
    collect(vmdet::mod::audio::Run());
    collect(vmdet::mod::usb::Run());
    collect(vmdet::mod::timing::Run());
    collect(vmdet::mod::system::Run());
    vmdet::wmi::Shutdown();

    vmdet::Evaluate(report);
    if (mode == OutputMode::Simple) {
        const bool detected = report.verdict != vmdet::Verdict::BareMetal &&
                              report.verdict != vmdet::Verdict::ProbablyBareMetal;
        ::printf("%d\n", detected ? 1 : 0);
        if (report.verdict == vmdet::Verdict::AnalysisToolsActive)
            ::printf("tool=%ls weight=%d\n", report.topAnalysisTool.c_str(), report.topAnalysisToolWeight);
        return 0;
    } else if (mode == OutputMode::HowMany) {
        PrintHowMany(report);
    } else {
        PrintDetailed(report);
    }

    return report.verdict == vmdet::Verdict::BareMetal ? 0 : 1;
}

int main() {
    const wchar_t* commandLine = ::GetCommandLineW();
    if (*commandLine == L'"') {
        ++commandLine;
        while (*commandLine && *commandLine != L'"') ++commandLine;
        if (*commandLine) ++commandLine;
    } else {
        while (*commandLine && *commandLine != L' ' && *commandLine != L'\t') ++commandLine;
    }
    while (*commandLine == L' ' || *commandLine == L'\t') ++commandLine;
    return Run(commandLine);
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR commandLine, int) {
    return Run(commandLine);
}