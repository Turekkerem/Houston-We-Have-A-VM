# Houston We Have A VM (`vm_detector`)

A modular Windows C++17 environment and analysis-tool detector (Red Team / anti-analysis reconnaissance) with a planned companion Blue Team hardening layer aimed at making a virtualized analysis environment report as **PHYSICAL MACHINE** (`BareMetal` / `ProbablyBareMetal`) rather than **VIRTUAL ENVIRONMENT**.

> **Scope & Safety Notice:** This project is intended for authorized malware analysis research, reverse engineering lab hardening, and defensive/offensive security education. Only run and test against systems and environments you own or are explicitly authorized to test.

---

## Project Overview

**Houston We Have A VM** (`vm_detector`) inspects a Windows host across **15 detection categories**, assigns a signed weight (`weight`) and optional `fatal` flag to each observation, clamps the aggregate score to `0–100`, and produces a final verdict.

* **Verdict logic (`Evaluate` in `main.cpp`):**
  * `DEBUGGER ACTIVE` (`DebuggerAttached`): triggered when any finding has `fatal == true` and `Category::Debugger` (note: in `processes.cpp`, matching reverse-engineering/analysis processes also set `fatal = true` with `Category::Process`)
  * `VIRTUAL ENVIRONMENT` (`VirtualMachine`): `score >= 70` (when no debugger is attached)
  * `SUSPICIOUS` (`Suspicious`): `45 <= score < 70`
  * `PROBABLY PHYSICAL MACHINE` (`ProbablyBareMetal`): `25 <= score < 45`
  * `PHYSICAL MACHINE` (`BareMetal`): `score < 25`[cite: 7, 12]

---

## Repository Structure

```text
.
├── main.cpp                      # CLI parsing, module orchestration, scoring, console formatting
├── Modules/                      # All non-main C++ sources (shared helpers + detection modules)
│   ├── wmi.cpp                   # Shared WMI (ROOT\CIMV2) COM connection and WQL query helper
│   ├── registry.cpp              # Shared Windows Registry helpers (KEY_READ | KEY_WOW64_64KEY)
│   ├── audio.cpp                 # Win32_SoundDevice virtual audio checks
│   ├── cpu.cpp                   # CPUID hypervisor bit, 0x40000000 vendor signatures, brand, logical CPU count
│   ├── debugger.cpp              # API/PEB/heap/DRx/parent-process/privilege/window checks
│   ├── disk.cpp                  # PhysicalDrive bus type, model strings, seek penalty, total capacity
│   ├── filesystem_artifacts.cpp  # Guest drivers, Guest Additions/Tools directories, C: label, pagefile.sys
│   ├── firmware.cpp              # WMI computer/BIOS/board/enclosure + raw SMBIOS ('RSMB') table scan
│   ├── monitor.cpp               # Display adapters, EDID registry presence, resolution (e.g. 1024x768)
│   ├── network.cpp               # Computer/DNS names, default gateway (10.0.2.x), TCP listeners, shares, proxy
│   ├── nic.cpp                   # Adapter MAC OUIs, descriptions, PnP IDs, locally administered MACs
│   ├── pci.cpp                   # HKLM\SYSTEM\CurrentControlSet\Enum\PCI virtual vendor IDs
│   ├── processes.cpp             # Running RE/analysis tools, VM guest processes, process count, guest DLLs
│   ├── ram.cpp                   # GlobalMemoryStatusEx RAM size + Win32_PhysicalMemory vendor/serial checks
│   ├── registry_artifacts.cpp    # Guest services, ACPI keys, Guest Tools keys, PCI vendors, BIOS registry values
│   ├── timing.cpp                # Sleep(1) overshoot, RDTSC vs QPC frequency check, GetSystemTimes idle ratio
│   └── usb.cpp                   # Win32_USBController, USBSTOR history, Enum\USB virtual device IDs
└── Images/
    ├── good.png                  # Sample output on a physical Windows host (PHYSICAL MACHINE)
    ├── Screenshot2.png           # Sample VM report with active RE tools, ACPI/PCI/Monitor/Debugger checks
    └── Screenshot3.png           # Sample VM report with CPU, Firmware, Disk, NIC, Network & RAM checks
```

---

## Building

The project targets Windows (`_WIN32_WINNT=0x0601`) and uses C++17 with MinGW-w64 (`g++`), with `main.cpp` in the project root and all remaining `.cpp` sources placed under `Modules/`.

```bash
g++ -std=c++17 -O2 -municode -static -static-libgcc -static-libstdc++ -D_WIN32_WINNT=0x0601 main.cpp Modules/*.cpp -o vm_detector.exe -liphlpapi -lwbemuuid -lole32 -loleaut32 -lnetapi32 -lpsapi -ladvapi32 -lws2_32
```

### Linked Libraries
* `iphlpapi` — IP forwarding and extended TCP listener tables
* `wbemuuid`, `ole32`, `oleaut32` — WMI / COM queries
* `netapi32` — local share enumeration
* `psapi` — loaded module enumeration in the current process
* `advapi32` — registry and token privilege queries
* `ws2_32` — byte-order helpers (`ntohs`)[cite: 9, 10, 12, 14, 18]

---

## Usage

```text
Usage: vmdetect.exe [--simple | --detailed | --howmany]
  --simple    Print 1 if VM/debugger/suspicious environment is detected; otherwise 0.
  --detailed  Print findings grouped by category (default).
  --howmany   Print detected indicators / reported observations per category.
  --help      Show this help.
```

* **Exit codes:**
  * `--simple` and `--help` exit with `0` on valid invocation (`2` on invalid CLI flags)
  * `--detailed` and `--howmany` return `0` when the verdict is `BareMetal` (`PHYSICAL MACHINE`), and `1` otherwise[cite: 7]

---

## Screenshots & Sample Outputs

### `Images/good.png` — Physical Host (`Result: 4/100`, `PHYSICAL MACHINE`)
Baseline run on a physical machine showing normal hardware/OS telemetry (`Intel(R) UHD Graphics`, `1920x1080 @60 Hz`, `Realtek` / `Nahimic` audio) and a `PHYSICAL MACHINE` verdict.

![Physical host baseline output](Images/good.png)[cite: 19]

### `Images/Screenshot2.png` — VirtualBox VM with Active Analysis Tools (`Result: 100/100`, `VIRTUAL ENVIRONMENT`)
VM report showing active analysis tools (`PEiD.exe`, `pestudio.exe`, `WinDbg`), VirtualBox ACPI/PCI entries, `1024x768 @64 Hz` display, and `VIRTUAL ENVIRONMENT` verdict.

![VirtualBox report with analysis tools and ACPI/PCI/monitor/debugger findings](Images/Screenshot2.png)[cite: 21]

### `Images/Screenshot3.png` — VirtualBox VM Hardware & System Telemetry (`VIRTUAL ENVIRONMENT`)
VM report showing `VBoxVBoxVBox` CPU signature, `innotek GmbH | VirtualBox` firmware/BIOS, `VBOX HARDDISK`, VirtualBox MAC prefix `08:00:27:...`, network listeners/shares, and RAM details.

![VirtualBox report with CPU, firmware, disk, NIC, network, and RAM findings](Images/Screenshot3.png)[cite: 22]

---

## Planned Blue Team Direction (Lab Hardening / Anti-Anti-Analysis)

The current codebase focuses on **Red Team / detection**—identifying virtualization artifacts, timing anomalies, debuggers, and reverse-engineering/PE analysis tools.

The planned **Blue Team** companion toolkit aims to take the exact indicators surfaced by **Houston We Have A VM** (`vm_detector`) and **harden a virtualized malware analysis environment** (within what can be safely adjusted without breaking the guest OS or hypervisor) so that `vm_detector`—and samples employing evasion, anti-analysis, or self-defense checks—see an environment that looks as close to **PHYSICAL MACHINE** as possible.

* **Hardware & Firmware Profile Alignment:** tuning VM hardware settings, display resolution, and SMBIOS/DMI/ACPI/registry identifiers where supported by the hypervisor/guest setup
* **Network & Interface Blending:** adjusting MAC addresses/adapters and host/network configuration to avoid obvious default virtualization fingerprints
* **Environment & Tooling Hygiene:** reducing unnecessary guest/analysis indicators exposed to sample processes during dynamic analysis while preserving analyst workflows
* **Validation Loop:** running `vm_detector.exe --detailed` and `vm_detector.exe --howmany` before and after hardening to verify score reduction and `PHYSICAL MACHINE` classification