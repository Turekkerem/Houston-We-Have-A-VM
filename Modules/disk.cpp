#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <winioctl.h>
#include <string>
#include <vector>
#include <utility>
#include <cwchar>
#include <cstdarg>
#include <cstdio>

#include "vmdet.hpp"

namespace vmdet::mod::disk {

namespace {

constexpr unsigned long long k512GB = 512'000'000'000ull;
constexpr unsigned long long k128GB = 128'000'000'000ull;

std::wstring Fmt(const wchar_t* f, ...) {
    wchar_t buf[1024]{};
    va_list ap;
    va_start(ap, f);
    ::vswprintf(buf, 1024, f, ap);
    va_end(ap);
    return buf;
}

std::wstring Widen(const char* s) {
    if (!s || !*s) return {};
    const int n = ::MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    ::MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n);
    return out;
}

std::wstring BusName(STORAGE_BUS_TYPE t) {
    switch (t) {
    case BusTypeScsi:              return L"SCSI";
    case BusTypeAtapi:             return L"ATAPI";
    case BusTypeAta:               return L"ATA";
    case BusTypeSata:              return L"SATA";
    case BusTypeNvme:              return L"NVMe";
    case BusTypeUsb:               return L"USB";
    case BusTypeRAID:              return L"RAID";
    case BusTypeVirtual:           return L"VIRTUAL";
    case BusTypeFileBackedVirtual: return L"FILE-BACKED VIRTUAL";
    case BusTypeSpaces:            return L"Storage Spaces";
    default:                       return Fmt(L"other (%d)", static_cast<int>(t));
    }
}

struct Probe {
    std::wstring path;
    std::wstring vendor;
    std::wstring product;
    std::wstring serial;
    std::wstring bus;
    unsigned long long size = 0;
    bool seekPenalty = true;
};

bool Inspect(unsigned idx, Probe& p) {
    p.path = Fmt(L"\\\\.\\PhysicalDrive%u", idx);
    HANDLE h = ::CreateFileW(p.path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    DWORD ret = 0;
    STORAGE_PROPERTY_QUERY q{};
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;

    std::vector<BYTE> buf(1024);
    if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
                          buf.data(), static_cast<DWORD>(buf.size()), &ret, nullptr)) {
        auto* d = reinterpret_cast<STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
        auto at = [&](DWORD off) { return off ? Widen(reinterpret_cast<const char*>(buf.data() + off)) : std::wstring{}; };
        p.vendor  = at(d->VendorIdOffset);
        p.product = at(d->ProductIdOffset);
        p.serial  = at(d->SerialNumberOffset);
        p.bus     = BusName(d->BusType);
    }

    STORAGE_PROPERTY_QUERY sq{};
    sq.PropertyId = StorageDeviceSeekPenaltyProperty;
    sq.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR spd{};
    if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &sq, sizeof(sq),
                          &spd, sizeof(spd), &ret, nullptr))
        p.seekPenalty = spd.IncursSeekPenalty != FALSE;

    DISK_GEOMETRY_EX geo{};
    if (::DeviceIoControl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                          &geo, sizeof(geo), &ret, nullptr))
        p.size = static_cast<unsigned long long>(geo.DiskSize.QuadPart);

    ::CloseHandle(h);
    return p.size != 0;
}

} // namespace

Findings Run() {
    Findings out;

    const DWORD type = ::GetDriveTypeW(L"C:\\");
    if (type != DRIVE_FIXED)
        Add(out, Category::Disk, L"System disk is not DRIVE_FIXED", Fmt(L"type=%lu", type), 10);

    unsigned long long total = 0;
    for (unsigned i = 0; i < 16; ++i) {
        Probe p;
        if (!Inspect(i, p)) continue;
        total += p.size;

        Add(out, Category::Disk, Fmt(L"Disk %u", i),
            Fmt(L"%ls | %ls | %.1f GB | %ls", p.vendor.c_str(), p.product.c_str(),
                static_cast<double>(p.size) / 1000000000.0, p.bus.c_str()), 0);

        if (p.bus == L"VIRTUAL" || p.bus == L"FILE-BACKED VIRTUAL")
            // Tier A: strong, but a host can pass an NVMe/SATA disk through as "VIRTUAL" bus
            // under some hypervisor configs, so keep one tier below an explicit vendor string.
            Add(out, Category::Disk, L"Virtual disk bus", p.bus, 30);

        if (p.product.find(L"VBOX") != std::wstring::npos ||
            p.product.find(L"VMware") != std::wstring::npos ||
            p.product.find(L"QEMU") != std::wstring::npos ||
            p.product.find(L"Virtual") != std::wstring::npos ||
            p.product.find(L"Xen") != std::wstring::npos ||
            p.product.find(L"Bochs") != std::wstring::npos)
            // Tier S: the vendor literally put its name in the disk model string.
            Add(out, Category::Disk, L"Virtual disk model", p.product, 45);

        // Dropped "Missing seek penalty": SSDs are the default on real hardware since ~2020,
        // so this fired on almost every physical laptop too. Kept as 0 (visible, not scored).
        if (!p.seekPenalty)
            Add(out, Category::Disk, L"Missing seek penalty", L"Common for SSD storage (not scored)", 0);
    }

    if (total == 0) {
        // Weak: this usually just means "run without admin rights", not "this is a VM".
        Add(out, Category::Disk, L"No disks detected", L"Requires administrator privileges", 5);
    } else if (total < k128GB) {
        Add(out, Category::Disk, L"Very small total capacity",
            Fmt(L"%.1f GB (< 128 GB)", static_cast<double>(total) / 1000000000.0), 5);
    } else if (total < k512GB) {
        Add(out, Category::Disk, L"Small total capacity",
            Fmt(L"%.1f GB (< 512 GB)", static_cast<double>(total) / 1000000000.0), 0);
    } else {
        Add(out, Category::Disk, L"Capacity >= 512 GB",
            Fmt(L"%.1f GB", static_cast<double>(total) / 1000000000.0), 0);
    }

    return out;
}

} // namespace vmdet::mod::disk