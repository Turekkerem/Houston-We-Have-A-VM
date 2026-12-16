#include <windows.h>
#include <string>
#include <vector>
#include <optional>

namespace vmdet::reg {

namespace {
constexpr REGSAM kRead = KEY_READ | KEY_WOW64_64KEY;

HKEY OpenKey(HKEY root, const std::wstring& sub) {
    HKEY k = nullptr;
    if (::RegOpenKeyExW(root, sub.c_str(), 0, kRead, &k) != ERROR_SUCCESS) return nullptr;
    return k;
}
} // namespace

bool Exists(HKEY root, const std::wstring& sub) {
    HKEY k = OpenKey(root, sub);
    if (!k) return false;
    ::RegCloseKey(k);
    return true;
}

std::optional<std::wstring> ReadString(HKEY root, const std::wstring& sub, const std::wstring& value) {
    HKEY k = OpenKey(root, sub);
    if (!k) return std::nullopt;

    DWORD type = 0, size = 0;
    LSTATUS st = ::RegQueryValueExW(k, value.c_str(), nullptr, &type, nullptr, &size);
    if (st != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        ::RegCloseKey(k);
        return std::nullopt;
    }

    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    st = ::RegQueryValueExW(k, value.c_str(), nullptr, &type,
                            reinterpret_cast<LPBYTE>(buf.data()), &size);
    ::RegCloseKey(k);
    if (st != ERROR_SUCCESS) return std::nullopt;

    buf.resize(std::wcslen(buf.c_str()));
    return buf;
}

std::vector<std::wstring> SubKeys(HKEY root, const std::wstring& sub) {
    std::vector<std::wstring> out;
    HKEY k = OpenKey(root, sub);
    if (!k) return out;

    wchar_t name[512];
    for (DWORD i = 0;; ++i) {
        DWORD len = 512;
        if (::RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
        out.emplace_back(name, len);
    }
    ::RegCloseKey(k);
    return out;
}

} // namespace vmdet::reg