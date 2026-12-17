#include <windows.h>
#include <wbemidl.h>
#include <string>
#include <vector>
#include <map>

namespace vmdet::wmi {

using Row = std::map<std::wstring, std::wstring>;

namespace {

IWbemServices* g_services = nullptr;
bool           g_tried = false;
bool           g_comInitialized = false;

std::wstring VariantToStr(VARIANT& v) {
    switch (v.vt) {
    case VT_BSTR:  return v.bstrVal ? v.bstrVal : L"";
    case VT_NULL:
    case VT_EMPTY: return L"";
    case VT_UI1:   return std::to_wstring(v.bVal);
    case VT_UI2:   return std::to_wstring(v.uiVal);
    case VT_UI4:   return std::to_wstring(v.ulVal);
    case VT_UI8:   return std::to_wstring(v.ullVal);
    case VT_I1:    return std::to_wstring(v.cVal);
    case VT_I2:    return std::to_wstring(v.iVal);
    case VT_I4:    return std::to_wstring(v.lVal);
    case VT_I8:    return std::to_wstring(v.llVal);
    case VT_R4:    return std::to_wstring(v.fltVal);
    case VT_R8:    return std::to_wstring(v.dblVal);
    case VT_BOOL:  return v.boolVal ? L"true" : L"false";
    case VT_ARRAY | VT_UI2: {
        std::wstring out;
        SAFEARRAY* sa = v.parray;
        if (!sa || !sa->pvData) return out;
        const ULONG n = sa->rgsabound[0].cElements;
        auto* data = static_cast<USHORT*>(sa->pvData);
        for (ULONG i = 0; i < n; ++i) {
            if (i) out += L',';
            out += std::to_wstring(data[i]);
        }
        return out;
    }
    default: {
        VARIANT tmp{};
        ::VariantInit(&tmp);
        std::wstring out;
        if (SUCCEEDED(::VariantChangeType(&tmp, &v, 0, VT_BSTR)) && tmp.vt == VT_BSTR && tmp.bstrVal)
            out = tmp.bstrVal;
        ::VariantClear(&tmp);
        return out;
    }
    }
}

bool Connect() {
    if (g_services) return true;
    if (g_tried) return false;
    g_tried = true;

    const HRESULT hrCom = ::CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (SUCCEEDED(hrCom)) {
        g_comInitialized = true;
    } else if (hrCom != RPC_E_CHANGED_MODE) {
        return false;
    }

    const HRESULT hrSecurity = ::CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
        RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    if (FAILED(hrSecurity) && hrSecurity != RPC_E_TOO_LATE)
        return false;

    IWbemLocator* locator = nullptr;
    if (FAILED(::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_IWbemLocator, reinterpret_cast<void**>(&locator))))
        return false;

    BSTR ns = ::SysAllocString(L"ROOT\\CIMV2");
    if (!ns) {
        locator->Release();
        return false;
    }
    const HRESULT hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &g_services);
    ::SysFreeString(ns);
    locator->Release();

    if (FAILED(hr) || !g_services) {
        if (g_services) g_services->Release();
        g_services = nullptr;
        return false;
    }

    const HRESULT hrBlanket = ::CoSetProxyBlanket(
        g_services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
        RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hrBlanket)) {
        g_services->Release();
        g_services = nullptr;
        return false;
    }
    return true;
}

} // namespace

std::vector<Row> Query(const std::wstring& wql) {
    std::vector<Row> rows;
    if (!Connect()) return rows;

    BSTR lang = ::SysAllocString(L"WQL");
    BSTR query = ::SysAllocString(wql.c_str());
    IEnumWbemClassObject* en = nullptr;
    const HRESULT hr = g_services->ExecQuery(lang, query,
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    ::SysFreeString(lang);
    ::SysFreeString(query);
    if (FAILED(hr) || !en) return rows;

    IWbemClassObject* obj = nullptr;
    ULONG returned = 0;
    while (en->Next(WBEM_INFINITE, 1, &obj, &returned) == S_OK) {
        Row row;
        SAFEARRAY* names = nullptr;
        if (SUCCEEDED(obj->GetNames(nullptr, WBEM_FLAG_ALWAYS | WBEM_FLAG_NONSYSTEM_ONLY,
                                    nullptr, &names)) && names) {
            LONG lo = 0, hi = -1;
            ::SafeArrayGetLBound(names, 1, &lo);
            ::SafeArrayGetUBound(names, 1, &hi);
            for (LONG i = lo; i <= hi; ++i) {
                BSTR bn = nullptr;
                if (FAILED(::SafeArrayGetElement(names, &i, &bn))) continue;
                VARIANT v{};
                ::VariantInit(&v);
                if (SUCCEEDED(obj->Get(bn, 0, &v, nullptr, nullptr)))
                    row[bn] = VariantToStr(v);
                ::VariantClear(&v);
                ::SysFreeString(bn);
            }
            ::SafeArrayDestroy(names);
        }
        obj->Release();
        rows.push_back(std::move(row));
    }
    en->Release();
    return rows;
}

std::wstring First(const std::wstring& wql, const std::wstring& prop) {
    const auto rows = Query(wql);
    if (rows.empty()) return {};
    const auto it = rows.front().find(prop);
    return it == rows.front().end() ? std::wstring{} : it->second;
}

bool Available() { return Connect(); }

void Shutdown() {
    if (g_services) {
        g_services->Release();
        g_services = nullptr;
    }
    if (g_comInitialized) {
        ::CoUninitialize();
        g_comInitialized = false;
    }
}

} // namespace vmdet::wmi