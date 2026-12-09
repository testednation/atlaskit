#include "atlas.h"
#include <cstdarg>
#include <cstdio>
#include <cwchar>
#include <shlobj.h>

namespace ak {

std::wstring trim(const std::wstring& s) {
    size_t a = s.find_first_not_of(L" \t\r\n");
    if (a == std::wstring::npos) return L"";
    size_t b = s.find_last_not_of(L" \t\r\n");
    return s.substr(a, b - a + 1);
}

std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

bool startsWith(const std::wstring& s, const std::wstring& p) {
    return s.size() >= p.size() && s.compare(0, p.size(), p) == 0;
}

bool iStartsWith(const std::wstring& s, const std::wstring& p) {
    if (s.size() < p.size()) return false;
    return lower(s.substr(0, p.size())) == lower(p);
}

bool iEndsWith(const std::wstring& s, const std::wstring& suffix) {
    if (s.size() < suffix.size()) return false;
    return lower(s.substr(s.size() - suffix.size())) == lower(suffix);
}

std::vector<std::wstring> split(const std::wstring& s, wchar_t sep) {
    std::vector<std::wstring> out;
    std::wstring cur;
    for (wchar_t c : s) {
        if (c == sep) { out.push_back(cur); cur.clear(); }
        else cur.push_back(c);
    }
    out.push_back(cur);
    return out;
}

std::wstring format(const wchar_t* fmt, ...) {
    wchar_t buf[4096];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf(buf, 4095, fmt, ap);
    va_end(ap);
    buf[4095] = 0;
    return buf;
}

std::wstring strerr(DWORD err) {
    wchar_t* msg = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, err, 0, (LPWSTR)&msg, 0, nullptr);
    std::wstring out;
    if (n && msg) {
        out = trim(msg);
        LocalFree(msg);
    }
    return format(L"0x%08lX %s", err, out.c_str());
}

std::wstring exeDir() {
    wchar_t buf[MAX_PATH * 2];
    GetModuleFileNameW(nullptr, buf, MAX_PATH * 2);
    std::wstring p = buf;
    size_t slash = p.find_last_of(L'\\');
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

std::wstring dataDir() {
    wchar_t buf[MAX_PATH];
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, buf)))
        return std::wstring(buf) + L"\\AtlasKit";
    return exeDir() + L"\\AtlasKitData";
}

bool ensureDir(const std::wstring& path) {
    if (path.empty()) return false;
    DWORD a = GetFileAttributesW(path.c_str());
    if (a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY)) return true;
    // create the whole chain
    std::wstring cur;
    for (size_t i = 0; i < path.size(); ++i) {
        cur.push_back(path[i]);
        if (path[i] == L'\\' || i + 1 == path.size()) {
            if (cur.size() > 3) CreateDirectoryW(cur.c_str(), nullptr);
        }
    }
    a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool fileExists(const std::wstring& path) {
    DWORD a = GetFileAttributesW(path.c_str());
    return a != INVALID_FILE_ATTRIBUTES;
}

std::wstring nowStamp() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    return format(L"%04u%02u%02u-%02u%02u%02u", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute,
                  st.wSecond);
}

std::wstring newJournalPath(const std::wstring& dir, const wchar_t* prefix) {
    std::wstring stamp = nowStamp();
    std::wstring head = dir + L"\\" + prefix + stamp;
    std::wstring path = head + L".tsv";
    for (int i = 2; fileExists(path) && i < 1000; ++i)
        path = head + L"-" + std::to_wstring(i) + L".tsv";
    return path;
}

bool journalIsEmpty(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return false;
    return d.nFileSizeHigh == 0 && d.nFileSizeLow == 0;
}

bool dropEmptyJournal(const std::wstring& path) {
    if (path.empty() || !journalIsEmpty(path)) return false;
    return DeleteFileW(path.c_str()) != 0;
}

// Full path for a program name, or empty when the tool is not installed here.
std::wstring resolveTool(const std::wstring& name) {
    std::wstring exe = name;
    if (exe.find(L'.') == std::wstring::npos) exe += L".exe";
    if (exe.find(L'\\') != std::wstring::npos || exe.find(L'/') != std::wstring::npos)
        return fileExists(exe) ? exe : L"";
    // A 32-bit build sees SysWOW64 first; native tools can live only in System32.
    std::wstring native = nativeSystemDir() + L"\\" + exe;
    if (fileExists(native)) return native;
    wchar_t found[MAX_PATH * 2] = {0};
    if (SearchPathW(nullptr, exe.c_str(), nullptr, MAX_PATH * 2, found, nullptr) > 0) return found;
    std::wstring sys = L"C:\\Windows\\System32\\" + exe;
    if (fileExists(sys)) return sys;
    return L"";
}

// Real System32 path from both architectures: a 32-bit process reaches the native folder
// through the Sysnative alias, which does not exist for 64-bit processes.
std::wstring nativeSystemDir() {
    wchar_t win[MAX_PATH] = {0};
    if (!GetWindowsDirectoryW(win, MAX_PATH)) return L"C:\\Windows\\System32";
#ifdef _WIN64
    return std::wstring(win) + L"\\System32";
#else
    std::wstring alias = std::wstring(win) + L"\\Sysnative";
    if (fileExists(alias)) return alias;
    return std::wstring(win) + L"\\System32";
#endif
}

std::wstring settingsPath() { return dataDir() + L"\\settings.conf"; }

static void readSettingsFile(std::vector<std::pair<std::wstring, std::wstring>>& out) {
    HANDLE h = CreateFileW(settingsPath().c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    std::string buf((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    ReadFile(h, buf.data(), (DWORD)buf.size(), &got, nullptr);
    CloseHandle(h);
    buf.resize(got);
    if (buf.size() >= 3 && (unsigned char)buf[0] == 0xEF) buf = buf.substr(3);
    int n = MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, buf.c_str(), (int)buf.size(), &w[0], n);
    for (const auto& line : split(w, L'\n')) {
        std::wstring l = trim(line);
        if (l.empty() || l[0] == L'#') continue;
        size_t eq = l.find(L'=');
        if (eq == std::wstring::npos) continue;
        out.emplace_back(trim(l.substr(0, eq)), trim(l.substr(eq + 1)));
    }
}

std::wstring settingGet(const std::wstring& key, const std::wstring& fallback) {
    std::vector<std::pair<std::wstring, std::wstring>> kv;
    readSettingsFile(kv);
    for (const auto& p : kv)
        if (lower(p.first) == lower(key)) return p.second;
    return fallback;
}

bool settingPut(const std::wstring& key, const std::wstring& value) {
    std::vector<std::pair<std::wstring, std::wstring>> kv;
    readSettingsFile(kv);
    bool replaced = false;
    for (auto& p : kv) {
        if (p.first == key) { p.second = value; replaced = true; }
    }
    if (!replaced) kv.emplace_back(key, value);

    std::wstring text = L"# AtlasKit settings\n";
    for (const auto& p : kv) text += p.first + L"=" + p.second + L"\n";
    int n = WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), nullptr, 0, nullptr, nullptr);
    std::string utf8((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.c_str(), (int)text.size(), &utf8[0], n, nullptr, nullptr);

    ensureDir(dataDir());
    HANDLE h = CreateFileW(settingsPath().c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    WriteFile(h, utf8.data(), (DWORD)utf8.size(), &wrote, nullptr);
    CloseHandle(h);
    return true;
}

} // namespace ak


