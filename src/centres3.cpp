// See centres3.h. Clean-room documented Windows behaviour only.
#include "centres3.h"
#include "centres2.h"
#include "adv_features.h"
#include "deferred.h"
#include "runner.h"
#include <algorithm>
#include <map>
#include <set>
#include <cstdio>
#include <shlobj.h>
#include <shellapi.h>
#include <winevt.h>

namespace ak {
namespace {

// ---------- shared helpers ----------
bool splitRoot3(const std::wstring& full, HKEY& root, std::wstring& sub) {
    size_t bs = full.find(L'\\');
    std::wstring rn = lower(bs == std::wstring::npos ? full : full.substr(0, bs));
    sub = bs == std::wstring::npos ? L"" : full.substr(bs + 1);
    if (rn == L"hklm") root = HKEY_LOCAL_MACHINE;
    else if (rn == L"hkcu") root = HKEY_CURRENT_USER;
    else if (rn == L"hkcr") root = HKEY_CLASSES_ROOT;
    else if (rn == L"hku") root = HKEY_USERS;
    else return false;
    return true;
}
struct RV { std::wstring name; DWORD type = 0; std::vector<BYTE> data; };
std::vector<RV> regVals(const std::wstring& full) {
    std::vector<RV> out; HKEY root = nullptr; std::wstring sub;
    if (!splitRoot3(full, root, sub)) return out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[1024]; DWORD nlen = 1024, type = 0, dlen = 0;
        if (RegEnumValueW(k, i, name, &nlen, nullptr, &type, nullptr, &dlen) != ERROR_SUCCESS)
            break;
        RV v; v.name = name; v.type = type; v.data.assign(dlen ? dlen : 1, 0);
        DWORD got = dlen;
        RegQueryValueExW(k, name, nullptr, &type, v.data.data(), &got);
        v.data.resize(got); out.push_back(v);
        if (cancelRequested()) break;
    }
    RegCloseKey(k); return out;
}
std::vector<std::wstring> regKeys(const std::wstring& full) {
    std::vector<std::wstring> out; HKEY root = nullptr; std::wstring sub;
    if (!splitRoot3(full, root, sub)) return out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) != ERROR_SUCCESS)
        return out;
    for (DWORD i = 0;; ++i) {
        wchar_t name[512]; DWORD len = 512;
        if (RegEnumKeyExW(k, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
            break;
        out.push_back(name);
        if (cancelRequested()) break;
    }
    RegCloseKey(k); return out;
}
std::wstring rvStr(const RV& v) {
    if (v.type == REG_DWORD && v.data.size() >= 4) {
        DWORD d = 0; memcpy(&d, v.data.data(), 4); return std::to_wstring(d);
    }
    if (v.type != REG_SZ && v.type != REG_EXPAND_SZ && v.type != REG_MULTI_SZ) return L"";
    std::wstring s((const wchar_t*)v.data.data(), v.data.size() / sizeof(wchar_t));
    for (auto& c : s) if (c == L'\0') c = L';';
    while (!s.empty() && s.back() == L';') s.pop_back();
    return s;
}
std::wstring exeFromCmd(const std::wstring& cmd) {
    std::wstring c = trim(expandEnv(cmd));
    if (c.empty()) return L"";
    if (c[0] == L'"') {
        size_t q = c.find(L'"', 1);
        return q == std::wstring::npos ? c.substr(1) : c.substr(1, q - 1);
    }
    std::wstring lc = lower(c);
    for (const wchar_t* ext : {L".exe", L".dll", L".sys", L".bat", L".cmd", L".vbs", L".js"}) {
        size_t e = lc.find(ext);
        if (e != std::wstring::npos) return c.substr(0, e + wcslen(ext));
    }
    size_t sp = c.find(L' ');
    return sp == std::wstring::npos ? c : c.substr(0, sp);
}
std::wstring fileVersionInfo(const std::wstring& path, const wchar_t* field) {
    DWORD handle = 0; DWORD sz = GetFileVersionInfoSizeW(path.c_str(), &handle);
    if (!sz) return L"";
    std::vector<BYTE> buf(sz);
    if (!GetFileVersionInfoW(path.c_str(), 0, sz, buf.data())) return L"";
    struct LangCp { WORD lang, cp; }* trans = nullptr; UINT tlen = 0;
    if (!VerQueryValueW(buf.data(), L"\\VarFileInfo\\Translation", (void**)&trans, &tlen) || !tlen)
        return L"";
    std::wstring q = format(L"\\StringFileInfo\\%04x%04x\\%s", trans[0].lang, trans[0].cp, field);
    wchar_t* val = nullptr; UINT vlen = 0;
    if (!VerQueryValueW(buf.data(), q.c_str(), (void**)&val, &vlen) || !val) return L"";
    return trim(val);
}
// Authenticode signer via WinVerifyTrust (dynamic: no extra link lib) +
// certificate subject through crypt32, also dynamic. Best-effort: returns
// "signed", "unsigned", or "unknown" plus subject when readable.
std::wstring fileSigner(const std::wstring& path) {
    if (path.empty() || !fileExists(path)) return L"missing file";
    HMODULE wt = LoadLibraryW(L"wintrust.dll");
    if (!wt) return L"unknown";
    struct Guid { DWORD d1; WORD d2, d3; BYTE d4[8]; };
    Guid action = {0x00AAC56B, 0xCD44, 0x11d0, {0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};
    struct FileInfo { DWORD cb; const wchar_t* path; HANDLE file; GUID* subject; };
    struct TrustData {
        DWORD cb; void* policy; void* sip; DWORD uiChoice, revocation, unionChoice;
        FileInfo* file; DWORD stateAction; HANDLE stateData; wchar_t* url;
        DWORD provFlags, uiContext; void* sigSettings;
    };
    FileInfo fi{}; fi.cb = sizeof(fi); fi.path = path.c_str();
    TrustData td{}; td.cb = sizeof(td); td.uiChoice = 2 /*WTD_UI_NONE*/;
    td.revocation = 0; td.unionChoice = 1 /*WTD_CHOICE_FILE*/; td.file = &fi;
    td.stateAction = 1 /*WTD_STATEACTION_VERIFY*/;
    typedef LONG (WINAPI* WVT)(HWND, Guid*, TrustData*);
    auto fn = (WVT)GetProcAddress(wt, "WinVerifyTrust");
    std::wstring out = L"unknown";
    if (fn) {
        LONG rc = fn(nullptr, &action, &td);
        out = (rc == 0) ? L"signed" : L"unsigned/untrusted";
        td.stateAction = 2 /*WTD_STATEACTION_CLOSE*/;
        fn(nullptr, &action, &td);
    }
    FreeLibrary(wt);
    std::wstring pub = fileVersionInfo(path, L"CompanyName");
    if (!pub.empty()) out += L" - " + pub;
    return out;
}
std::wstring flagsFor(const std::wstring& cmd) {
    std::wstring exe = exeFromCmd(cmd);
    if (exe.empty()) return L"";
    if (!fileExists(exe)) return L"MISSING FILE";
    return fileSigner(exe);
}
bool writeText3(const std::wstring& path, const std::wstring& text) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) ensureDir(path.substr(0, slash));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0,
                                nullptr, nullptr);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), &s[0], n,
                                   nullptr, nullptr);
    DWORD wrote = 0; WriteFile(h, s.data(), (DWORD)s.size(), &wrote, nullptr);
    FlushFileBuffers(h); CloseHandle(h);
    return wrote == s.size();
}
std::wstring readText3(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return L"";
    LARGE_INTEGER li{}; GetFileSizeEx(h, &li);
    if (li.QuadPart > 64 * 1024 * 1024) { CloseHandle(h); return L""; }
    std::string raw((size_t)li.QuadPart, '\0'); DWORD got = 0;
    ReadFile(h, raw.empty() ? nullptr : &raw[0], (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h); raw.resize(got);
    if (raw.size() >= 2 && (BYTE)raw[0] == 0xFF && (BYTE)raw[1] == 0xFE)
        return std::wstring((const wchar_t*)(raw.data() + 2), (raw.size() - 2) / 2);
    int n = MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, raw.data(), (int)raw.size(), &out[0], n);
    return out;
}
std::wstring htmlEsc(std::wstring s) {
    std::wstring o;
    for (wchar_t c : s) {
        if (c == L'&') o += L"&amp;";
        else if (c == L'<') o += L"&lt;";
        else if (c == L'>') o += L"&gt;";
        else if (c == L'"') o += L"&quot;";
        else o += c;
    }
    return o;
}
std::wstring csvEsc(const std::wstring& s) {
    if (s.find_first_of(L",\"\n") == std::wstring::npos) return s;
    std::wstring o = L"\"";
    for (wchar_t c : s) { if (c == L'"') o += L"\"\""; else o += c; }
    return o + L"\"";
}
// SHA-256 (small self-contained implementation; snapshot manifest + bundle).
struct Sha256 {
    DWORD h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    unsigned long long len = 0; BYTE buf[64]; size_t buflen = 0;
    static DWORD rr(DWORD x, int n) { return (x >> n) | (x << (32 - n)); }
    void block(const BYTE* p) {
        static const DWORD K[64] = {
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        DWORD w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (p[i*4] << 24) | (p[i*4+1] << 16) | (p[i*4+2] << 8) | p[i*4+3];
        for (int i = 16; i < 64; ++i) {
            DWORD s0 = rr(w[i-15],7) ^ rr(w[i-15],18) ^ (w[i-15] >> 3);
            DWORD s1 = rr(w[i-2],17) ^ rr(w[i-2],19) ^ (w[i-2] >> 10);
            w[i] = w[i-16] + s0 + w[i-7] + s1;
        }
        DWORD a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for (int i = 0; i < 64; ++i) {
            DWORD S1 = rr(e,6) ^ rr(e,11) ^ rr(e,25);
            DWORD ch = (e & f) ^ (~e & g);
            DWORD t1 = hh + S1 + ch + K[i] + w[i];
            DWORD S0 = rr(a,2) ^ rr(a,13) ^ rr(a,22);
            DWORD mj = (a & b) ^ (a & c) ^ (b & c);
            DWORD t2 = S0 + mj;
            hh=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    void update(const BYTE* p, size_t n) {
        len += n;
        while (n) {
            size_t take = (std::min)(n, 64 - buflen);
            memcpy(buf + buflen, p, take); buflen += take; p += take; n -= take;
            if (buflen == 64) { block(buf); buflen = 0; }
        }
    }
    std::wstring finish() {
        unsigned long long bits = len * 8;
        BYTE pad = 0x80; update(&pad, 1); len -= 1;
        BYTE zero = 0;
        while (buflen != 56) { size_t before = buflen; update(&zero, 1); len -= 1; if (buflen == before) break; }
        BYTE lb[8];
        for (int i = 0; i < 8; ++i) lb[i] = (BYTE)(bits >> (56 - 8 * i));
        // feed length without touching len accounting
        for (int i = 0; i < 8; ++i) {
            buf[buflen++] = lb[i];
            if (buflen == 64) { block(buf); buflen = 0; }
        }
        std::wstring out;
        for (int i = 0; i < 8; ++i) out += format(L"%08x", h[i]);
        return out;
    }
};
std::wstring sha256File(const std::wstring& path) {
    HANDLE fh = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (fh == INVALID_HANDLE_VALUE) return L"";
    Sha256 s; BYTE chunk[65536]; DWORD got = 0;
    while (ReadFile(fh, chunk, sizeof(chunk), &got, nullptr) && got) s.update(chunk, got);
    CloseHandle(fh);
    return s.finish();
}
std::wstring sha256Text(const std::wstring& text) {
    int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0,
                                nullptr, nullptr);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), &s[0], n,
                                   nullptr, nullptr);
    Sha256 h; h.update((const BYTE*)s.data(), s.size());
    return h.finish();
}
// Stored (uncompressed) zip writer/reader: enough for our own bundles,
// readable by every unzip tool. CRC-32 included.
DWORD crc32Of(const BYTE* p, size_t n) {
    static DWORD table[256]; static bool init = false;
    if (!init) {
        for (DWORD i = 0; i < 256; ++i) {
            DWORD c = i;
            for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320 ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = true;
    }
    DWORD c = 0xFFFFFFFF;
    for (size_t i = 0; i < n; ++i) c = table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFF;
}
struct ZipEntry { std::wstring name; std::vector<BYTE> data; };
bool writeStoredZip(const std::wstring& path, const std::vector<ZipEntry>& entries) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) ensureDir(path.substr(0, slash));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    auto put = [&](const void* p, size_t n) {
        DWORD w = 0; WriteFile(h, p, (DWORD)n, &w, nullptr); return w == n;
    };
    auto put16 = [&](WORD v) { return put(&v, 2); };
    auto put32 = [&](DWORD v) { return put(&v, 4); };
    struct Central { std::string name; DWORD crc, size, offset; };
    std::vector<Central> centrals;
    DWORD offset = 0;
    for (const auto& e : entries) {
        int nn = WideCharToMultiByte(CP_UTF8, 0, e.name.data(), (int)e.name.size(),
                                     nullptr, 0, nullptr, nullptr);
        std::string name(nn > 0 ? nn : 0, '\0');
        if (nn > 0) WideCharToMultiByte(CP_UTF8, 0, e.name.data(), (int)e.name.size(),
                                        &name[0], nn, nullptr, nullptr);
        DWORD crc = crc32Of(e.data.data(), e.data.size());
        DWORD size = (DWORD)e.data.size();
        put32(0x04034b50); put16(20); put16(0x0800); put16(0); put16(0); put16(0);
        put32(crc); put32(size); put32(size);
        put16((WORD)name.size()); put16(0);
        put(name.data(), name.size());
        if (size) put(e.data.data(), size);
        centrals.push_back({name, crc, size, offset});
        offset += 30 + (DWORD)name.size() + size;
    }
    DWORD cdStart = offset;
    for (const auto& c : centrals) {
        put32(0x02014b50); put16(20); put16(20); put16(0x0800); put16(0);
        put16(0); put16(0); put32(c.crc); put32(c.size); put32(c.size);
        put16((WORD)c.name.size()); put16(0); put16(0); put16(0); put16(0);
        put32(0); put32(c.offset);
        put(c.name.data(), c.name.size());
        offset += 46 + (DWORD)c.name.size();
    }
    put32(0x06054b50); put16(0); put16(0);
    put16((WORD)centrals.size()); put16((WORD)centrals.size());
    put32(offset - cdStart); put32(cdStart); put16(0);
    FlushFileBuffers(h); CloseHandle(h);
    return true;
}
bool readStoredZip(const std::wstring& path, std::vector<ZipEntry>& out, std::wstring& why) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) { why = L"cannot open bundle"; return false; }
    LARGE_INTEGER li{}; GetFileSizeEx(h, &li);
    if (li.QuadPart > 256 * 1024 * 1024) { CloseHandle(h); why = L"bundle too large"; return false; }
    std::vector<BYTE> raw((size_t)li.QuadPart);
    DWORD got = 0;
    ReadFile(h, raw.empty() ? nullptr : raw.data(), (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h); raw.resize(got);
    auto u16 = [&](size_t o) { return (WORD)(raw[o] | (raw[o+1] << 8)); };
    auto u32 = [&](size_t o) {
        return (DWORD)raw[o] | ((DWORD)raw[o+1] << 8) | ((DWORD)raw[o+2] << 16) |
               ((DWORD)raw[o+3] << 24);
    };
    size_t o = 0;
    while (o + 30 <= raw.size() && u32(o) == 0x04034b50) {
        WORD method = u16(o + 8);
        DWORD size = u32(o + 18);
        WORD nlen = u16(o + 26), elen = u16(o + 28);
        if (o + 30 + nlen + elen + size > raw.size()) { why = L"truncated bundle"; return false; }
        std::string name((const char*)raw.data() + o + 30, nlen);
        int wn = MultiByteToWideChar(CP_UTF8, 0, name.data(), (int)name.size(), nullptr, 0);
        std::wstring wname(wn > 0 ? wn : 0, L'\0');
        if (wn > 0) MultiByteToWideChar(CP_UTF8, 0, name.data(), (int)name.size(), &wname[0], wn);
        if (method != 0) {
            why = L"bundle entry '" + wname + L"' is compressed; AtlasKit bundles are stored "
                  L"(re-export from AtlasKit or import the .conf directly)";
            return false;
        }
        ZipEntry e; e.name = wname;
        e.data.assign(raw.begin() + o + 30 + nlen + elen,
                      raw.begin() + o + 30 + nlen + elen + size);
        out.push_back(e);
        o += 30 + nlen + elen + size;
    }
    if (out.empty()) { why = L"no stored entries found (not an AtlasKit bundle?)"; return false; }
    return true;
}
std::vector<BYTE> utf8Bytes(const std::wstring& text) {
    int n = WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), nullptr, 0,
                                nullptr, nullptr);
    std::string s(n > 0 ? n : 0, '\0');
    if (n > 0) WideCharToMultiByte(CP_UTF8, 0, text.data(), (int)text.size(), &s[0], n,
                                   nullptr, nullptr);
    return std::vector<BYTE>(s.begin(), s.end());
}
std::wstring fromUtf8(const std::vector<BYTE>& data) {
    int n = MultiByteToWideChar(CP_UTF8, 0, (const char*)data.data(), (int)data.size(),
                                nullptr, 0);
    std::wstring out(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, (const char*)data.data(), (int)data.size(),
                                   &out[0], n);
    return out;
}
std::wstring winDir3() {
    wchar_t buf[MAX_PATH] = {0};
    GetWindowsDirectoryW(buf, MAX_PATH);
    return buf[0] ? buf : L"C:\\Windows";
}
std::wstring fileTimeStr(const FILETIME& ft) {
    SYSTEMTIME st{}; FILETIME local{};
    if (!FileTimeToLocalFileTime(&ft, &local) || !FileTimeToSystemTime(&local, &st))
        return L"";
    return format(L"%04u-%02u-%02u %02u:%02u", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute);
}
ULONGLONG fileSizeOf(const std::wstring& path, FILETIME* ftOut = nullptr) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &d)) return 0;
    if (ftOut) *ftOut = d.ftLastWriteTime;
    return ((ULONGLONG)d.nFileSizeHigh << 32) | d.nFileSizeLow;
}
} // namespace

// ---- 3. Autoruns centre (live) ----------------------------------------------
namespace {
CentreRow arow(const std::wstring& cat, const std::wstring& loc, const std::wstring& name,
               const std::wstring& state, const std::wstring& cmd, bool actionable = true) {
    CentreRow r;
    r.id = cat + L"|" + loc + L"|" + name;
    r.c1 = cat; r.c2 = name; r.c3 = state; r.c4 = cmd;
    r.detail = loc + L"  ::  " + cmd;
    r.actionable = actionable;
    return r;
}
bool wantCat(const std::wstring& want, const wchar_t* cat) {
    return want.empty() || lower(want) == L"all" || lower(want) == lower(cat);
}
void scanRunKeys(std::vector<CentreRow>& rows) {
    const wchar_t* roots[] = {L"HKLM", L"HKCU"};
    const wchar_t* subs[] = {
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        L"\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
        L"\\Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
        L"\\Software\\Microsoft\\Windows\\CurrentVersion\\RunServicesOnce",
    };
    for (auto root : roots) for (auto sub : subs) {
        std::wstring key = std::wstring(root) + sub;
        for (const auto& v : regVals(key)) {
            std::wstring cmd = rvStr(v);
            rows.push_back(arow(L"logon", key, v.name, flagsFor(cmd), cmd));
        }
        for (const auto& v : regVals(key + L"\\AutorunsDisabled")) {
            std::wstring cmd = rvStr(v);
            rows.push_back(arow(L"logon", key + L"\\AutorunsDisabled", v.name,
                                L"disabled", cmd));
        }
    }
    // Startup folders (user + common), incl. AtlasKitDisabled holding folder.
    wchar_t buf[MAX_PATH] = {0};
    std::vector<std::wstring> folders;
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_STARTUP, nullptr, 0, buf))) folders.push_back(buf);
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_STARTUP, nullptr, 0, buf))) folders.push_back(buf);
    for (const auto& folder : folders) {
        for (int pass = 0; pass < 2; ++pass) {
            std::wstring dir = pass ? folder + L"\\AtlasKitDisabled" : folder;
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
            if (h == INVALID_HANDLE_VALUE) continue;
            do {
                std::wstring name = fd.cFileName;
                if (name == L"." || name == L".." || name == L"desktop.ini") continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                std::wstring full = dir + L"\\" + name;
                rows.push_back(arow(L"logon", dir, name,
                                    pass ? L"disabled" : flagsFor(full), full));
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    // Winlogon shell/userinit + AppInit_DLLs.
    const std::wstring winlogon = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
    for (const wchar_t* val : {L"Shell", L"Userinit", L"Taskman", L"AppSetup"}) {
        bool present = false;
        std::wstring data = regReadString(winlogon, val, present);
        if (present && !trim(data).empty())
            rows.push_back(arow(L"logon", winlogon, val, flagsFor(data), data));
        std::wstring dis = regReadString(winlogon, std::wstring(L"AtlasKitDisabled_") + val, present);
        if (present && !trim(dis).empty())
            rows.push_back(arow(L"logon", winlogon, std::wstring(L"AtlasKitDisabled_") + val,
                                L"disabled", dis));
    }
    const std::wstring appinit = L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows";
    for (const wchar_t* val : {L"AppInit_DLLs", L"AtlasKitDisabled_AppInit_DLLs"}) {
        bool present = false;
        std::wstring data = regReadString(appinit, val, present);
        if (present && !trim(data).empty())
            rows.push_back(arow(L"logon", appinit, val,
                                std::wstring(val).find(L"Disabled") != std::wstring::npos
                                    ? L"disabled" : flagsFor(data), data));
    }
    // Active Setup installed components.
    const std::wstring active = L"HKLM\\SOFTWARE\\Microsoft\\Active Setup\\Installed Components";
    for (const auto& sub : regKeys(active)) {
        std::wstring key = active + L"\\" + sub;
        bool present = false;
        std::wstring stub = regReadString(key, L"StubPath", present);
        if (!present || trim(stub).empty()) continue;
        std::wstring installed = regReadString(key, L"IsInstalled", present);
        std::wstring label = regReadString(key, L"", present);
        rows.push_back(arow(L"logon", key, sub,
                            installed == L"0" ? L"disabled" : flagsFor(stub),
                            (label.empty() ? L"" : label + L" :: ") + stub));
    }
}
struct SvcInfo {
    std::wstring name, display, image, start, state;
    DWORD type = 0;
};
std::vector<SvcInfo> enumServices(DWORD svcType) {
    std::vector<SvcInfo> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return out;
    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, svcType, SERVICE_STATE_ALL,
                          nullptr, 0, &need, &count, &resume, nullptr);
    std::vector<BYTE> buf(need ? need : 65536);
    resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, svcType, SERVICE_STATE_ALL,
                              buf.data(), (DWORD)buf.size(), &need, &count, &resume, nullptr)) {
        auto* entries = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
        for (DWORD i = 0; i < count; ++i) {
            SvcInfo s;
            s.name = entries[i].lpServiceName ? entries[i].lpServiceName : L"";
            s.display = entries[i].lpDisplayName ? entries[i].lpDisplayName : L"";
            s.type = entries[i].ServiceStatusProcess.dwServiceType;
            DWORD st = entries[i].ServiceStatusProcess.dwCurrentState;
            s.state = st == SERVICE_RUNNING ? L"running" :
                      st == SERVICE_STOPPED ? L"stopped" : L"changing";
            SC_HANDLE svc = OpenServiceW(scm, s.name.c_str(), SERVICE_QUERY_CONFIG);
            if (svc) {
                DWORD n2 = 0;
                QueryServiceConfigW(svc, nullptr, 0, &n2);
                std::vector<BYTE> cfg(n2 ? n2 : 4096);
                if (QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW*)cfg.data(),
                                        (DWORD)cfg.size(), &n2)) {
                    auto* c = (QUERY_SERVICE_CONFIGW*)cfg.data();
                    s.image = c->lpBinaryPathName ? c->lpBinaryPathName : L"";
                    switch (c->dwStartType) {
                    case SERVICE_BOOT_START: s.start = L"boot"; break;
                    case SERVICE_SYSTEM_START: s.start = L"system"; break;
                    case SERVICE_AUTO_START: s.start = L"auto"; break;
                    case SERVICE_DEMAND_START: s.start = L"manual"; break;
                    case SERVICE_DISABLED: s.start = L"disabled"; break;
                    default: s.start = L"unknown"; break;
                    }
                }
                CloseServiceHandle(svc);
            }
            out.push_back(s);
            if (cancelRequested()) break;
        }
    }
    CloseServiceHandle(scm);
    return out;
}
std::wstring driverImageFull(const std::wstring& image) {
    std::wstring p = trim(expandEnv(image));
    if (iStartsWith(p, L"\\SystemRoot\\")) p = winDir3() + p.substr(11);
    else if (iStartsWith(p, L"System32\\")) p = winDir3() + L"\\" + p;
    else if (iStartsWith(p, L"\\??\\")) p = p.substr(4);
    return p;
}
} // namespace

std::vector<CentreRow> scanAutorunsLive(const std::wstring& category, const LogFn& log) {
    std::vector<CentreRow> rows;
    if (wantCat(category, L"logon")) scanRunKeys(rows);
    if (wantCat(category, L"tasks")) {
        for (auto& r : scanTasksCentre(log)) {
            CentreRow n = arow(L"tasks", r.id, r.c1.empty() ? r.id : r.c1, r.c2, r.c4);
            n.detail = r.detail;
            rows.push_back(n);
        }
    }
    if (wantCat(category, L"services")) {
        for (const auto& s : enumServices(SERVICE_WIN32)) {
            if (s.start != L"auto" && s.start != L"boot" && s.start != L"system") continue;
            rows.push_back(arow(L"services", L"service", s.name,
                                s.start + L"/" + s.state + L" " + flagsFor(s.image),
                                s.display + L" :: " + s.image));
        }
    }
    if (wantCat(category, L"drivers")) {
        for (const auto& s : enumServices(SERVICE_DRIVER)) {
            rows.push_back(arow(L"drivers", L"driver", s.name,
                                s.start + L"/" + s.state + L" " +
                                    flagsFor(driverImageFull(s.image)),
                                s.display + L" :: " + driverImageFull(s.image)));
        }
    }
    if (wantCat(category, L"ifeo")) {
        const std::wstring base =
            L"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
        for (const auto& sub : regKeys(base)) {
            std::wstring key = base + L"\\" + sub;
            bool present = false;
            std::wstring dbg = regReadString(key, L"Debugger", present);
            if (present && !trim(dbg).empty())
                rows.push_back(arow(L"ifeo", key, sub, flagsFor(dbg), L"Debugger=" + dbg));
            std::wstring dis = regReadString(key, L"AtlasKitDisabledDebugger", present);
            if (present && !trim(dis).empty())
                rows.push_back(arow(L"ifeo", key, sub, L"disabled",
                                    L"AtlasKitDisabledDebugger=" + dis));
        }
    }
    if (wantCat(category, L"wmi")) {
        // WMI permanent event consumers live in the ROOT\subscription namespace;
        // listing them needs WMI queries. Report the registry-visible traces and
        // say plainly that disable is report-only here (use wbemtest/WMI).
        const std::wstring base = L"HKLM\\SOFTWARE\\Microsoft\\Wbem\\CIMOM";
        bool present = false;
        std::wstring data = regReadString(base, L"Autorecover MOFs", present);
        CentreRow r = arow(L"wmi", L"ROOT\\subscription", L"permanent event consumers",
                           L"report-only",
                           L"Query ROOT\\subscription __EventConsumer / __FilterToConsumerBinding "
                           L"in wbemtest; AtlasKit does not delete WMI bindings", false);
        if (present && !trim(data).empty()) r.detail += L" :: Autorecover MOFs=" + data;
        rows.push_back(r);
    }
    if (wantCat(category, L"browser")) {
        const wchar_t* keys[] = {
            L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
            L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects",
            L"HKLM\\SOFTWARE\\Microsoft\\Internet Explorer\\Extensions",
            L"HKCU\\Software\\Microsoft\\Internet Explorer\\Extensions",
        };
        for (auto key : keys) {
            for (const auto& sub : regKeys(key)) {
                std::wstring full = std::wstring(key) + L"\\" + sub;
                bool present = false;
                std::wstring label = regReadString(full, L"", present);
                if (label.empty()) label = regReadString(full, L"ButtonText", present);
                rows.push_back(arow(L"browser", full, sub, L"report-only",
                                    label.empty() ? sub : label, false));
            }
        }
        if (rows.empty() || lower(category) == L"browser") {
            bool any = false;
            for (const auto& r : rows) if (r.c1 == L"browser") any = true;
            if (!any)
                rows.push_back(arow(L"browser", L"Browser Helper Objects", L"(none found)",
                                    L"report-only", L"No BHO/IE extension entries registered",
                                    false));
        }
    }
    log.info(format(L"autoruns: %d entries (category=%s)", (int)rows.size(),
                    category.empty() ? L"all" : category.c_str()));
    return rows;
}

namespace {
bool splitAutorunId(const std::wstring& id, std::wstring& cat, std::wstring& loc,
                    std::wstring& name) {
    size_t a = id.find(L'|');
    size_t b = a == std::wstring::npos ? a : id.find(L'|', a + 1);
    if (a == std::wstring::npos || b == std::wstring::npos) return false;
    cat = id.substr(0, a); loc = id.substr(a + 1, b - a - 1); name = id.substr(b + 1);
    return true;
}
bool regMoveValue(const std::wstring& key, const std::wstring& from,
                  const std::wstring& to, Journal* j, std::wstring& status) {
    bool present = false;
    std::wstring data = regReadString(key, from, present);
    if (!present) { status = L"value not found: " + key + L"\\" + from; return false; }
    std::wstring st;
    if (!regWrite(key, to, L"sz", data, j, st)) { status = st; return false; }
    if (!regWrite(key, from, L"delete", L"", j, st)) { status = st; return false; }
    status = key + L"\\" + from + L" -> " + to;
    return true;
}
} // namespace

int setAutorunsLive(const std::vector<std::wstring>& ids, bool enable, bool dryRun,
                    Journal* j, const LogFn& log) {
    int ok = 0, failed = 0;
    for (const auto& id : ids) {
        std::wstring cat, loc, name;
        if (!splitAutorunId(id, cat, loc, name)) {
            // Bare name: treat as a Run-key entry via the older helper.
            std::wstring st;
            bool good = enable ? restoreAutorun(id, dryRun, L"", st)
                               : disableAutorun(id, dryRun, L"", j, st);
            log.info(L"autoruns: " + st);
            good ? ++ok : ++failed;
            continue;
        }
        runLogStepStart(L"autoruns." + cat, (enable ? L"Enable " : L"Disable ") + name, loc);
        ULONGLONG t0 = GetTickCount64();
        std::wstring status; bool good = false;
        if (dryRun) {
            status = format(L"would %s %s entry '%s' at %s%s",
                            enable ? L"enable" : L"disable", cat.c_str(), name.c_str(),
                            loc.c_str(),
                            (cat == L"drivers" || cat == L"services")
                                ? L" (reboot-deferred staging, never live)" : L"");
            good = true;
        } else if (cat == L"drivers" || cat == L"services") {
            // Filter/driver/service start changes are staged for reboot only.
            Action a;
            a.id = L"autoruns." + cat + L"." + name;
            a.title = (enable ? L"Enable " : L"Disable ") + name;
            a.kind = K_SVC; a.svcName = name;
            a.svcStart = enable ? (cat == L"drivers" ? L"manual" : L"auto") : L"disabled";
            a.tier = TIER_AMBER; a.boot = BOOT_RISKY;
            Journal scratch;
            good = stageDeferred(a, j ? *j : scratch,
                                 j ? j->path() : L"", status);
        } else if (cat == L"tasks") {
            std::vector<std::wstring> one = {loc};
            good = setTasksState(one, enable ? L"enable" : L"disable", false, j, log) == 0;
            status = L"task " + loc + (enable ? L" enabled" : L" disabled");
        } else if (cat == L"ifeo") {
            good = enable ? regMoveValue(loc, L"AtlasKitDisabledDebugger", L"Debugger", j, status)
                          : regMoveValue(loc, L"Debugger", L"AtlasKitDisabledDebugger", j, status);
        } else if (cat == L"logon" && loc.find(L"Active Setup") != std::wstring::npos) {
            std::wstring st;
            good = regWrite(loc, L"IsInstalled", L"dword", enable ? L"1" : L"0", j, st);
            status = good ? L"Active Setup IsInstalled=" + std::wstring(enable ? L"1" : L"0")
                          : st;
        } else if (cat == L"logon" &&
                   (loc.find(L"Winlogon") != std::wstring::npos ||
                    loc.find(L"CurrentVersion\\Windows") != std::wstring::npos)) {
            std::wstring base = name;
            const std::wstring prefix = L"AtlasKitDisabled_";
            if (iStartsWith(base, prefix)) base = base.substr(prefix.size());
            if (enable) {
                good = regMoveValue(loc, prefix + base, base, j, status);
            } else {
                std::wstring fallback = base == L"Shell" ? L"explorer.exe" :
                                        base == L"Userinit" ? L"C:\\Windows\\system32\\userinit.exe," : L"";
                good = regMoveValue(loc, base, prefix + base, j, status);
                if (good && !fallback.empty()) {
                    std::wstring st;
                    regWrite(loc, base, L"sz", fallback, j, st);
                    status += L"; restored default " + fallback;
                }
            }
        } else if (cat == L"logon" && loc.find(L"\\Run") != std::wstring::npos) {
            // Run/RunOnce value <-> AutorunsDisabled subkey.
            bool inDisabled = loc.find(L"AutorunsDisabled") != std::wstring::npos;
            std::wstring parent = inDisabled
                ? loc.substr(0, loc.size() - std::wstring(L"\\AutorunsDisabled").size()) : loc;
            if (enable) {
                bool present = false;
                std::wstring data = regReadString(parent + L"\\AutorunsDisabled", name, present);
                if (!present) { status = L"disabled entry not found: " + name; }
                else {
                    std::wstring st;
                    good = regWrite(parent, name, L"sz", data, j, st) &&
                           regWrite(parent + L"\\AutorunsDisabled", name, L"delete", L"", j, st);
                    status = good ? L"restored Run entry " + name : st;
                }
            } else {
                bool present = false;
                std::wstring data = regReadString(parent, name, present);
                if (!present) { status = L"Run entry not found: " + name; }
                else {
                    std::wstring st;
                    good = regWrite(parent + L"\\AutorunsDisabled", name, L"sz", data, j, st) &&
                           regWrite(parent, name, L"delete", L"", j, st);
                    status = good ? L"disabled Run entry " + name +
                                        L" (moved to AutorunsDisabled)" : st;
                }
            }
        } else if (cat == L"logon") {
            // Startup folder file <-> AtlasKitDisabled subfolder.
            bool inDisabled = loc.find(L"AtlasKitDisabled") != std::wstring::npos;
            std::wstring src = loc + L"\\" + name;
            std::wstring dstDir = enable
                ? loc.substr(0, loc.size() - std::wstring(L"\\AtlasKitDisabled").size())
                : loc + L"\\AtlasKitDisabled";
            if (!inDisabled && !enable) ensureDir(dstDir);
            std::wstring dst = dstDir + L"\\" + name;
            if (MoveFileExW(src.c_str(), dst.c_str(), MOVEFILE_COPY_ALLOWED)) {
                if (j) j->add({L"filemove", dst, src, L"", L"autoruns"});
                status = L"moved " + src + L" -> " + dst;
                good = true;
            } else {
                status = L"move failed: " + strerr(GetLastError());
            }
        } else {
            status = cat + L" entries are report-only in AtlasKit (see detail)";
        }
        log.info(L"autoruns: " + status);
        runLogStepDone(L"autoruns." + cat, good, GetTickCount64() - t0, status);
        good ? ++ok : ++failed;
        if (cancelRequested()) break;
    }
    return failed ? 3 : 0;
}

bool jumpToAutorunLocation(const std::wstring& id, std::wstring& status) {
    std::wstring cat, loc, name;
    if (!splitAutorunId(id, cat, loc, name)) {
        status = L"unknown autorun id: " + id;
        return false;
    }
    if (cat == L"tasks") {
        ShellExecuteW(nullptr, L"open", L"taskschd.msc", nullptr, nullptr, SW_SHOWNORMAL);
        status = L"opened Task Scheduler - look for " + loc;
        return true;
    }
    if (cat == L"services" || cat == L"drivers") {
        ShellExecuteW(nullptr, L"open", L"services.msc", nullptr, nullptr, SW_SHOWNORMAL);
        status = L"opened Services - look for " + name;
        return true;
    }
    if (loc.size() > 2 && loc[1] == L':' && loc.find(L"\\") != std::wstring::npos &&
        GetFileAttributesW(loc.c_str()) != INVALID_FILE_ATTRIBUTES) {
        std::wstring args = L"/select,\"" + loc + L"\\" + name + L"\"";
        ShellExecuteW(nullptr, L"open", L"explorer.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
        status = L"opened Explorer at " + loc;
        return true;
    }
    // Registry location: set LastKey and open regedit.
    std::wstring full = loc;
    if (iStartsWith(full, L"HKLM\\")) full = L"HKEY_LOCAL_MACHINE\\" + full.substr(5);
    else if (iStartsWith(full, L"HKCU\\")) full = L"HKEY_CURRENT_USER\\" + full.substr(5);
    std::wstring st;
    regWrite(L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Applets\\Regedit",
             L"LastKey", L"sz", L"Computer\\" + full, nullptr, st);
    ShellExecuteW(nullptr, L"open", L"regedit.exe", nullptr, nullptr, SW_SHOWNORMAL);
    status = L"opened Registry Editor at " + full;
    return true;
}

// ---- 4. Driver & filter centre ----------------------------------------------
namespace {
std::map<std::wstring, std::wstring> filterAltitudes() {
    // Minifilter instances: HKLM\SYSTEM\CurrentControlSet\Services\<svc>\
    // Instances\<instance>\Altitude. Also fltlib when available is overkill;
    // the registry is the documented source of altitude assignments.
    std::map<std::wstring, std::wstring> out;
    const std::wstring base = L"HKLM\\SYSTEM\\CurrentControlSet\\Services";
    for (const auto& svc : regKeys(base)) {
        std::wstring inst = base + L"\\" + svc + L"\\Instances";
        for (const auto& name : regKeys(inst)) {
            bool present = false;
            std::wstring alt = regReadString(inst + L"\\" + name, L"Altitude", present);
            if (present && !alt.empty()) {
                auto it = out.find(lower(svc));
                if (it == out.end()) out[lower(svc)] = alt;
                else it->second += L"," + alt;
            }
        }
    }
    return out;
}
} // namespace

std::vector<CentreRow> scanDrivers(const LogFn& log) {
    std::vector<CentreRow> rows;
    auto altitudes = filterAltitudes();
    for (const auto& s : enumServices(SERVICE_DRIVER)) {
        std::wstring img = driverImageFull(s.image);
        std::wstring alt;
        auto it = altitudes.find(lower(s.name));
        if (it != altitudes.end()) alt = it->second;
        CentreRow r;
        r.id = s.name;
        r.c1 = alt.empty() ? L"driver" : L"minifilter";
        r.c2 = s.name;
        r.c3 = s.start + L"/" + s.state + (alt.empty() ? L"" : L" altitude " + alt);
        r.c4 = img;
        std::wstring ver = fileVersionInfo(img, L"FileVersion");
        r.detail = s.display + L" :: " + img +
                   (ver.empty() ? L"" : L" :: version " + ver) +
                   L" :: " + flagsFor(img) +
                   (alt.empty() ? L"" : L" :: altitude " + alt);
        r.actionable = s.start != L"disabled";
        rows.push_back(r);
        if (cancelRequested()) break;
    }
    std::sort(rows.begin(), rows.end(), [](const CentreRow& a, const CentreRow& b) {
        if (a.c1 != b.c1) return a.c1 < b.c1;
        return lower(a.c2) < lower(b.c2);
    });
    int filters = 0;
    for (const auto& r : rows) if (r.c1 == L"minifilter") ++filters;
    log.info(format(L"drivers: %d kernel drivers, %d minifilters (altitude known)",
                    (int)rows.size(), filters));
    return rows;
}

int setDriversDeferred(const std::vector<std::wstring>& names, bool disable, bool dryRun,
                       Journal* j, const LogFn& log) {
    int failed = 0;
    for (const auto& name : names) {
        Action a;
        a.id = L"drivers." + name;
        a.title = (disable ? L"Disable driver/filter " : L"Enable driver/filter ") + name;
        a.kind = K_SVC; a.svcName = name;
        a.svcStart = disable ? L"disabled" : L"manual";
        a.tier = TIER_AMBER; a.boot = BOOT_RISKY;
        if (dryRun) {
            std::wstring effect;
            deferClass(a, &effect);
            log.info(format(L"drivers: would stage %s start=%s for next boot (%s). "
                            L"The running driver is NOT stopped live.",
                            name.c_str(), a.svcStart.c_str(), effect.c_str()));
            continue;
        }
        runLogStepStart(a.id, a.title, name);
        ULONGLONG t0 = GetTickCount64();
        std::wstring status;
        Journal scratch;
        bool good = stageDeferred(a, j ? *j : scratch, j ? j->path() : L"", status);
        log.info(L"drivers: " + status);
        runLogStepDone(a.id, good, GetTickCount64() - t0, status);
        if (!good) ++failed;
        if (cancelRequested()) break;
    }
    return failed ? 3 : 0;
}

bool exportDrivers(const std::vector<CentreRow>& rows, const std::wstring& path,
                   bool html, const LogFn& log) {
    std::wstring text;
    if (html) {
        text = L"<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
               L"<title>AtlasKit drivers &amp; filters</title></head><body>"
               L"<h1>AtlasKit drivers &amp; filters</h1><table border=\"1\" cellspacing=\"0\">"
               L"<tr><th>Kind</th><th>Name</th><th>Start/State</th><th>Image</th><th>Detail</th></tr>";
        for (const auto& r : rows)
            text += L"<tr><td>" + htmlEsc(r.c1) + L"</td><td>" + htmlEsc(r.c2) +
                    L"</td><td>" + htmlEsc(r.c3) + L"</td><td>" + htmlEsc(r.c4) +
                    L"</td><td>" + htmlEsc(r.detail) + L"</td></tr>";
        text += L"</table></body></html>";
    } else {
        text = L"kind,name,start_state,image,detail\n";
        for (const auto& r : rows)
            text += csvEsc(r.c1) + L"," + csvEsc(r.c2) + L"," + csvEsc(r.c3) + L"," +
                    csvEsc(r.c4) + L"," + csvEsc(r.detail) + L"\n";
    }
    bool ok = writeText3(path, text);
    log.info(ok ? L"drivers exported: " + path : L"drivers export failed: " + path);
    return ok;
}

// ---- 5. Crash centre ----------------------------------------------------------
std::wstring stopCodeExplanation(const std::wstring& codeIn) {
    std::wstring code = lower(trim(codeIn));
    if (iStartsWith(code, L"0x")) code = code.substr(2);
    while (code.size() > 2 && code[0] == L'0') code = code.substr(1);
    struct E { const wchar_t* code; const wchar_t* name; const wchar_t* plain; };
    static const E table[] = {
        {L"7e", L"SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
         L"A driver or filter faulted in a system thread. Classic cause: changing a "
         L"driver/filter service start type or stopping a filter while it was running. "
         L"AtlasKit now stages those for reboot instead of doing them live."},
        {L"d1", L"DRIVER_IRQL_NOT_LESS_OR_EQUAL",
         L"A driver touched paged memory at high IRQL, usually a buggy or incompatible "
         L"driver (network/storage filters are common). Update or roll back the newest driver."},
        {L"1a", L"MEMORY_MANAGEMENT",
         L"Windows found memory corruption. Causes: bad RAM, a driver writing where it "
         L"should not, or disk errors in the page file. Run Windows Memory Diagnostic."},
        {L"50", L"PAGE_FAULT_IN_NONPAGED_AREA",
         L"Something referenced invalid memory. Often a driver, antivirus filter, or bad RAM."},
        {L"3b", L"SYSTEM_SERVICE_EXCEPTION",
         L"A system service threw an exception, frequently a graphics or filter driver. "
         L"Update GPU and storage drivers first."},
        {L"ef", L"CRITICAL_PROCESS_DIED",
         L"A critical Windows process died. Check disk health and system-file integrity "
         L"(sfc /scannow, DISM RestoreHealth)."},
        {L"139", L"KERNEL_SECURITY_CHECK_FAILURE",
         L"The kernel detected corrupted data structures, often a driver overrun. "
         L"Recently installed drivers/filters are the first suspects."},
        {L"124", L"WHEA_UNCORRECTABLE_ERROR",
         L"Hardware reported an uncorrectable error: CPU, RAM, overheating or power. "
         L"This is hardware, not a tweak. Check temperatures and run diagnostics."},
        {L"9f", L"DRIVER_POWER_STATE_FAILURE",
         L"A driver did not handle a power change (sleep/wake/shutdown). Update chipset, "
         L"GPU and network drivers."},
        {L"a", L"IRQL_NOT_LESS_OR_EQUAL",
         L"Driver accessed memory it should not at high IRQL. Similar family to 0xD1."},
        {L"c2", L"BAD_POOL_CALLER",
         L"A driver misused kernel pool memory. A recently added filter/driver is likely."},
        {L"f4", L"CRITICAL_OBJECT_TERMINATION",
         L"A critical process/object terminated, often disk or storage-driver related."},
        {L"7b", L"INACCESSIBLE_BOOT_DEVICE",
         L"Windows cannot reach the boot disk: storage driver, BCD or disk problem. "
         L"Boot WinRE and check storage drivers/BCD."},
        {L"101", L"CLOCK_WATCHDOG_TIMEOUT",
         L"A CPU core stopped responding, usually overclock/voltage/heat or a stuck driver."},
        {L"133", L"DPC_WATCHDOG_VIOLATION",
         L"A deferred procedure call ran too long, commonly storage/network drivers."},
        {L"116", L"VIDEO_TDR_FAILURE",
         L"The graphics driver stopped responding and could not recover. Update/roll back GPU driver."},
    };
    for (const auto& e : table)
        if (code == e.code)
            return std::wstring(L"0x") + code + L" " + e.name + L" - " + e.plain;
    return L"0x" + code + L" - no plain-language entry in AtlasKit yet; the minidump "
           L"and the last AtlasKit log lines are the evidence to send.";
}

namespace {
std::vector<CentreRow> crashEventRows(const LogFn& log) {
    std::vector<CentreRow> rows;
    // System log: 1001 = bugcheck (WER), 41 = Kernel-Power unexpected shutdown.
    const wchar_t* query =
        L"*[System[(EventID=1001 or EventID=41)]]";
    EVT_HANDLE q = EvtQuery(nullptr, L"System", query,
                             EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!q) {
        log.warn(L"crashes: event log query unavailable (" + strerr(GetLastError()) +
                 L") - dump inventory below still works");
        return rows;
    }
    EVT_HANDLE events[16];
    DWORD returned = 0;
    int total = 0;
    while (total < 50 && EvtNext(q, 16, events, 2000, 0, &returned)) {
        for (DWORD i = 0; i < returned; ++i) {
            DWORD need = 0, props = 0;
            EvtRender(nullptr, events[i], EvtRenderEventXml, 0, nullptr, &need, &props);
            std::vector<wchar_t> buf(need / sizeof(wchar_t) + 1, 0);
            if (EvtRender(nullptr, events[i], EvtRenderEventXml, need, buf.data(),
                          &need, &props)) {
                std::wstring xml = buf.data();
                auto grab = [&](const wchar_t* tag) {
                    std::wstring open = std::wstring(L"<") + tag;
                    size_t a = xml.find(open);
                    if (a == std::wstring::npos) return std::wstring();
                    a = xml.find(L'>', a);
                    if (a == std::wstring::npos) return std::wstring();
                    ++a;
                    size_t b = xml.find(L'<', a);
                    return b == std::wstring::npos ? std::wstring() : xml.substr(a, b - a);
                };
                std::wstring when = grab(L"TimeCreated");
                size_t st = xml.find(L"SystemTime='");
                if (st != std::wstring::npos) {
                    size_t e = xml.find(L'\'', st + 12);
                    if (e != std::wstring::npos) when = xml.substr(st + 12, e - st - 12);
                }
                std::wstring eventId = grab(L"EventID");
                // Bugcheck code appears in event data as 0x.........
                std::wstring code;
                size_t hx = lower(xml).find(L"0x");
                if (hx != std::wstring::npos) {
                    size_t e = hx + 2;
                    while (e < xml.size() && iswxdigit(xml[e])) ++e;
                    code = xml.substr(hx, e - hx);
                }
                CentreRow r;
                r.id = L"event|" + when + L"|" + eventId;
                r.c1 = eventId == L"1001" ? L"bugcheck" : L"unexpected shutdown";
                r.c2 = code.empty() ? (eventId == L"41" ? L"(no stop code recorded)" : L"?")
                                    : code;
                r.c3 = when;
                r.c4 = code.empty() ? L"Kernel-Power 41: power loss or crash without a bugcheck record"
                                    : stopCodeExplanation(code);
                r.detail = r.c4;
                r.actionable = false;
                rows.push_back(r);
                ++total;
            }
            EvtClose(events[i]);
        }
        if (cancelRequested()) break;
    }
    EvtClose(q);
    return rows;
}
} // namespace

std::vector<CentreRow> scanCrashes(const LogFn& log) {
    std::vector<CentreRow> rows = crashEventRows(log);
    // Minidump inventory.
    std::wstring miniDir = winDir3() + L"\\Minidump";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((miniDir + L"\\*.dmp").c_str(), &fd);
    int dumps = 0;
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            ULONGLONG size = ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
            CentreRow r;
            r.id = L"dump|" + miniDir + L"\\" + name;
            r.c1 = L"minidump"; r.c2 = name;
            r.c3 = fileTimeStr(fd.ftLastWriteTime);
            r.c4 = fmtBytes(size) + L"  " + miniDir + L"\\" + name;
            r.detail = r.c4; r.bytes = size; r.actionable = false;
            rows.push_back(r); ++dumps;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    FILETIME ft{};
    ULONGLONG memSize = fileSizeOf(winDir3() + L"\\MEMORY.DMP", &ft);
    if (memSize) {
        CentreRow r;
        r.id = L"dump|" + winDir3() + L"\\MEMORY.DMP";
        r.c1 = L"full dump"; r.c2 = L"MEMORY.DMP";
        r.c3 = fileTimeStr(ft);
        r.c4 = fmtBytes(memSize) + L"  " + winDir3() + L"\\MEMORY.DMP";
        r.detail = r.c4; r.bytes = memSize; r.actionable = false;
        rows.push_back(r); ++dumps;
    }
    // Last AtlasKit run correlation.
    LastRunInfo info = inspectLastRun();
    CentreRow r;
    r.id = L"atlaskit-last-run";
    r.c1 = L"AtlasKit log";
    if (!info.found) {
        r.c2 = L"(no AtlasKit log yet)";
        r.c3 = L"";
        r.c4 = L"Run AtlasKit with the Log file checkbox on; the next crash will name "
               L"the last action that started.";
    } else if (info.clean) {
        r.c2 = L"last run finished cleanly";
        r.c3 = info.startedAt;
        r.c4 = info.logPath;
    } else {
        r.c2 = L"LAST RUN DID NOT FINISH";
        r.c3 = info.startedAt;
        r.c4 = L"Last action started: " + info.lastActionId + L" (" + info.lastTitle +
               L") target " + info.lastTarget + L" at " + info.lastStartAt +
               L" - if the PC blue-screened then, this is the prime suspect. Log: " +
               info.logPath;
    }
    r.detail = r.c4; r.actionable = false;
    rows.push_back(r);
    int bugchecks = 0;
    for (const auto& x : rows) if (x.c1 == L"bugcheck") ++bugchecks;
    log.info(format(L"crashes: %d bugcheck events, %d dump files, AtlasKit log %s",
                    bugchecks, dumps,
                    !info.found ? L"none" : info.clean ? L"clean" : L"INCOMPLETE"));
    return rows;
}

bool exportCrashBundle(const std::wstring& path, bool includeDumps, const LogFn& log) {
    std::vector<ZipEntry> entries;
    std::wstring summary = L"AtlasKit crash bundle\nVersion: " AK_VERSION L"\nCreated: " +
                           nowStamp() + L"\n\n";
    for (const auto& r : scanCrashes(log))
        summary += r.c1 + L" | " + r.c2 + L" | " + r.c3 + L" | " + r.c4 + L"\n";
    summary += L"\nSend this bundle plus the stop code shown on the blue screen. "
               L"Dump contents are " +
               std::wstring(includeDumps ? L"INCLUDED (you ticked it)."
                                          : L"NOT included (default).") + L"\n";
    entries.push_back({L"crash-summary.txt", utf8Bytes(summary)});
    // Newest few AtlasKit logs.
    std::wstring dir = runLogDir();
    std::vector<std::pair<FILETIME, std::wstring>> logs;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\atlaskit-*.log").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do { logs.push_back({fd.ftLastWriteTime, fd.cFileName}); }
        while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(logs.begin(), logs.end(), [](const auto& a, const auto& b) {
        return CompareFileTime(&a.first, &b.first) > 0;
    });
    int added = 0;
    for (const auto& l : logs) {
        if (added++ >= 3) break;
        std::wstring text = readText3(dir + L"\\" + l.second);
        entries.push_back({l.second, utf8Bytes(text)});
    }
    if (includeDumps) {
        std::wstring miniDir = winDir3() + L"\\Minidump";
        HANDLE dh = FindFirstFileW((miniDir + L"\\*.dmp").c_str(), &fd);
        // (FindFirstFileW handle reuse guard)
        if (dh != INVALID_HANDLE_VALUE) {
            do {
                std::wstring full = miniDir + L"\\" + fd.cFileName;
                HANDLE fh = CreateFileW(full.c_str(), GENERIC_READ, FILE_SHARE_READ,
                                        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (fh != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER li{}; GetFileSizeEx(fh, &li);
                    if (li.QuadPart <= 64 * 1024 * 1024) {
                        ZipEntry e; e.name = fd.cFileName;
                        e.data.resize((size_t)li.QuadPart);
                        DWORD got = 0;
                        ReadFile(fh, e.data.empty() ? nullptr : e.data.data(),
                                 (DWORD)e.data.size(), &got, nullptr);
                        e.data.resize(got);
                        entries.push_back(e);
                    }
                    CloseHandle(fh);
                }
            } while (FindNextFileW(dh, &fd));
            FindClose(dh);
        }
    }
    bool ok = writeStoredZip(path, entries);
    log.info(ok ? L"crash bundle written: " + path + L" (" +
                      std::to_wstring(entries.size()) + L" files)"
                : L"crash bundle failed: " + path);
    return ok;
}

// ---- 6. Registry snapshot centre ----------------------------------------------
std::wstring regSnapshotDir() { return dataDir() + L"\\reg-snapshots"; }
namespace {
bool enablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}
struct HiveSpec { const wchar_t* name; HKEY root; const wchar_t* sub; const wchar_t* file; };
std::vector<HiveSpec> hiveSpecs() {
    return {
        {L"SYSTEM", HKEY_LOCAL_MACHINE, L"SYSTEM", L"SYSTEM"},
        {L"SOFTWARE", HKEY_LOCAL_MACHINE, L"SOFTWARE", L"SOFTWARE"},
        {L"SAM", HKEY_LOCAL_MACHINE, L"SAM", L"SAM"},
        {L"SECURITY", HKEY_LOCAL_MACHINE, L"SECURITY", L"SECURITY"},
        {L"DEFAULT", HKEY_USERS, L".DEFAULT", L"DEFAULT"},
        {L"NTUSER (current user)", HKEY_CURRENT_USER, L"", L"NTUSER.DAT"},
    };
}
ULONGLONG treeBytes(const std::wstring& dir) {
    ULONGLONG total = 0;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..") continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            total += treeBytes(dir + L"\\" + name);
        else
            total += ((ULONGLONG)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return total;
}
bool deleteTree3(const std::wstring& dir) {
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring full = dir + L"\\" + name;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) deleteTree3(full);
            else {
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    return RemoveDirectoryW(dir.c_str()) != 0;
}
} // namespace

std::vector<CentreRow> scanRegSnapshots(const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring base = regSnapshotDir();
    ensureDir(base);
    for (const auto& name : [&] {
             std::vector<std::wstring> out;
             WIN32_FIND_DATAW fd{};
             HANDLE h = FindFirstFileW((base + L"\\*").c_str(), &fd);
             if (h != INVALID_HANDLE_VALUE) {
                 do {
                     if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                         std::wstring n = fd.cFileName;
                         if (n != L"." && n != L"..") out.push_back(n);
                     }
                 } while (FindNextFileW(h, &fd));
                 FindClose(h);
             }
             return out;
         }()) {
        std::wstring dir = base + L"\\" + name;
        ULONGLONG bytes = treeBytes(dir);
        std::wstring manifest = readText3(dir + L"\\manifest.txt");
        int hives = 0;
        for (const auto& line : split(manifest, L'\n'))
            if (line.find(L"sha256=") != std::wstring::npos) ++hives;
        CentreRow r;
        r.id = name; r.c1 = L"snapshot"; r.c2 = name;
        r.c3 = format(L"%d hives, %s", hives, fmtBytes(bytes).c_str());
        r.c4 = dir; r.detail = manifest.empty() ? dir : manifest;
        r.bytes = bytes;
        rows.push_back(r);
    }
    std::sort(rows.begin(), rows.end(),
              [](const CentreRow& a, const CentreRow& b) { return a.c2 > b.c2; });
    log.info(format(L"reg-snapshot: %d snapshots in %s", (int)rows.size(), base.c_str()));
    return rows;
}

int regSnapshotCreate(const std::wstring& nameIn, bool dryRun, Journal* j, const LogFn& log) {
    std::wstring name = trim(nameIn);
    if (name.empty()) name = L"snapshot-" + nowStamp();
    for (auto& c : name)
        if (wcschr(L"\\/:*?\"<>|", c)) c = L'-';
    std::wstring dir = regSnapshotDir() + L"\\" + name;
    if (dryRun) {
        log.info(L"reg-snapshot: would create " + dir +
                 L" (SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT/NTUSER hive copies + "
                 L"manifest with SHA-256). Nothing written (dry-run).");
        return 0;
    }
    runLogStepStart(L"reg-snapshot.create", L"Create registry snapshot " + name, dir);
    ULONGLONG t0 = GetTickCount64();
    ensureDir(dir);
    bool backupPriv = enablePrivilege(SE_BACKUP_NAME);
    if (!backupPriv)
        log.warn(L"reg-snapshot: SeBackupPrivilege not granted - SAM/SECURITY may fail; "
                 L"run as administrator");
    std::wstring manifest = L"AtlasKit registry snapshot\nname=" + name +
                            L"\ncreated=" + nowStamp() + L"\nversion=" AK_VERSION L"\n";
    int ok = 0, failed = 0;
    for (const auto& hive : hiveSpecs()) {
        if (cancelRequested()) break;
        HKEY key = nullptr;
        LONG rc = hive.sub[0]
            ? RegOpenKeyExW(hive.root, hive.sub, 0, KEY_READ | KEY_WOW64_64KEY, &key)
            : ERROR_SUCCESS;
        if (hive.sub[0] == 0) key = hive.root;
        std::wstring file = dir + L"\\" + hive.file;
        DeleteFileW(file.c_str());
        LONG saveRc = (rc == ERROR_SUCCESS)
            ? RegSaveKeyExW(key, file.c_str(), nullptr, REG_LATEST_FORMAT)
            : rc;
        if (hive.sub[0] && key) RegCloseKey(key);
        if (saveRc == ERROR_SUCCESS && fileExists(file)) {
            std::wstring hash = sha256File(file);
            ULONGLONG size = fileSizeOf(file);
            manifest += std::wstring(hive.file) + L" size=" + std::to_wstring(size) +
                        L" sha256=" + hash + L"\n";
            log.info(format(L"reg-snapshot: %s saved (%s)", hive.name,
                            fmtBytes(size).c_str()));
            ++ok;
        } else {
            manifest += std::wstring(hive.file) + L" FAILED " +
                        std::to_wstring(saveRc) + L"\n";
            log.warn(format(L"reg-snapshot: %s FAILED (%s) - snapshot is partial",
                            hive.name, strerr((DWORD)saveRc).c_str()));
            ++failed;
        }
        yieldBetweenActions();
    }
    writeText3(dir + L"\\manifest.txt", manifest);
    if (j) j->add({L"regsnapshot", dir, name, L"", L"create"});
    log.info(format(L"reg-snapshot: %s (%d hives ok, %d failed, %s total)",
                    dir.c_str(), ok, failed, fmtBytes(treeBytes(dir)).c_str()));
    runLogStepDone(L"reg-snapshot.create", ok > 0, GetTickCount64() - t0, dir);
    return ok ? (failed ? 3 : 0) : 3;
}

int regSnapshotRestore(const std::wstring& id, bool dryRun, bool assumeYes,
                       Journal* j, const LogFn& log) {
    std::wstring dir = regSnapshotDir() + L"\\" + id;
    if (!fileExists(dir + L"\\manifest.txt")) {
        log.err(L"reg-snapshot: no such snapshot: " + id);
        return 2;
    }
    // Verify hashes before staging anything.
    std::wstring manifest = readText3(dir + L"\\manifest.txt");
    struct Item { std::wstring file, dest; };
    std::vector<Item> items;
    const std::wstring config = winDir3() + L"\\System32\\config";
    for (const auto& line : split(manifest, L'\n')) {
        size_t sp = line.find(L" size=");
        size_t hp = line.find(L"sha256=");
        if (sp == std::wstring::npos || hp == std::wstring::npos) continue;
        std::wstring file = trim(line.substr(0, sp));
        std::wstring want = trim(line.substr(hp + 7));
        std::wstring src = dir + L"\\" + file;
        std::wstring got = sha256File(src);
        if (got != want) {
            log.err(L"reg-snapshot: hash mismatch for " + file +
                    L" - refusing to stage a corrupt snapshot");
            return 3;
        }
        std::wstring dest;
        if (file == L"NTUSER.DAT") {
            wchar_t profile[MAX_PATH] = {0};
            GetEnvironmentVariableW(L"USERPROFILE", profile, MAX_PATH);
            dest = std::wstring(profile) + L"\\NTUSER.DAT";
        } else {
            dest = config + L"\\" + file;
        }
        items.push_back({src, dest});
    }
    if (items.empty()) {
        log.err(L"reg-snapshot: snapshot has no verified hives");
        return 3;
    }
    log.warn(L"reg-snapshot restore plan (reboot-deferred, never live):");
    for (const auto& it : items)
        log.warn(L"  at next boot: " + it.file + L" -> " + it.dest);
    log.warn(L"  Loaded hives are never overwritten while Windows is running. The "
             L"replacement is queued for early boot and verified by a one-shot task. "
             L"If Windows cannot apply it that early, use WinRE / offline mode with "
             L"these same files. Restoring only some hives (e.g. SAM without SYSTEM) "
             L"can break sign-in - restore a complete snapshot.");
    if (dryRun) {
        log.info(L"reg-snapshot: dry-run, nothing staged");
        return 0;
    }
    if (!assumeYes) {
        log.err(L"reg-snapshot: restore needs explicit --yes (GUI asks separately)");
        return 2;
    }
    runLogStepStart(L"reg-snapshot.restore", L"Stage registry snapshot restore " + id, dir);
    ULONGLONG t0 = GetTickCount64();
    int staged = 0, failed = 0;
    for (const auto& it : items) {
        // Copy beside the destination first, then queue the rename for boot:
        // PendingFileRenameOperations moves it before services start.
        std::wstring stagedFile = it.dest + L".atlaskit-restore";
        if (!CopyFileW(it.file.c_str(), stagedFile.c_str(), FALSE)) {
            log.err(L"reg-snapshot: copy failed for " + it.file + L" (" +
                    strerr(GetLastError()) + L")");
            ++failed; continue;
        }
        if (MoveFileExW(stagedFile.c_str(), it.dest.c_str(),
                        MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING)) {
            if (j) j->add({L"delboot", stagedFile, it.dest, L"", L"regsnapshot"});
            log.info(L"reg-snapshot: staged for reboot: " + it.dest);
            ++staged;
        } else {
            log.err(L"reg-snapshot: queue failed for " + it.dest + L" (" +
                    strerr(GetLastError()) + L")");
            ++failed;
        }
    }
    // One-shot verification task at next boot.
    {
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring cmd = L"schtasks.exe /create /f /tn \"AtlasKit-RegSnapshotVerify\" "
                           L"/sc onstart /ru SYSTEM /tr \"\\\"" + std::wstring(exe) +
                           L"\\\" --reg-snapshot verify\"";
        std::vector<wchar_t> buf(cmd.begin(), cmd.end()); buf.push_back(0);
        STARTUPINFOW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                           CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 30000);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
    }
    log.warn(format(L"reg-snapshot: %d hive(s) staged - REBOOT to apply. "
                    L"AtlasKit verifies on next launch/boot task.", staged));
    runLogStepDone(L"reg-snapshot.restore", failed == 0, GetTickCount64() - t0, dir);
    return failed ? 3 : 0;
}

int regSnapshotDelete(const std::vector<std::wstring>& ids, bool dryRun,
                      Journal* j, const LogFn& log) {
    int failed = 0;
    std::wstring base = lower(regSnapshotDir());
    for (const auto& id : ids) {
        std::wstring dir = regSnapshotDir() + L"\\" + id;
        if (lower(dir).find(base) != 0 || id.find(L"..") != std::wstring::npos) {
            log.err(L"reg-snapshot: refusing path outside snapshot dir: " + id);
            ++failed; continue;
        }
        if (dryRun) {
            log.info(L"reg-snapshot: would delete " + dir + L" (" +
                     fmtBytes(treeBytes(dir)) + L")");
            continue;
        }
        runLogStepStart(L"reg-snapshot.delete", L"Delete registry snapshot " + id, dir);
        ULONGLONG t0 = GetTickCount64();
        bool good = deleteTree3(dir);
        if (j) j->add({L"regsnapshot", dir, id, L"", L"delete"});
        log.info(good ? L"reg-snapshot: deleted " + dir
                      : L"reg-snapshot: delete failed " + dir);
        runLogStepDone(L"reg-snapshot.delete", good, GetTickCount64() - t0, dir);
        if (!good) ++failed;
    }
    return failed ? 3 : 0;
}

// ---- 7. Exact diff preview ------------------------------------------------------
namespace {
std::wstring currentRegText(const Action& a) {
    bool present = false;
    std::wstring v = regReadString(a.regPath, a.regValue, present);
    return present ? (v.empty() ? L"(empty)" : v) : L"(absent)";
}
std::wstring diffLine(const Action& a) {
    std::wstring effect;
    DeferClass dc = deferClass(a, &effect);
    std::wstring suffix = dc == DEFER_REBOOT
        ? L"  [REBOOT-DEFERRED: " + effect + L"]"
        : dc == DEFER_CANNOT ? L"  [CANNOT DEFER: runs live, needs explicit confirmation]"
                             : L"";
    std::wstring head = a.id + L" [" + tierName(a.tier) + L"/" + bootName(a.boot) + L"] " +
                        a.title + L"\n  ";
    switch (a.kind) {
    case K_REG:
        return head + a.regPath + L"\\" +
               (a.regValue.empty() ? L"(default)" : a.regValue) + L": " +
               currentRegText(a) + L" -> " +
               (a.regData.empty() ? L"(empty)" : a.regData) + L" (" + a.regType + L")" +
               suffix;
    case K_REGKEY: {
        HKEY root = nullptr; std::wstring sub;
        bool exists = false;
        if (splitRoot3(a.regPath, root, sub)) {
            HKEY k = nullptr;
            exists = RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) ==
                     ERROR_SUCCESS;
            if (k) RegCloseKey(k);
        }
        return head + L"registry key " + a.regPath + L": " +
               (exists ? L"present -> DELETED (not undoable)" : L"absent -> absent (no-op)") +
               suffix;
    }
    case K_SVC: {
        std::wstring start, state;
        bool found = queryService(a.svcName, start, state);
        return head + L"service " + a.svcName + L": start " +
               (found ? start : std::wstring(L"(absent)")) + L" -> " +
               (a.svcStart.empty() ? L"(unchanged)" : a.svcStart) +
               (a.svcState.empty() ? L"" : L", state -> " + a.svcState) + suffix;
    }
    case K_TASK:
        return head + L"scheduled task " + a.taskPath +
               L": present -> DELETED (journalled, not re-creatable)" + suffix;
    case K_APPX: case K_APPX_PROV: {
        std::wstring matches;
        for (const auto& m : a.appxMatch) matches += (matches.empty() ? L"" : L", ") + m;
        return head + L"app package " + matches + L": installed -> removed" + suffix;
    }
    case K_FILE: case K_DIR:
        return head + std::wstring(a.kind == K_DIR ? L"folder " : L"file ") + a.filePath +
               L": " + (fileExists(a.filePath) ? L"present -> DELETED" : L"absent (no-op)") +
               suffix;
    case K_HOSTS: {
        std::wstring domains;
        for (const auto& d : a.hosts) domains += (domains.empty() ? L"" : L", ") + d;
        return head + L"hosts: add " + domains + L" -> " +
               (a.hostIp.empty() ? L"0.0.0.0" : a.hostIp) + suffix;
    }
    case K_IFEO:
        return head + L"IFEO " + a.procName + L" Debugger: -> " +
               (a.regData.empty() ? L"(cleared)" : a.regData) + suffix;
    case K_RUN:
        return head + L"command (not undoable): " + a.cmd + suffix;
    case K_POWER:
        return head + L"power scheme -> " + a.powerScheme + suffix;
    case K_PROC:
        return head + L"process " + a.procName + L": running -> stopped" + suffix;
    case K_FEATURE:
        return head + L"Windows feature: " + a.title + suffix;
    case K_RESTORE:
        return head + L"System Restore policy change" + suffix;
    default:
        return head + actionTarget(a) + suffix;
    }
}
} // namespace

std::wstring exactDiffText(const Manifest& m, const std::vector<const Action*>& sel,
                           const LogFn& log) {
    (void)m;
    std::wstring out = L"AtlasKit exact diff - " + std::to_wstring(sel.size()) +
                       L" action(s), before -> after\n";
    int deferred = 0, cannot = 0, red = 0;
    for (const Action* a : sel) {
        out += diffLine(*a) + L"\n";
        DeferClass dc = deferClass(*a);
        if (dc == DEFER_REBOOT) ++deferred;
        if (dc == DEFER_CANNOT) ++cannot;
        if (a->tier == TIER_RED) ++red;
        if (cancelRequested()) { out += L"(cancelled)\n"; break; }
    }
    out += format(L"Summary: %d actions, %d red, %d reboot-deferred, %d cannot-defer\n",
                  (int)sel.size(), red, deferred, cannot);
    log.info(format(L"exact diff: %d actions (%d red, %d reboot-deferred, %d cannot-defer)",
                    (int)sel.size(), red, deferred, cannot));
    return out;
}

bool exportExactDiff(const Manifest& m, const std::vector<const Action*>& sel,
                     const std::wstring& path, bool html, const LogFn& log) {
    std::wstring text = exactDiffText(m, sel, log);
    if (html) {
        std::wstring body;
        for (const auto& line : split(text, L'\n'))
            body += htmlEsc(line) + L"<br>\n";
        text = L"<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
               L"<title>AtlasKit exact diff</title></head><body><h1>AtlasKit exact diff</h1>"
               L"<pre>" + body + L"</pre></body></html>";
    }
    bool ok = writeText3(path, text);
    log.info(ok ? L"exact diff exported: " + path : L"exact diff export failed: " + path);
    return ok;
}

// ---- 8. Search + favourites + recent ---------------------------------------------
std::set<std::wstring> favouriteIds() {
    std::set<std::wstring> out;
    for (const auto& id : split(settingGet(L"favourites", L""), L';'))
        if (!trim(id).empty()) out.insert(lower(trim(id)));
    return out;
}
bool toggleFavourite(const std::wstring& actionId, bool& nowFavourite) {
    auto favs = favouriteIds();
    std::wstring key = lower(actionId);
    if (favs.count(key)) { favs.erase(key); nowFavourite = false; }
    else { favs.insert(key); nowFavourite = true; }
    std::wstring joined;
    for (const auto& f : favs) joined += (joined.empty() ? L"" : L";") + f;
    return settingPut(L"favourites", joined);
}
std::vector<CentreRow> searchActions(const Manifest& m, const std::wstring& query,
                                     const std::wstring& chip, const LogFn& log) {
    std::vector<CentreRow> rows;
    std::wstring q = lower(trim(query));
    std::wstring c = lower(trim(chip));
    auto favs = favouriteIds();
    for (const auto& a : m.actions) {
        if (!a.usable()) continue;
        if (c == L"red" && a.tier != TIER_RED) continue;
        if (c == L"amber" && a.tier != TIER_AMBER) continue;
        if (c == L"green" && a.tier != TIER_GREEN) continue;
        if (c == L"boot" && a.boot == BOOT_SAFE) continue;
        if (c == L"deferred" && deferClass(a) != DEFER_REBOOT) continue;
        if (c == L"default-on" && !a.defaultOn) continue;
        if (c == L"favourites" && !favs.count(lower(a.id))) continue;
        std::wstring hay = lower(a.id + L" " + a.title + L" " + a.group + L" " +
                                 actionTarget(a) + L" " + a.why);
        bool match = q.empty();
        if (!match) {
            match = true;
            for (const auto& term : split(q, L' '))
                if (!term.empty() && hay.find(term) == std::wstring::npos) match = false;
        }
        if (!match) continue;
        CentreRow r;
        r.id = a.id;
        r.c1 = a.group;
        r.c2 = (favs.count(lower(a.id)) ? L"* " : L"") + a.title;
        r.c3 = std::wstring(tierName(a.tier)) + L"/" + bootName(a.boot) +
               (a.defaultOn ? L" default-on" : L"") +
               (deferClass(a) == DEFER_REBOOT ? L" reboot-deferred" : L"");
        r.c4 = actionTarget(a);
        r.detail = a.id + L" :: " + a.why;
        rows.push_back(r);
        if (rows.size() >= 500) break;
    }
    log.info(format(L"search '%s' chip=%s: %d match(es)%s", query.c_str(),
                    chip.empty() ? L"all" : chip.c_str(), (int)rows.size(),
                    rows.size() >= 500 ? L" (capped at 500, narrow the search)" : L""));
    return rows;
}
std::vector<CentreRow> recentApplied(const Manifest& m, const LogFn& log) {
    std::vector<CentreRow> rows;
    std::map<std::wstring, const Action*> byId;
    for (const auto& a : m.actions) byId[lower(a.id)] = &a;
    // Newest logs first; START lines name applied actions in order.
    std::wstring dir = runLogDir();
    std::vector<std::pair<FILETIME, std::wstring>> logs;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\atlaskit-*.log").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do { logs.push_back({fd.ftLastWriteTime, fd.cFileName}); }
        while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(logs.begin(), logs.end(), [](const auto& a, const auto& b) {
        return CompareFileTime(&a.first, &b.first) > 0;
    });
    std::set<std::wstring> seen;
    for (const auto& l : logs) {
        if (rows.size() >= 100) break;
        std::wstring text = readText3(dir + L"\\" + l.second);
        std::vector<std::wstring> ids;
        for (const auto& line : split(text, L'\n')) {
            size_t p = line.find(L"START ");
            size_t idp = line.find(L"id=");
            if (p == std::wstring::npos || idp == std::wstring::npos) continue;
            size_t e = line.find(L' ', idp + 3);
            std::wstring id = line.substr(idp + 3, e == std::wstring::npos
                                                       ? std::wstring::npos : e - idp - 3);
            ids.push_back(id);
        }
        for (auto it = ids.rbegin(); it != ids.rend() && rows.size() < 100; ++it) {
            if (!seen.insert(lower(*it)).second) continue;
            auto found = byId.find(lower(*it));
            CentreRow r;
            r.id = *it;
            r.c1 = L"recent";
            r.c2 = found != byId.end() ? found->second->title : *it;
            r.c3 = l.second;
            r.c4 = found != byId.end() ? actionTarget(*found->second) : L"";
            r.detail = *it + L" :: from " + l.second;
            rows.push_back(r);
        }
    }
    log.info(format(L"recent: %d recently applied action(s) from %d log(s)",
                    (int)rows.size(), (int)logs.size()));
    return rows;
}

// ---- 9. Custom profile builder -----------------------------------------------------
std::wstring customProfileDir() { return dataDir() + L"\\profiles"; }
namespace {
std::wstring sanitizeProfileName(std::wstring name) {
    name = lower(trim(name));
    for (auto& c : name)
        if (!iswalnum(c) && c != L'-' && c != L'_') c = L'-';
    while (!name.empty() && name.front() == L'-') name.erase(name.begin());
    while (!name.empty() && name.back() == L'-') name.pop_back();
    return name.empty() ? L"custom" : name;
}
std::wstring actionToConf(const Action& a, const std::wstring& groupId) {
    // Prefix ids so the custom copy coexists with the shipped action instead
    // of replacing it in the merge (same target: arbitration holds one).
    std::wstring s = L"\n[action " + groupId + L"." + a.id + L"]\n";
    auto kv = [&](const wchar_t* k, const std::wstring& v) {
        if (!v.empty()) s += std::wstring(k) + L"=" + v + L"\n";
    };
    const wchar_t* kind = a.kind == K_REG ? L"reg" : a.kind == K_REGKEY ? L"regkey" :
        a.kind == K_SVC ? L"svc" : a.kind == K_TASK ? L"task" :
        a.kind == K_APPX ? L"appx" : a.kind == K_APPX_PROV ? L"appxprov" :
        a.kind == K_FILE ? L"file" : a.kind == K_DIR ? L"dir" :
        a.kind == K_POWER ? L"power" : a.kind == K_PROC ? L"proc" :
        a.kind == K_RUN ? L"run" : a.kind == K_FEATURE ? L"feature" :
        a.kind == K_RESTORE ? L"restore" : a.kind == K_IFEO ? L"ifeo" :
        a.kind == K_HOSTS ? L"hosts" : L"unknown";
    s += L"kind=" + std::wstring(kind) + L"\n";
    s += L"group=" + groupId + L"\n";
    kv(L"title", a.title);
    kv(L"why", a.why.empty() ? L"Custom profile copy of " + a.id : a.why);
    if (a.kind == K_FILE || a.kind == K_DIR) kv(L"file", a.filePath);
    else kv(L"path", a.regPath);
    kv(L"value", a.regValue);
    kv(L"type", a.regType);
    if (a.kind != K_IFEO) kv(L"data", a.regData);
    kv(L"svc", a.svcName);
    kv(L"start", a.svcStart);
    kv(L"state", a.svcState);
    kv(L"taskpath", a.taskPath);
    for (const auto& m : a.appxMatch) kv(L"match", m);
    kv(L"scheme", a.powerScheme);
    if (a.kind == K_IFEO) { kv(L"image", a.procName); kv(L"debugger", a.regData); }
    else kv(L"proc", a.procName);
    for (const auto& host : a.hosts) kv(L"host", host);
    kv(L"ip", a.hostIp);
    kv(L"cmd", a.cmd);
    s += L"tier=" + std::wstring(tierName(a.tier)) + L"\n";
    s += L"boot=" + std::wstring(bootName(a.boot)) + L"\n";
    s += L"default=off\n";
    kv(L"verify", a.verify);
    return s;
}
} // namespace

bool saveCustomProfile(const Manifest& m, const std::vector<const Action*>& sel,
                       const std::wstring& nameIn, const std::wstring& bundlePath,
                       const LogFn& log) {
    (void)m;
    if (sel.empty()) {
        log.err(L"custom profile: nothing selected");
        return false;
    }
    std::wstring name = sanitizeProfileName(nameIn);
    std::wstring groupId = L"custom-" + name;
    std::wstring conf = L"# AtlasKit custom profile: " + name + L"\n"
                        L"# Saved " + nowStamp() + L" from a user selection (" +
                        std::to_wstring(sel.size()) + L" actions, all default=off).\n"
                        L"# Drop-in profile: appears in the profile list next launch.\n\n"
                        L"[group " + groupId + L"]\n"
                        L"title=Custom: " + name + L"\n"
                        L"desc=User-saved selection. All default=off; tick what you want.\n";
    for (const Action* a : sel) conf += actionToConf(*a, groupId);
    ensureDir(customProfileDir());
    std::wstring confPath = customProfileDir() + L"\\custom-" + name + L".conf";
    runLogStepStart(L"custom-profile.save", L"Save custom profile " + name, confPath);
    ULONGLONG t0 = GetTickCount64();
    bool ok = writeText3(confPath, conf);
    if (ok)
        log.info(L"custom profile saved: " + confPath + L" (" +
                 std::to_wstring(sel.size()) + L" actions; appears next launch)");
    if (ok && !bundlePath.empty()) {
        std::vector<ZipEntry> entries;
        entries.push_back({L"custom-" + name + L".conf", utf8Bytes(conf)});
        entries.push_back({L"README.txt", utf8Bytes(
            L"AtlasKit custom profile bundle: " + name + L"\n"
            L"Import with: AtlasKit --import-custom <this file>\n"
            L"or Tools > Custom profile > Import. Actions are all default=off.\n"
            L"SHA-256 of profile: " + sha256Text(conf) + L"\n")});
        ok = writeStoredZip(bundlePath, entries);
        log.info(ok ? L"custom profile bundle: " + bundlePath
                    : L"custom profile bundle failed: " + bundlePath);
    }
    runLogStepDone(L"custom-profile.save", ok, GetTickCount64() - t0, confPath);
    return ok;
}

int importCustomProfile(const std::wstring& bundleOrConf, bool dryRun, const LogFn& log) {
    std::wstring conf;
    std::wstring confName;
    if (iEndsWith(bundleOrConf, L".conf")) {
        conf = readText3(bundleOrConf);
        size_t slash = bundleOrConf.find_last_of(L"\\/");
        confName = slash == std::wstring::npos ? bundleOrConf
                                               : bundleOrConf.substr(slash + 1);
    } else {
        std::vector<ZipEntry> entries;
        std::wstring why;
        if (!readStoredZip(bundleOrConf, entries, why)) {
            log.err(L"import-custom: " + why);
            return 2;
        }
        for (const auto& e : entries) {
            if (iEndsWith(e.name, L".conf")) {
                conf = fromUtf8(e.data);
                confName = e.name;
                break;
            }
        }
        if (conf.empty()) {
            log.err(L"import-custom: bundle contains no .conf profile");
            return 2;
        }
    }
    if (conf.empty()) {
        log.err(L"import-custom: cannot read " + bundleOrConf);
        return 2;
    }
    // Validate by parsing a temp copy; refuse boot=never / unknown kinds.
    ensureDir(customProfileDir());
    std::wstring tmp = customProfileDir() + L"\\import-check-" + nowStamp() + L".conf";
    writeText3(tmp, conf);
    Manifest parsed;
    std::wstring err;
    bool parsedOk = loadManifest(tmp, parsed, err);
    DeleteFileW(tmp.c_str());
    if (!parsedOk) {
        log.err(L"import-custom: profile does not parse: " + err);
        return 3;
    }
    int usable = 0, never = 0, unknown = 0;
    for (const auto& a : parsed.actions) {
        if (a.boot == BOOT_NEVER) ++never;
        else if (!a.usable()) ++unknown;
        else ++usable;
    }
    log.info(format(L"import-custom: %s has %d usable actions, %d boot=never (refused "
                    L"at apply), %d unknown/dropped, %d groups",
                    confName.c_str(), usable, never, unknown, (int)parsed.groups.size()));
    if (!usable) {
        log.err(L"import-custom: no usable actions; nothing imported");
        return 3;
    }
    std::wstring dest = customProfileDir() + L"\\" + confName;
    if (dryRun) {
        log.info(L"import-custom: dry-run, would install to " + dest);
        return 0;
    }
    runLogStepStart(L"custom-profile.import", L"Import custom profile " + confName, dest);
    ULONGLONG t0 = GetTickCount64();
    bool ok = writeText3(dest, conf);
    log.info(ok ? L"import-custom: installed " + dest + L" (appears next launch)"
                : L"import-custom: write failed " + dest);
    runLogStepDone(L"custom-profile.import", ok, GetTickCount64() - t0, dest);
    return ok ? 0 : 3;
}

} // namespace ak
