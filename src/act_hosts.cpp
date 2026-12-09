// Hosts-file blocking: map telemetry endpoints to 0.0.0.0 inside a marked block.
//
// Design notes
//  * The file is edited as text: comments, existing entries and encoding are preserved,
//    entries go into one managed block so a human can see exactly what AtlasKit added.
//  * Every added line is journaled individually, so undo removes exactly those lines and
//    nothing else — hand-written entries survive untouched.
//  * %WINDIR%\System32\drivers\etc\hosts is ACL-protected and read-only by default: the
//    attribute is cleared for the write and restored afterwards, and the ACL fallback in
//    acl.cpp handles a denial.
#include "atlas.h"
#include "engine.h"
#include <algorithm>

namespace ak {

static const wchar_t* kBlockBegin = L"# >>> AtlasKit telemetry block (managed) >>>";
static const wchar_t* kBlockEnd = L"# <<< AtlasKit telemetry block (managed) <<<";

std::wstring hostsFilePath() { return nativeSystemDir() + L"\\drivers\\etc\\hosts"; }

static bool readWhole(const std::wstring& path, std::wstring& out) {
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 4; ++attempt) {
        h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_SHARING_VIOLATION) return false;
        Sleep(40);
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    std::string raw((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    BOOL ok = ReadFile(h, raw.data(), (DWORD)raw.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    raw.resize(got);
    // hosts is ASCII in practice; keep any UTF-8 BOM so we can write it back unchanged
    out.assign(raw.begin(), raw.end());
    return true;
}

static bool writeWhole(const std::wstring& path, const std::wstring& text, std::wstring& status) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    std::string bytes(text.begin(), text.end());
    DWORD lastErr = 0;
    bool aclTried = false;
    // Another component (DNS client, indexing, antivirus) can hold the file for a moment:
    // retry a few times instead of reporting a lost entry.
    for (int attempt = 0; attempt < 6; ++attempt) {
        if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY))
            SetFileAttributesW(path.c_str(), attrs & ~FILE_ATTRIBUTE_READONLY);
        HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            DWORD wrote = 0;
            BOOL ok = WriteFile(h, bytes.data(), (DWORD)bytes.size(), &wrote, nullptr);
            CloseHandle(h);
            if (attrs != INVALID_FILE_ATTRIBUTES) SetFileAttributesW(path.c_str(), attrs);
            if (ok && wrote == bytes.size()) return true;
            status = L"short write to " + path;
            return false;
        }
        lastErr = GetLastError();
        if (lastErr == ERROR_ACCESS_DENIED && !aclTried) {
            aclTried = true;
            std::wstring acl;
            grantAdminFileAccess(path, acl);
            continue;
        }
        if (lastErr != ERROR_SHARING_VIOLATION && lastErr != ERROR_LOCK_VIOLATION &&
            lastErr != ERROR_ACCESS_DENIED)
            break;
        Sleep(60);
    }
    status = L"cannot write " + path + L": " + strerr(lastErr);
    return false;
}

static std::vector<std::wstring> toLines(const std::wstring& text) {
    std::vector<std::wstring> lines;
    std::wstring cur;
    for (wchar_t c : text) {
        if (c == L'\n') { lines.push_back(cur); cur.clear(); }
        else if (c != L'\r') cur.push_back(c);
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

static std::wstring fromLines(const std::vector<std::wstring>& lines) {
    std::wstring out;
    for (const auto& l : lines) { out += l; out += L"\r\n"; }
    return out;
}

static std::wstring lineHost(const std::wstring& line) {
    std::wstring t = trim(line);
    if (t.empty() || t[0] == L'#') return L"";
    size_t sp = t.find_first_of(L" \t");
    if (sp == std::wstring::npos) return L"";
    std::wstring rest = trim(t.substr(sp));
    size_t sp2 = rest.find_first_of(L" \t");
    return lower(sp2 == std::wstring::npos ? rest : rest.substr(0, sp2));
}

// True when the file already maps this name to anything (not just to our address).
static bool hasHost(const std::vector<std::wstring>& lines, const std::wstring& domain) {
    std::wstring want = lower(trim(domain));
    for (const auto& l : lines)
        if (lineHost(l) == want) return true;
    return false;
}

bool hostsHasEntry(const std::wstring& domain) {
    std::wstring text;
    if (!readWhole(hostsFilePath(), text)) return false;
    return hasHost(toLines(text), domain);
}

// Index of the closing marker, or -1 when the block is absent.
static int findBlockEnd(const std::vector<std::wstring>& lines) {
    for (size_t i = 0; i < lines.size(); ++i)
        if (trim(lines[i]) == kBlockEnd) return (int)i;
    return -1;
}

bool execHosts(const Action& a, Journal& j, std::wstring& status) {
    if (a.hosts.empty()) {
        status = L"no host= entries in this action";
        return false;
    }
    std::wstring path = hostsFilePath();
    std::wstring text;
    if (!readWhole(path, text)) {
        status = L"cannot read " + path + L": " + strerr(GetLastError());
        return false;
    }
    std::wstring ip = trim(a.hostIp);
    if (ip.empty()) ip = L"0.0.0.0";

    std::vector<std::wstring> lines = toLines(text);
    int added = 0, present = 0;
    for (const std::wstring& raw : a.hosts) {
        std::wstring domain = trim(raw);
        if (domain.empty()) continue;
        if (hasHost(lines, domain)) { ++present; continue; }

        int end = findBlockEnd(lines);
        if (end < 0) {
            if (!lines.empty() && !trim(lines.back()).empty()) lines.push_back(L"");
            lines.push_back(kBlockBegin);
            lines.push_back(kBlockEnd);
            end = (int)lines.size() - 1;
        }
        lines.insert(lines.begin() + end, ip + L" " + domain);
        j.add({L"hosts", path, domain, ip, L""});
        ++added;
    }

    if (added == 0) {
        status = format(L"%d host(s) already blocked — nothing written", present);
        return true;
    }
    std::wstring err;
    if (!writeWhole(path, fromLines(lines), err)) {
        status = err;
        return false;
    }
    status = format(L"%d host(s) blocked, %d already present (%s)", added, present, path.c_str());
    return true;
}

// Once the last AtlasKit line is gone, take the markers and the blank separator with them
// so the file reads as if AtlasKit had never touched it.
static void pruneEmptyBlock(std::vector<std::wstring>& lines) {
    for (size_t i = 0; i < lines.size(); ++i) {
        if (trim(lines[i]) != kBlockBegin) continue;
        size_t end = (size_t)-1;
        bool hasEntry = false;
        for (size_t k = i + 1; k < lines.size(); ++k) {
            if (trim(lines[k]) == kBlockEnd) { end = k; break; }
            if (!trim(lines[k]).empty()) hasEntry = true;
        }
        if (end == (size_t)-1 || hasEntry) return;
        size_t from = i;
        if (from > 0 && trim(lines[from - 1]).empty()) --from;   // the separator we added
        lines.erase(lines.begin() + from, lines.begin() + end + 1);
        return;
    }
}

// Undo: drop the exact "ip domain" line again, leave everything else alone.
bool removeHostsEntry(const std::wstring& domain, const std::wstring& ip, std::wstring& status) {
    std::wstring path = hostsFilePath();
    std::wstring text;
    if (!readWhole(path, text)) {
        status = L"cannot read " + path;
        return false;
    }
    std::vector<std::wstring> lines = toLines(text);
    std::wstring want = lower(trim(domain));
    std::wstring wantIp = trim(ip);
    size_t before = lines.size();
    for (size_t i = 0; i < lines.size();) {
        bool match = lineHost(lines[i]) == want;
        if (match && !wantIp.empty() && !iStartsWith(trim(lines[i]), wantIp)) match = false;
        if (match) lines.erase(lines.begin() + i);
        else ++i;
    }
    if (lines.size() == before) {
        status = L"entry not present (" + domain + L")";
        return true;
    }
    pruneEmptyBlock(lines);
    std::wstring err;
    if (!writeWhole(path, fromLines(lines), err)) {
        status = err;
        return false;
    }
    status = L"hosts entry removed: " + domain;
    return true;
}

} // namespace ak
