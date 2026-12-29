// SAREVO launcher.
//
// What it does, in order:
//   1. asks for an account and a password
//   2. posts them to our login service over HTTPS
//   3. on success, hands the client the two strings it reads from a pipe
//      (user number at +0x00, a 20-character value at +0x15, block of 0x30)
//   4. starts the client pointed at 127.0.0.1 and relays its connection to the
//      game server, presenting the launch ticket on that connection first
//
// The client-side facts behind 3 and 4 are in docs/02-launcher-and-handoff.md
// with the CShell.dll addresses they came from. Two of them are load-bearing
// here and are easy to break:
//   - each pipe field is at most 20 characters (CShell 0x101553e9, 0x10155419)
//   - the client reads its address from the ServerIP/ServerPort console
//     variables (CShell 0x102738e4, 0x102738f0), which is why +ServerIP and
//     +ServerPort are on its command line.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <bcrypt.h>

#include <cstdio>
#include <string>
#include <vector>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")

#ifndef LAUNCHER_VERSION
#define LAUNCHER_VERSION "dev"
#endif

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------
static std::string WideToUtf8(const std::wstring& w) {
    if (w.empty()) return std::string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring Utf8ToWide(const std::string& s) {
    if (s.empty()) return std::wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static std::wstring Trim(const std::wstring& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

static std::string HexLower(const unsigned char* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s += d[p[i] >> 4];
        s += d[p[i] & 15];
    }
    return s;
}

// ---------------------------------------------------------------------------
// log: one file, and the window
// ---------------------------------------------------------------------------
#define WM_APP_LOG (WM_APP + 1)

static HWND g_hwndLog = nullptr;
static HWND g_hwndMain = nullptr;

static volatile LONG g_busy = 0;       // the sign-in button is disabled while set
static volatile LONG g_stopRelay = 0;  // set when the client exits or the window closes
static CRITICAL_SECTION g_logCs;
static std::wstring g_logPath;

// Initialised before wWinMain runs, so LogLine is safe from the very first call.
struct LogCsInit {
    LogCsInit() { InitializeCriticalSection(&g_logCs); }
};
static LogCsInit g_logCsInit;

static void LogLine(const std::wstring& text) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t stamp[32];
    swprintf_s(stamp, L"%02d:%02d:%02d ", st.wHour, st.wMinute, st.wSecond);
    std::wstring line = stamp + text;

    {
        EnterCriticalSection(&g_logCs);
        HANDLE h = CreateFileW(g_logPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr,
                               OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            std::string utf8 = WideToUtf8(line) + "\r\n";
            DWORD written = 0;
            WriteFile(h, utf8.data(), (DWORD)utf8.size(), &written, nullptr);
            CloseHandle(h);
        }
        LeaveCriticalSection(&g_logCs);
    }

    if (g_hwndMain != nullptr) {
        PostMessageW(g_hwndMain, WM_APP_LOG, 0, (LPARAM)new std::wstring(line));
    }
}

// ---------------------------------------------------------------------------
// config: launcher.ini next to the exe
// ---------------------------------------------------------------------------
struct Config {
    std::wstring loginUrl;      // https://host:port/api/launch
    std::wstring gameExe;       // absolute path
    std::wstring gameDir;       // working directory
    bool allowHttp = false;     // only for a local test
};

static std::wstring ExeDir() {
    wchar_t path[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path, n);
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring(L".") : p.substr(0, slash);
}

static bool LoadConfig(Config& cfg, std::wstring& err) {
    const std::wstring dir = ExeDir();
    const std::wstring ini = dir + L"\\launcher.ini";

    cfg.gameExe = dir + L"\\SuddenAttackFinal.exe";
    cfg.gameDir = dir;

    HANDLE h = CreateFileW(ini.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = L"launcher.ini is missing next to the launcher.";
        return false;
    }
    std::string raw;
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof buf, &got, nullptr) && got > 0) raw.append(buf, got);
    CloseHandle(h);

    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF)
        raw.erase(0, 3);

    std::wstring text = Utf8ToWide(raw);
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find(L'\n', pos);
        if (nl == std::wstring::npos) nl = text.size();
        std::wstring line = Trim(text.substr(pos, nl - pos));
        pos = nl + 1;
        if (line.empty() || line[0] == L'#' || line[0] == L';') continue;
        size_t eq = line.find(L'=');
        if (eq == std::wstring::npos) continue;
        std::wstring key = Trim(line.substr(0, eq));
        std::wstring val = Trim(line.substr(eq + 1));
        if (key == L"login_url") {
            cfg.loginUrl = val;
        } else if (key == L"game_exe") {
            if (!val.empty()) {
                if (val.size() > 2 && val[1] == L':') cfg.gameExe = val;   // absolute
                else cfg.gameExe = dir + L"\\" + val;
            }
        } else if (key == L"game_dir") {
            cfg.gameDir = val.empty() ? dir : (val.size() > 2 && val[1] == L':' ? val : dir + L"\\" + val);
        } else if (key == L"allow_http") {
            cfg.allowHttp = (val == L"1" || val == L"true" || val == L"yes");
        }
    }

    if (cfg.loginUrl.empty()) {
        err = L"launcher.ini has no login_url.";
        return false;
    }
    if (!cfg.allowHttp && cfg.loginUrl.rfind(L"https://", 0) != 0) {
        err = L"login_url must start with https:// (set allow_http=1 only for a local test).";
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// HTTP POST, no redirects followed on purpose
// ---------------------------------------------------------------------------
static bool HttpPost(const std::wstring& url, const std::string& body, std::string& response,
                     int& status, std::wstring& err) {
    response.clear();
    status = 0;

    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.dwSchemeLength = (DWORD)-1;
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(url.c_str(), (DWORD)url.size(), 0, &uc)) {
        err = L"login_url is not a usable URL.";
        return false;
    }
    const std::wstring host(uc.lpszHostName, uc.dwHostNameLength);
    std::wstring path(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.dwExtraInfoLength > 0) path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);

    const std::wstring agent = std::wstring(L"SAREVO-Launcher/") + Utf8ToWide(LAUNCHER_VERSION);
    HINTERNET session = WinHttpOpen(agent.c_str(),
                                    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        err = L"WinHttpOpen failed.";
        return false;
    }
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 15000);

    HINTERNET conn = WinHttpConnect(session, host.c_str(), uc.nPort, 0);
    if (conn == nullptr) {
        err = L"Could not reach the sign-in server.";
        WinHttpCloseHandle(session);
        return false;
    }

    const DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET req = WinHttpOpenRequest(conn, L"POST", path.c_str(), nullptr,
                                       WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (req == nullptr) {
        err = L"Could not build the sign-in request.";
        WinHttpCloseHandle(conn);
        WinHttpCloseHandle(session);
        return false;
    }

    const wchar_t* headers =
        L"Content-Type: application/x-www-form-urlencoded\r\n"
        L"Accept: application/json\r\n"
        L"Accept-Language: ar, en\r\n";
    BOOL ok = WinHttpSendRequest(req, headers, (DWORD)-1L,
                                 (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0);
    if (ok) ok = WinHttpReceiveResponse(req, nullptr);

    if (ok) {
        DWORD code = 0, len = sizeof code;
        WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                            WINHTTP_HEADER_NAME_BY_INDEX, &code, &len, WINHTTP_NO_HEADER_INDEX);
        status = (int)code;
        for (;;) {
            DWORD avail = 0;
            if (!WinHttpQueryDataAvailable(req, &avail) || avail == 0) break;
            std::string chunk(avail, '\0');
            DWORD read = 0;
            if (!WinHttpReadData(req, &chunk[0], avail, &read) || read == 0) break;
            chunk.resize(read);
            response += chunk;
            if (response.size() > 64 * 1024) break;
        }
    } else {
        err = L"Could not reach the sign-in server.";
    }

    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(session);
    return ok ? true : false;
}

// ---------------------------------------------------------------------------
// just enough JSON for our own response
// ---------------------------------------------------------------------------
static bool JsonFind(const std::string& body, const char* key, size_t& at) {
    const std::string needle = std::string("\"") + key + "\"";
    size_t p = body.find(needle);
    if (p == std::string::npos) return false;
    p = body.find(':', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    while (p < body.size() && (body[p] == ' ' || body[p] == '\t' || body[p] == '\r' || body[p] == '\n')) ++p;
    at = p;
    return true;
}

static bool JsonString(const std::string& body, const char* key, std::string& out) {
    size_t p = 0;
    if (!JsonFind(body, key, p)) return false;
    if (p >= body.size() || body[p] != '"') return false;
    ++p;
    out.clear();
    while (p < body.size() && body[p] != '"') {
        if (body[p] == '\\' && p + 1 < body.size()) {
            ++p;
            switch (body[p]) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                default: out += body[p]; break;
            }
            ++p;
        } else {
            out += body[p++];
        }
    }
    return true;
}

static bool JsonInt(const std::string& body, const char* key, long long& out) {
    size_t p = 0;
    if (!JsonFind(body, key, p)) return false;
    bool neg = false;
    if (p < body.size() && body[p] == '-') { neg = true; ++p; }
    long long v = 0;
    bool any = false;
    while (p < body.size() && body[p] >= '0' && body[p] <= '9') { v = v * 10 + (body[p] - '0'); ++p; any = true; }
    if (!any) return false;
    out = neg ? -v : v;
    return true;
}

static std::string UrlEncode(const std::string& in) {
    static const char* d = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : in) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
            out += (char)c;
        } else {
            out += '%';
            out += d[c >> 4];
            out += d[c & 15];
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// relay: the client talks to us on 127.0.0.1, we talk to the game server and
// present the launch ticket on that connection before any client byte
// ---------------------------------------------------------------------------
static bool SendAll(SOCKET s, const char* data, int len) {
    int sent = 0;
    while (sent < len) {
        int n = send(s, data + sent, len - sent, 0);
        if (n <= 0) return false;
        sent += n;
    }
    return true;
}

static bool RecvLine(SOCKET s, std::string& line, int timeoutMs) {
    line.clear();
    const DWORD deadline = GetTickCount() + (DWORD)timeoutMs;
    for (;;) {
        DWORD left = 0;
        DWORD now = GetTickCount();
        if ((int)(deadline - now) <= 0) return false;
        left = deadline - now;

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s, &rfds);
        timeval tv;
        tv.tv_sec = (long)(left / 1000);
        tv.tv_usec = (long)((left % 1000) * 1000);
        int r = select(0, &rfds, nullptr, nullptr, &tv);
        if (r <= 0) return false;

        char c = 0;
        int n = recv(s, &c, 1, 0);
        if (n <= 0) return false;
        if (c == '\n') return true;
        line += c;
        if (line.size() > 128) return false;
    }
}

static SOCKET ConnectWithTimeout(const std::string& host, int port, int timeoutMs, std::wstring& err) {
    addrinfo hints;
    ZeroMemory(&hints, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;

    char portText[16];
    sprintf_s(portText, "%d", port);

    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), portText, &hints, &res) != 0 || res == nullptr) {
        err = L"Could not resolve the game server address.";
        return INVALID_SOCKET;
    }

    SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (s == INVALID_SOCKET) {
        freeaddrinfo(res);
        err = L"Could not open a socket.";
        return INVALID_SOCKET;
    }

    u_long nonBlocking = 1;
    ioctlsocket(s, FIONBIO, &nonBlocking);
    int rc = connect(s, res->ai_addr, (int)res->ai_addrlen);
    freeaddrinfo(res);

    if (rc != 0) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) {
            closesocket(s);
            err = L"Could not reach the game server.";
            return INVALID_SOCKET;
        }
        fd_set wfds, efds;
        FD_ZERO(&wfds);
        FD_ZERO(&efds);
        FD_SET(s, &wfds);
        FD_SET(s, &efds);
        timeval tv;
        tv.tv_sec = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        int r = select(0, nullptr, &wfds, &efds, &tv);
        if (r <= 0) {
            closesocket(s);
            err = L"The game server did not answer.";
            return INVALID_SOCKET;
        }
        int soErr = 0;
        int len = sizeof soErr;
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&soErr, &len);
        if (soErr != 0) {
            closesocket(s);
            err = L"The game server refused the connection.";
            return INVALID_SOCKET;
        }
    }

    nonBlocking = 0;
    ioctlsocket(s, FIONBIO, &nonBlocking);
    return s;
}

static void Pump(SOCKET a, SOCKET b) {
    char buf[16384];
    for (;;) {
        if (g_stopRelay != 0) break;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(a, &rfds);
        FD_SET(b, &rfds);
        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        int r = select(0, &rfds, nullptr, nullptr, &tv);
        if (r < 0) break;
        if (r == 0) continue;

        if (FD_ISSET(a, &rfds)) {
            int n = recv(a, buf, sizeof buf, 0);
            if (n <= 0) break;
            if (!SendAll(b, buf, n)) break;
        }
        if (FD_ISSET(b, &rfds)) {
            int n = recv(b, buf, sizeof buf, 0);
            if (n <= 0) break;
            if (!SendAll(a, buf, n)) break;
        }
    }
    shutdown(a, SD_BOTH);
    shutdown(b, SD_BOTH);
}

struct RelayTarget {
    std::string host;
    int port = 0;
    std::string ticket;   // empty: this listener does not present a ticket
};

static void HandleConnection(SOCKET client, const RelayTarget& target) {
    std::wstring err;
    SOCKET server = ConnectWithTimeout(target.host, target.port,
                                       8000, err);
    if (server == INVALID_SOCKET) {
        LogLine(L"relay: " + err);
        closesocket(client);
        return;
    }
    LogLine(L"relay: connected to " + Utf8ToWide(target.host) + L":" + std::to_wstring(target.port));

    if (!target.ticket.empty()) {
        const std::string frame = "RVPA 1 " + target.ticket + "\n";
        if (!SendAll(server, frame.data(), (int)frame.size())) {
            LogLine(L"relay: could not send the ticket to the game server");
            closesocket(server);
            closesocket(client);
            return;
        }
        std::string reply;
        if (RecvLine(server, reply, 5000)) {
            LogLine(L"relay: game server answered \"" + Utf8ToWide(reply) + L"\"");
        } else {
            LogLine(L"relay: no answer to the ticket within 5 seconds");
        }
    } else {
        LogLine(L"relay: secondary connection (port+1), no ticket");
    }

    Pump(client, server);
    closesocket(server);
    closesocket(client);
    LogLine(L"relay: connection closed");
}

struct ConnArg {
    SOCKET client;
    RelayTarget target;
};

static DWORD WINAPI ConnThreadProc(LPVOID param) {
    ConnArg* a = static_cast<ConnArg*>(param);
    HandleConnection(a->client, a->target);
    delete a;
    return 0;
}

struct AcceptArg {
    SOCKET listen;
    RelayTarget target;
};

static DWORD WINAPI AcceptThreadProc(LPVOID param) {
    AcceptArg* arg = static_cast<AcceptArg*>(param);
    const SOCKET listen = arg->listen;
    const RelayTarget target = arg->target;
    delete arg;

    for (;;) {
        if (g_stopRelay != 0) return 0;
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen, &rfds);
        timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        int r = select(0, &rfds, nullptr, nullptr, &tv);
        if (r <= 0) continue;

        SOCKET client = accept(listen, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;
        LogLine(L"relay: the client connected");
        auto* arg = new ConnArg{client, target};
        HANDLE h = CreateThread(nullptr, 0, ConnThreadProc, arg, 0, nullptr);
        if (h != nullptr) CloseHandle(h);
        else { closesocket(client); delete arg; }
    }
}

// Binds 127.0.0.1 on an ephemeral port, and the next port if it is free (the
// client also opens ServerPort+1 for its connection-type check).
static bool BindRelay(int& port, SOCKET& main_, SOCKET& plus, std::wstring& err) {
    main_ = INVALID_SOCKET;
    plus = INVALID_SOCKET;
    for (int attempt = 0; attempt < 8; ++attempt) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) break;

        sockaddr_in addr;
        ZeroMemory(&addr, sizeof addr);
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(s, (sockaddr*)&addr, sizeof addr) != 0 || listen(s, 8) != 0) {
            closesocket(s);
            continue;
        }

        sockaddr_in bound;
        int len = sizeof bound;
        getsockname(s, (sockaddr*)&bound, &len);
        const int p = ntohs(bound.sin_port);

        SOCKET s2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr2 = addr;
        addr2.sin_port = htons((u_short)(p + 1));
        if (s2 != INVALID_SOCKET && bind(s2, (sockaddr*)&addr2, sizeof addr2) == 0 && listen(s2, 8) == 0) {
            main_ = s;
            plus = s2;
            port = p;
            return true;
        }
        if (s2 != INVALID_SOCKET) closesocket(s2);
        closesocket(s);
    }
    err = L"Could not open a local port for the client.";
    return false;
}

// ---------------------------------------------------------------------------
// the pipe block and the client process
// ---------------------------------------------------------------------------
static bool StartClient(const Config& cfg, const std::string& userNo, const std::string& field2,
                        int localPort, PROCESS_INFORMATION& pi, std::wstring& err) {
    ZeroMemory(&pi, sizeof pi);

    // The client refuses a field of 21 characters or more (CShell 0x101553e9,
    // 0x10155419), so this is checked before anything is created.
    if (userNo.empty() || userNo.size() > 20) {
        err = L"The user number does not fit the 20 characters the client accepts.";
        return false;
    }
    if (field2.size() != 20) {
        err = L"Internal: the second pipe field must be exactly 20 characters.";
        return false;
    }

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof sa;
    sa.lpSecurityDescriptor = nullptr;
    sa.bInheritHandle = TRUE;

    HANDLE hRead = INVALID_HANDLE_VALUE, hWrite = INVALID_HANDLE_VALUE;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        err = L"Could not create the sign-in pipe.";
        return false;
    }
    // Only the read end is inherited; the write end stays ours.
    SetHandleInformation(hWrite, HANDLE_FLAG_INHERIT, 0);

    unsigned char block[0x30];
    ZeroMemory(block, sizeof block);
    memcpy(block + 0x00, userNo.data(), userNo.size());          // user number, decimal ASCII
    memcpy(block + 0x15, field2.data(), field2.size());          // second field, exactly 20 chars

    DWORD written = 0;
    BOOL wrote = WriteFile(hWrite, block, (DWORD)sizeof block, &written, nullptr);
    SecureZeroMemory(block, sizeof block);

    if (!wrote || written != (DWORD)sizeof block) {
        err = L"Could not pass the sign-in to the game.";
        CloseHandle(hRead);
        CloseHandle(hWrite);
        return false;
    }
    CloseHandle(hWrite);

    // Exactly one inherited handle: the read end of the pipe.
    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
    auto* attrs = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    bool attrsReady = false;
    bool started = false;
    if (attrs != nullptr && InitializeProcThreadAttributeList(attrs, 1, 0, &attrSize)) {
        attrsReady = true;
    }
    if (attrsReady &&
        UpdateProcThreadAttribute(attrs, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                  &hRead, sizeof(HANDLE), nullptr, nullptr)) {
        STARTUPINFOEXW si;
        ZeroMemory(&si, sizeof si);
        si.StartupInfo.cb = sizeof si;
        si.lpAttributeList = attrs;

        wchar_t portText[16];
        swprintf_s(portText, L"%d", localPort);

        std::wstring cmd = L"\"" + cfg.gameExe + L"\""
                           L" +LoginPipe " + std::to_wstring((unsigned long long)(uintptr_t)hRead) +
                           L" +UserNO " + Utf8ToWide(userNo) +
                           L" +GM 1 +ServerIP 127.0.0.1 +ServerPort " + portText;

        LogLine(L"starting the client with: " + cmd);

        std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
        cmdBuf.push_back(L'\0');

        started = CreateProcessW(cfg.gameExe.c_str(), cmdBuf.data(), nullptr, nullptr, TRUE,
                                 EXTENDED_STARTUPINFO_PRESENT, nullptr, cfg.gameDir.c_str(),
                                 &si.StartupInfo, &pi) != 0;
        if (!started) {
            wchar_t msg[256];
            swprintf_s(msg, L"CreateProcessW failed, error %lu", GetLastError());
            err = msg;
        }
    } else {
        err = L"Could not prepare the client's startup.";
    }

    if (attrs != nullptr) {
        if (attrsReady) DeleteProcThreadAttributeList(attrs);
        HeapFree(GetProcessHeap(), 0, attrs);
    }
    CloseHandle(hRead);

    if (!started && pi.hProcess != nullptr) {
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    return started;
}

// ---------------------------------------------------------------------------
// the window
// ---------------------------------------------------------------------------
#define ID_ACCOUNT   1001
#define ID_PASSWORD  1002
#define ID_SIGNIN    1003
#define ID_STATUS    1004
#define ID_LOG       1005
#define WM_APP_STATUS (WM_APP + 2)
#define WM_APP_CLEAR_PW (WM_APP + 3)

// Arabic labels, written as escapes so the source stays ASCII.
static const wchar_t* S_ACCOUNT   = L"\u0627\u0644\u062d\u0633\u0627\u0628";                       // الحساب
static const wchar_t* S_PASSWORD  = L"\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631"; // كلمة المرور
static const wchar_t* S_SIGNIN    = L"\u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644"; // تسجيل الدخول
static const wchar_t* S_IDLE      = L"\u062c\u0627\u0647\u0632";                                   // جاهز
static const wchar_t* S_WORKING   = L"\u062c\u0627\u0631\u064a \u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644..."; // جاري تسجيل الدخول...
static const wchar_t* S_STARTING  = L"\u062c\u0627\u0631\u064a \u062a\u0634\u063a\u064a\u0644 \u0627\u0644\u0644\u0639\u0628\u0629...";   // جاري تشغيل اللعبة...
static const wchar_t* S_RUNNING   = L"\u0627\u0644\u0644\u0639\u0628\u0629 \u0634\u063a\u0627\u0644\u0629"; // اللعبة شغالة
static const wchar_t* S_FAILED    = L"\u062a\u0639\u0630\u0631 \u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644";      // تعذر تسجيل الدخول
static const wchar_t* S_GAME_FAILED = L"\u062a\u0639\u0630\u0631 \u062a\u0634\u063a\u064a\u0644 \u0627\u0644\u0644\u0639\u0628\u0629";      // تعذر تشغيل اللعبة
static const wchar_t* S_NO_SERVER = L"\u062a\u0639\u0630\u0631 \u0627\u0644\u0627\u062a\u0635\u0627\u0644 \u0628\u0627\u0644\u0633\u064a\u0631\u0641\u0631"; // تعذر الاتصال بالسيرفر

static Config g_cfg;

static HFONT g_font = nullptr;
static HFONT g_fontBig = nullptr;
static HWND g_hwndTitle = nullptr;

static void SetStatus(const wchar_t* text) {
    if (g_hwndMain) PostMessageW(g_hwndMain, WM_APP_STATUS, 0, (LPARAM)new std::wstring(text));
}

static void SetBusy(bool busy) {
    InterlockedExchange(&g_busy, busy ? 1 : 0);
    if (g_hwndMain) EnableWindow(GetDlgItem(g_hwndMain, ID_SIGNIN), busy ? FALSE : TRUE);
}

static void SignInWorker(std::wstring account, std::wstring password) {
    const std::string accU8 = WideToUtf8(account);
    std::string pwU8 = WideToUtf8(password);
    SecureZeroMemory(password.data(), password.size() * sizeof(wchar_t));

    std::string body = "account=" + UrlEncode(accU8) + "&password=" + UrlEncode(pwU8);
    if (!pwU8.empty()) SecureZeroMemory(&pwU8[0], pwU8.size());

    std::string response;
    int status = 0;
    std::wstring err;
    LogLine(L"signing in as " + account);
    const bool reachable = HttpPost(g_cfg.loginUrl, body, response, status, err);
    if (!body.empty()) SecureZeroMemory(&body[0], body.size());

    if (!reachable) {
        LogLine(L"sign-in failed: " + err);
        SetStatus(S_NO_SERVER);
        SetBusy(false);
        return;
    }

    // The player reads "message" (Arabic, from the service). The log keeps the
    // stable code and the English text, which are for us.
    std::string message, messageEn, code;
    JsonString(response, "message", message);
    JsonString(response, "message_en", messageEn);
    JsonString(response, "code", code);
    if (message.empty()) message = "\u062a\u0639\u0630\u0631 \u062a\u0633\u062c\u064a\u0644 \u0627\u0644\u062f\u062e\u0648\u0644";  // تعذر تسجيل الدخول
    if (messageEn.empty()) messageEn = "sign-in refused";

    if (status != 200) {
        LogLine(L"sign-in refused (HTTP " + std::to_wstring(status) + L", " + Utf8ToWide(code) +
                L"): " + Utf8ToWide(messageEn));
        SetStatus(Utf8ToWide(message).c_str());
        SetBusy(false);
        return;
    }

    std::string userNo, ticket, gameHost;
    long long gamePort = 0, expiresIn = 0;
    if (!JsonString(response, "user_no", userNo) || !JsonString(response, "ticket", ticket) ||
        !JsonString(response, "game_host", gameHost) || !JsonInt(response, "game_port", gamePort) ||
        userNo.empty() || ticket.size() != 64 || gamePort <= 0 || gamePort > 65535) {
        LogLine(L"sign-in answered 200 but the response is not usable");
        SetStatus(S_FAILED);
        SetBusy(false);
        return;
    }
    JsonInt(response, "expires_in", expiresIn);
    LogLine(L"signed in, user_no " + Utf8ToWide(userNo) + L", ticket valid " +
            std::to_wstring(expiresIn) + L"s, game " + Utf8ToWide(gameHost) + L":" +
            std::to_wstring(gamePort));

    // the second pipe field: 20 characters, random per launch
    unsigned char rnd[10];
    std::string field2;
    if (BCryptGenRandom(nullptr, rnd, sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0)
        field2 = HexLower(rnd, sizeof rnd);
    else
        field2 = "00000000000000000000";

    int localPort = 0;
    SOCKET listenMain = INVALID_SOCKET, listenPlus = INVALID_SOCKET;
    if (!BindRelay(localPort, listenMain, listenPlus, err)) {
        LogLine(L"relay: " + err);
        SetStatus(S_FAILED);
        SetBusy(false);
        return;
    }
    LogLine(L"relay: listening on 127.0.0.1:" + std::to_wstring(localPort) +
            (listenPlus != INVALID_SOCKET ? L" (and the next port)" : L""));

    InterlockedExchange(&g_stopRelay, 0);
    RelayTarget mainTarget{gameHost, (int)gamePort, ticket};
    RelayTarget plusTarget{gameHost, (int)gamePort + 1, std::string()};

    auto* a1 = new AcceptArg{listenMain, mainTarget};
    HANDLE h1 = CreateThread(nullptr, 0, AcceptThreadProc, a1, 0, nullptr);
    if (h1 != nullptr) CloseHandle(h1); else { delete a1; }
    if (listenPlus != INVALID_SOCKET) {
        auto* a2 = new AcceptArg{listenPlus, plusTarget};
        HANDLE h2 = CreateThread(nullptr, 0, AcceptThreadProc, a2, 0, nullptr);
        if (h2 != nullptr) CloseHandle(h2); else { delete a2; }
    }

    SetStatus(S_STARTING);
    PROCESS_INFORMATION pi;
    if (!StartClient(g_cfg, userNo, field2, localPort, pi, err)) {
        LogLine(L"could not start the client: " + err);
        SetStatus(S_GAME_FAILED);
        InterlockedExchange(&g_stopRelay, 1);
        closesocket(listenMain);
        if (listenPlus != INVALID_SOCKET) closesocket(listenPlus);
        SetBusy(false);
        return;
    }

    LogLine(L"client started, pid " + std::to_wstring(pi.dwProcessId));
    SetStatus(S_RUNNING);
    if (g_hwndMain) PostMessageW(g_hwndMain, WM_APP_CLEAR_PW, 0, 0);

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exitCode = 0;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);

    InterlockedExchange(&g_stopRelay, 1);
    closesocket(listenMain);
    if (listenPlus != INVALID_SOCKET) closesocket(listenPlus);

    LogLine(L"the client exited (" + std::to_wstring(exitCode) + L")");
    SetStatus(S_IDLE);
    SetBusy(false);
}

struct SignInArg {
    std::wstring account;
    std::wstring password;
};

static DWORD WINAPI SignInThreadProc(LPVOID param) {
    SignInArg* a = static_cast<SignInArg*>(param);
    SignInWorker(a->account, a->password);
    delete a;
    return 0;
}

static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE: {
            const int margin = 18;
            const int labelW = 110;
            const int fieldX = margin + labelW;
            const int fieldW = 340;

            g_hwndTitle = CreateWindowW(L"STATIC", L"SAREVO", WS_CHILD | WS_VISIBLE,
                                        margin, 14, 420, 34, hwnd, nullptr, nullptr, nullptr);

            CreateWindowW(L"STATIC", S_ACCOUNT, WS_CHILD | WS_VISIBLE | SS_LEFT,
                          margin, 64, labelW, 24, hwnd, nullptr, nullptr, nullptr);
            CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
                          fieldX, 62, fieldW, 26, hwnd, (HMENU)ID_ACCOUNT, nullptr, nullptr);

            CreateWindowW(L"STATIC", S_PASSWORD, WS_CHILD | WS_VISIBLE | SS_LEFT,
                          margin, 100, labelW, 24, hwnd, nullptr, nullptr, nullptr);
            CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL | ES_PASSWORD,
                          fieldX, 98, fieldW, 26, hwnd, (HMENU)ID_PASSWORD, nullptr, nullptr);

            CreateWindowW(L"BUTTON", S_SIGNIN, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                          fieldX, 136, 160, 32, hwnd, (HMENU)ID_SIGNIN, nullptr, nullptr);

            CreateWindowW(L"STATIC", S_IDLE, WS_CHILD | WS_VISIBLE | SS_LEFT,
                          margin, 182, 420, 24, hwnd, (HMENU)ID_STATUS, nullptr, nullptr);

            g_hwndLog = CreateWindowW(L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_BORDER |
                                      ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                                      margin, 212, 464, 220, hwnd, (HMENU)ID_LOG, nullptr, nullptr);

            if (g_font != nullptr) {
                EnumChildWindows(hwnd, [](HWND child, LPARAM f) -> BOOL {
                    SendMessageW(child, WM_SETFONT, (WPARAM)f, TRUE);
                    return TRUE;
                }, (LPARAM)g_font);
            }
            if (g_fontBig != nullptr && g_hwndTitle != nullptr)
                SendMessageW(g_hwndTitle, WM_SETFONT, (WPARAM)g_fontBig, TRUE);
            return 0;
        }

        case WM_APP_LOG: {
            auto* line = (std::wstring*)lp;
            if (g_hwndLog != nullptr && line != nullptr) {
                std::wstring text = *line + L"\r\n";
                int len = GetWindowTextLengthW(g_hwndLog);
                SendMessageW(g_hwndLog, EM_SETSEL, (WPARAM)len, (LPARAM)len);
                SendMessageW(g_hwndLog, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());
                SendMessageW(g_hwndLog, EM_SCROLLCARET, 0, 0);
            }
            delete line;
            return 0;
        }

        case WM_APP_STATUS: {
            auto* text = (std::wstring*)lp;
            if (text != nullptr) {
                SetWindowTextW(GetDlgItem(hwnd, ID_STATUS), text->c_str());
                delete text;
            }
            return 0;
        }

        case WM_SHOWWINDOW:
            // The account field is where the player starts. Tab then walks
            // account -> password -> button, which is the order they were created.
            if (wp != FALSE) {
                HWND acc = GetDlgItem(hwnd, ID_ACCOUNT);
                if (acc != nullptr) {
                    SetFocus(acc);
                    return FALSE;
                }
            }
            break;

        case WM_APP_CLEAR_PW:
            SetDlgItemTextW(hwnd, ID_PASSWORD, L"");
            return 0;

        case WM_COMMAND:
            if (LOWORD(wp) == ID_SIGNIN && HIWORD(wp) == BN_CLICKED) {
                if (g_busy != 0) return 0;

                wchar_t account[256] = {0};
                wchar_t password[256] = {0};
                GetDlgItemTextW(hwnd, ID_ACCOUNT, account, 256);
                GetDlgItemTextW(hwnd, ID_PASSWORD, password, 256);

                std::wstring acc = Trim(account);
                if (acc.empty()) {
                    SetStatus(S_FAILED);
                    LogLine(L"no account typed");
                    return 0;
                }

                SetBusy(true);
                SetStatus(S_WORKING);
                auto* arg = new SignInArg{acc, std::wstring(password)};
                SecureZeroMemory(password, sizeof password);
                HANDLE h = CreateThread(nullptr, 0, SignInThreadProc, arg, 0, nullptr);
                if (h != nullptr) CloseHandle(h);
                else { delete arg; SetBusy(false); SetStatus(S_FAILED); }
                return 0;
            }
            break;

        case WM_CLOSE:
            InterlockedExchange(&g_stopRelay, 1);
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    SetProcessDPIAware();

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxW(nullptr, L"Winsock could not start.", L"SAREVO", MB_ICONERROR);
        return 1;
    }

    g_logPath = ExeDir() + L"\\launcher.log";
    LogLine(std::wstring(L"launcher ") + Utf8ToWide(LAUNCHER_VERSION) + L" starting");

    std::wstring cfgErr;
    if (!LoadConfig(g_cfg, cfgErr)) {
        LogLine(L"configuration: " + cfgErr);
        MessageBoxW(nullptr, cfgErr.c_str(), L"SAREVO", MB_ICONERROR);
        return 1;
    }
    LogLine(L"login service: " + g_cfg.loginUrl);
    LogLine(L"game executable: " + g_cfg.gameExe);

    g_font = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                         DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
    g_fontBig = CreateFontW(-26, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                            DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");

    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"SAREVOLauncher";
    RegisterClassExW(&wc);

    // WS_EX_LAYOUTRTL: the labels are Arabic and the whole window reads right to left.
    g_hwndMain = CreateWindowExW(WS_EX_LAYOUTRTL, L"SAREVOLauncher", L"SAREVO",
                                 WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                                 CW_USEDEFAULT, CW_USEDEFAULT, 520, 480,
                                 nullptr, nullptr, inst, nullptr);
    if (g_hwndMain == nullptr) {
        MessageBoxW(nullptr, L"The window could not be created.", L"SAREVO", MB_ICONERROR);
        return 1;
    }

    ShowWindow(g_hwndMain, show);
    UpdateWindow(g_hwndMain);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    InterlockedExchange(&g_stopRelay, 1);
    WSACleanup();
    return 0;
}
