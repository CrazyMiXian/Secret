// ClientMain.cpp —— Win32 图形界面（安全即时通信客户端）
//
// 界面层的职责被刻意压到最小：只负责「收集用户输入」与「显示已解密的消息」，
// 完全不碰密码学。所有密钥、签名、加解密都在 SecureClient 里完成。
//
// 与 v0.5 的差别：
//   * 登录需要口令（口令同时用于解锁本地加密私钥文件）；
//   * 增加「注册」按钮：首次使用时在本地生成 SM2 密钥对并上传公钥；
//   * 消息区显示的是解密后的明文，但状态栏会显示公钥指纹与群密钥版本，
//     并统计「已拦截的重放/篡改消息」条数；
//   * 「查历史」改为查本地加密历史库（服务器已经看不到明文，无法再提供检索）。
#include "client/ClientMain.h"

#include "common/WindowsHeader.h"  // 必须最先：统一 winsock2/windows 的包含顺序
#include <commdlg.h>
#include <commctrl.h>

#include <cstdio>
#include <string>
#include <vector>

#include "client/ClientSettings.h"
#include "client/SecureClient.h"
#include "common/Logger.h"
#include "common/Text.h"
#include "common/Version.h"

namespace pegion {

namespace {

// 控件 ID
enum : int {
    IDC_EDIT_HOST = 1001,
    IDC_EDIT_PORT = 1002,
    IDC_EDIT_NICK = 1003,
    IDC_BTN_CONNECT = 1004,
    IDC_BTN_DISCONNECT = 1005,
    IDC_LIST_USERS = 1006,
    IDC_EDIT_LOG = 1007,
    IDC_EDIT_INPUT = 1008,
    IDC_BTN_SEND = 1009,
    IDC_COMBO_TARGET = 1010,
    IDC_BTN_FILE = 1011,
    IDC_BTN_HISTORY = 1012,
    IDC_STATIC_STATUS = 1013,
    IDC_BTN_REFRESH = 1014,
    IDC_PROGRESS = 1015,
    IDC_STATIC_PROGRESS = 1016,
    IDC_EDIT_PASSWORD = 1017,
    IDC_BTN_REGISTER = 1018,
    IDC_STATIC_SECURITY = 1019
};

// 自定义消息：把接收线程的事件投递到界面线程
constexpr UINT WM_APP_AUTHRESULT = WM_APP + 1;    // lParam = new AuthEvent
constexpr UINT WM_APP_USERLIST = WM_APP + 2;      // lParam = new UserListEvent
constexpr UINT WM_APP_DISCONNECTED = WM_APP + 3;  // 无参数
constexpr UINT WM_APP_FILEPROGRESS = WM_APP + 4;  // lParam = new FileProgress
constexpr UINT WM_APP_MESSAGE = WM_APP + 5;       // lParam = new ChatMessage
constexpr UINT WM_APP_SECEVENT = WM_APP + 6;      // lParam = new SecurityEvent
constexpr UINT WM_APP_OFFLINECOUNT = WM_APP + 7;  // wParam = 条数
constexpr UINT WM_APP_NOTICE = WM_APP + 8;        // lParam = new std::string
constexpr UINT WM_APP_REGISTERRESULT = WM_APP + 9;  // lParam = new AuthEvent（注册结果）

constexpr UINT_PTR kHeartbeatTimerId = 1;
constexpr int kHeartbeatIntervalMs = 15000;

struct AuthEvent {
    uint8_t result = 0;
    std::string text;
};

struct UserListEvent {
    std::vector<PeerInfo> peers;
    uint32_t epoch = 0;
    std::string holder;
};

struct GuiState {
    HWND hwnd = nullptr;
    SecureClient client;
    bool loggedIn = false;
    std::string nick;
    std::vector<std::string> onlineUsers;
    int logLines = 0;  // 消息区当前行数，用于超长时裁剪
    // 本次连接使用的地址，登录成功后写入配置文件供下次启动回填
    std::string connectHost;
    int connectPort = 0;
    uint32_t groupEpoch = 0;
    std::string groupHolder;
};

GuiState g;

// 消息区最多保留的行数：超过后丢掉最早的一半，避免长会话越用越慢
constexpr int kMaxLogLines = 3000;

// ---------------------------------------------------------------------------
// 小工具
// ---------------------------------------------------------------------------
std::wstring NowText() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t buf[16] = {0};
    swprintf_s(buf, L"%02d:%02d:%02d", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

void TrimLogIfNeeded(HWND edit) {
    if (g.logLines <= kMaxLogLines) return;
    const int len = GetWindowTextLengthW(edit);
    if (len <= 0) return;

    std::wstring all(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(edit, &all[0], len + 1);
    all.resize(static_cast<size_t>(len));

    int toDrop = g.logLines - kMaxLogLines / 2;
    size_t pos = 0;
    while (toDrop > 0 && pos < all.size()) {
        if (all[pos] == L'\n') --toDrop;
        ++pos;
    }
    all.erase(0, pos);
    SetWindowTextW(edit, all.c_str());
    g.logLines = kMaxLogLines / 2 + 1;
}

void AppendLog(const std::wstring& line) {
    HWND edit = GetDlgItem(g.hwnd, IDC_EDIT_LOG);
    if (edit == nullptr) return;
    TrimLogIfNeeded(edit);
    const std::wstring text = L"[" + NowText() + L"] " + line + L"\r\n";
    const int len = GetWindowTextLengthW(edit);
    SendMessageW(edit, EM_SETSEL, static_cast<WPARAM>(len), static_cast<LPARAM>(len));
    SendMessageW(edit, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
    SendMessageW(edit, EM_SCROLLCARET, 0, 0);
    ++g.logLines;
}

void AppendLogUtf8(const std::string& utf8) { AppendLog(Utf8ToWide(utf8)); }

void SetStatus(const std::wstring& text) {
    HWND status = GetDlgItem(g.hwnd, IDC_STATIC_STATUS);
    if (status != nullptr) SetWindowTextW(status, text.c_str());
}

// 安全状态栏：公钥指纹 + 群密钥版本 + 已拦截的攻击条数，答辩时一眼可见
void UpdateSecurityBar() {
    HWND bar = GetDlgItem(g.hwnd, IDC_STATIC_SECURITY);
    if (bar == nullptr) return;

    const std::wstring fingerprint = Utf8ToWide(g.client.MyFingerprint());
    const std::wstring holder = Utf8ToWide(g.groupHolder);
    std::wstring text = L"我的公钥指纹：" + (fingerprint.empty() ? L"(未登录)" : fingerprint);
    text += L"    群密钥 epoch：" + std::to_wstring(g.groupEpoch);
    if (!holder.empty()) text += L"（持有者 " + holder + L"）";
    text += g.client.HasGroupKey() ? L" [群聊密钥就绪]" : L" [等待群密钥]";
    text += L"    已拦截重放：" + std::to_wstring(g.client.ReplayBlocked());
    SetWindowTextW(bar, text.c_str());
}

std::string GetTextUtf8(int controlId) {
    HWND ctrl = GetDlgItem(g.hwnd, controlId);
    if (ctrl == nullptr) return std::string();
    const int len = GetWindowTextLengthW(ctrl);
    if (len <= 0) return std::string();
    std::wstring buffer(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(ctrl, &buffer[0], len + 1);
    buffer.resize(static_cast<size_t>(len));
    return WideToUtf8(buffer);
}

void SetTextUtf8(int controlId, const std::string& utf8) {
    HWND ctrl = GetDlgItem(g.hwnd, controlId);
    if (ctrl != nullptr) SetWindowTextW(ctrl, Utf8ToWide(utf8).c_str());
}

std::wstring FormatTime(uint64_t msSinceEpoch) {
    // 从 Unix 毫秒还原为本地时间字符串
    const uint64_t secs = msSinceEpoch / 1000;
    const time_t t = static_cast<time_t>(secs);
    tm local{};
    localtime_s(&local, &t);
    wchar_t buf[32] = {0};
    swprintf_s(buf, L"%02d:%02d:%02d", local.tm_hour, local.tm_min, local.tm_sec);
    return buf;
}

// ---------------------------------------------------------------------------
// 在线列表 -> ListBox + 发送对象下拉框
// ---------------------------------------------------------------------------
void ApplyUserList(const std::vector<std::string>& users) {
    g.onlineUsers = users;

    HWND list = GetDlgItem(g.hwnd, IDC_LIST_USERS);
    SendMessageW(list, LB_RESETCONTENT, 0, 0);
    for (const std::string& nick : users) {
        SendMessageW(list, LB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(nick).c_str()));
    }

    // 记住当前选择，重建下拉框后尽量恢复
    HWND combo = GetDlgItem(g.hwnd, IDC_COMBO_TARGET);
    std::wstring previous;
    const int sel = static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0));
    if (sel > 0) {
        wchar_t buf[64] = {0};
        SendMessageW(combo, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(buf));
        previous = buf;
    }

    SendMessageW(combo, CB_RESETCONTENT, 0, 0);
    SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(L"群聊（所有人）"));
    for (const std::string& nick : users) {
        SendMessageW(combo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(Utf8ToWide(nick).c_str()));
    }

    int restore = 0;
    if (!previous.empty()) {
        const int index = static_cast<int>(
            SendMessageW(combo, CB_FINDSTRINGEXACT, static_cast<WPARAM>(-1),
                         reinterpret_cast<LPARAM>(previous.c_str())));
        if (index > 0) restore = index;
    }
    SendMessageW(combo, CB_SETCURSEL, restore, 0);
}

// 收到在线列表：刷新列表 + 记录群密钥状态
void OnUserList(const UserListEvent& event) {
    std::vector<std::string> users;
    users.reserve(event.peers.size());
    for (const PeerInfo& info : event.peers) users.push_back(info.nick);
    ApplyUserList(users);
    g.groupEpoch = event.epoch;
    g.groupHolder = event.holder;
    SetStatus(L"在线 " + std::to_wstring(users.size()) + L" 人");
    UpdateSecurityBar();
}

// 显示一条聊天消息（已解密且验签通过）
void OnChatMessage(const ChatMessage& message) {
    std::wstring prefix;
    if (message.isGroup) {
        if (message.fromSelf) {
            prefix = L"[群聊] 我： ";
        } else {
            prefix = L"[群聊] " + Utf8ToWide(message.from) + L"： ";
        }
    } else if (message.fromSelf) {
        prefix = L"[私聊→" + Utf8ToWide(message.peer) + L"] 我： ";
    } else {
        prefix = L"[私聊] " + Utf8ToWide(message.from) + L"： ";
    }
    AppendLog(L"[" + FormatTime(message.timestampMs) + L"] " + prefix +
              Utf8ToWide(message.text) + L"  \x2713已验签");
}

// 安全事件（重放/篡改/伪造）单独用醒目的前缀显示
void OnSecurityEvent(const SecurityEvent& event) {
    AppendLog(L"!!! 安全告警：来自 " + Utf8ToWide(event.from) + L" 的消息被拦截 —— " +
              Utf8ToWide(event.reason));
    UpdateSecurityBar();
}

// ---------------------------------------------------------------------------
// 网络回调（运行在接收线程里，只做消息投递）
// ---------------------------------------------------------------------------
SecureClient::Callbacks MakeCallbacks() {
    SecureClient::Callbacks callbacks;
    callbacks.onRegisterResult = [](uint8_t result, const std::string& text) {
        auto* event = new AuthEvent{result, text};
        PostMessage(g.hwnd, WM_APP_REGISTERRESULT, 0, reinterpret_cast<LPARAM>(event));
    };
    callbacks.onAuthResult = [](uint8_t result, const std::string& text) {
        auto* event = new AuthEvent{result, text};
        PostMessage(g.hwnd, WM_APP_AUTHRESULT, 0, reinterpret_cast<LPARAM>(event));
    };
    callbacks.onUserList = [](const std::vector<PeerInfo>& peers, uint32_t epoch,
                              const std::string& holder) {
        auto* event = new UserListEvent{peers, epoch, holder};
        PostMessage(g.hwnd, WM_APP_USERLIST, 0, reinterpret_cast<LPARAM>(event));
    };
    callbacks.onMessage = [](const ChatMessage& message) {
        PostMessage(g.hwnd, WM_APP_MESSAGE, 0,
                    reinterpret_cast<LPARAM>(new ChatMessage(message)));
    };
    callbacks.onSecurityEvent = [](const SecurityEvent& event) {
        PostMessage(g.hwnd, WM_APP_SECEVENT, 0,
                    reinterpret_cast<LPARAM>(new SecurityEvent(event)));
    };
    callbacks.onOfflineCount = [](uint16_t count) {
        PostMessage(g.hwnd, WM_APP_OFFLINECOUNT, static_cast<WPARAM>(count), 0);
    };
    callbacks.onNotice = [](const std::string& text) {
        PostMessage(g.hwnd, WM_APP_NOTICE, 0, reinterpret_cast<LPARAM>(new std::string(text)));
    };
    callbacks.onDisconnected = []() { PostMessage(g.hwnd, WM_APP_DISCONNECTED, 0, 0); };
    callbacks.onFileProgress = [](const FileProgress& progress) {
        PostMessage(g.hwnd, WM_APP_FILEPROGRESS, 0,
                    reinterpret_cast<LPARAM>(new FileProgress(progress)));
    };
    return callbacks;
}

// ---------------------------------------------------------------------------
// 文件传输进度
// ---------------------------------------------------------------------------
void UpdateFileProgress(const FileProgress& progress) {
    HWND bar = GetDlgItem(g.hwnd, IDC_PROGRESS);
    HWND label = GetDlgItem(g.hwnd, IDC_STATIC_PROGRESS);
    if (bar != nullptr) SendMessageW(bar, PBM_SETRANGE32, 0, 100);

    const std::wstring fileName = Utf8ToWide(progress.fileName);
    const std::wstring direction = progress.outgoing ? L"发送" : L"接收";

    if (progress.finished) {
        if (bar != nullptr) SendMessageW(bar, PBM_SETPOS, progress.failed ? 0 : 100, 0);
        std::wstring text = progress.failed
                                ? (direction + L"失败：" + Utf8ToWide(progress.message))
                                : (direction + L"完成：" + fileName + L"（" +
                                   std::to_wstring(progress.transferredBytes) + L" 字节）");
        if (label != nullptr) SetWindowTextW(label, text.c_str());
        if (g.loggedIn) EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), TRUE);
        SetStatus(progress.failed ? (direction + L"失败") : (direction + L"完成"));
        return;
    }

    if (bar != nullptr) SendMessageW(bar, PBM_SETPOS, progress.percent, 0);
    if (progress.outgoing) EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), FALSE);

    wchar_t buf[320] = {0};
    swprintf_s(buf, L"%s %s  %d%%  %.1f/%.1f MB  %.2f MB/s  剩余 %us", direction.c_str(),
               fileName.c_str(), progress.percent,
               static_cast<double>(progress.transferredBytes) / 1048576.0,
               static_cast<double>(progress.totalBytes) / 1048576.0, progress.speedMBps,
               progress.etaSeconds);
    if (label != nullptr) SetWindowTextW(label, buf);
    SetStatus(direction + L"文件...");
}

// ---------------------------------------------------------------------------
// 命令处理
// ---------------------------------------------------------------------------
// 按钮状态分三态，不能把"已连接"当成"已登录"：
//   未连接          —— 连接/注册可用
//   已连接、未登录  —— 连接（= 登录）与断开可用，发送类禁用
//   已登录          —— 只有断开与发送类可用
// 早先版本只有一个 bool，注册成功后按钮状态完全没刷新，
// 表现为"断开按钮点不动、发送按钮点不动"。
void UpdateUiState() {
    const bool connected = g.client.Connected();
    const bool loggedIn = g.loggedIn;

    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_CONNECT), loggedIn ? FALSE : TRUE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_REGISTER), loggedIn ? FALSE : TRUE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_DISCONNECT), connected ? TRUE : FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_SEND), loggedIn ? TRUE : FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), loggedIn ? TRUE : FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_HISTORY), loggedIn ? TRUE : FALSE);
}

bool EnsureConnected(const std::string& host, int port, std::string& error) {
    if (g.client.Connected()) return true;
    if (!g.client.Start(host, port, MakeCallbacks(), error)) return false;
    g.connectHost = host;
    g.connectPort = port;
    return true;
}

void DoConnect() {
    if (g.loggedIn) {
        AppendLog(L"你已经登录了；如需切换账号请先点【断开连接】");
        return;
    }
    // 注意：这里**不能**因为"连接已建立"就直接 return。
    // 注册流程会先把连接建好（匿名会话），此时用户点"连接并登录"就是要发登录请求；
    // 早先版本在这里直接 return，导致注册后永远登录不上（群里看不到自己）。
    const std::string host = GetTextUtf8(IDC_EDIT_HOST);
    const std::string portText = GetTextUtf8(IDC_EDIT_PORT);
    const std::string nick = GetTextUtf8(IDC_EDIT_NICK);
    const std::string password = GetTextUtf8(IDC_EDIT_PASSWORD);
    if (host.empty() || portText.empty() || nick.empty()) {
        MessageBoxW(g.hwnd, L"请填写服务器地址、端口与昵称", L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (password.empty()) {
        MessageBoxW(g.hwnd, L"请输入口令。口令用于解锁本地加密私钥文件，不会以明文上传服务器。",
                    L"提示", MB_OK | MB_ICONINFORMATION);
        return;
    }

    int port = 0;
    try {
        port = std::stoi(portText);
    } catch (...) {
        MessageBoxW(g.hwnd, L"端口必须是数字", L"提示", MB_OK | MB_ICONWARNING);
        return;
    }

    std::string error;
    if (!EnsureConnected(host, port, error)) {
        AppendLogUtf8("连接失败：" + error);
        SetStatus(L"连接失败");
        return;
    }
    g.nick = nick;
    if (!g.client.Login(nick, password, error)) {
        AppendLogUtf8("登录失败：" + error);
        SetStatus(L"登录失败");
        UpdateUiState();  // 连接可能已经建立，至少要让"断开"可点
        // 本地没有私钥文件时提示用户先注册
        if (!g.client.HasLocalKey(nick)) {
            MessageBoxW(g.hwnd,
                        L"本地没有该昵称的私钥文件。\n首次使用请先点“注册”，"
                        L"系统会在本机生成 SM2 密钥对并加密保存。",
                        L"提示", MB_OK | MB_ICONINFORMATION);
        }
        return;
    }
    AppendLogUtf8("已连接 " + host + ":" + std::to_string(port) + "，正在做挑战应答认证...");
    SetStatus(L"正在认证");
    UpdateUiState();
    // 心跳由 SecureClient 内部线程负责（每 15 秒 PING），这里不再另设定时器
}

void DoRegister() {
    if (g.loggedIn) {
        AppendLog(L"你已登录，如需注册新账号请先点【断开连接】");
        return;
    }
    const std::string host = GetTextUtf8(IDC_EDIT_HOST);
    const std::string portText = GetTextUtf8(IDC_EDIT_PORT);
    const std::string nick = GetTextUtf8(IDC_EDIT_NICK);
    const std::string password = GetTextUtf8(IDC_EDIT_PASSWORD);
    if (host.empty() || portText.empty() || nick.empty() || password.empty()) {
        MessageBoxW(g.hwnd, L"注册需要填写服务器地址、端口、昵称与口令", L"提示",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    if (password.size() < 6) {
        MessageBoxW(g.hwnd, L"口令至少 6 位（它同时用于加密本地私钥文件）", L"提示",
                    MB_OK | MB_ICONWARNING);
        return;
    }

    int port = 0;
    try {
        port = std::stoi(portText);
    } catch (...) {
        MessageBoxW(g.hwnd, L"端口必须是数字", L"提示", MB_OK | MB_ICONWARNING);
        return;
    }

    std::string error;
    if (!EnsureConnected(host, port, error)) {
        AppendLogUtf8("连接失败：" + error);
        return;
    }
    if (!g.client.Register(nick, password, error)) {
        AppendLogUtf8("注册失败：" + error);
        return;
    }
    g.nick = nick;
    AppendLogUtf8("已在本机生成 SM2 密钥对（私钥用口令加密存盘），正在提交注册...");
    SetStatus(L"正在注册");
    UpdateUiState();
}

void DoDisconnect() {
    KillTimer(g.hwnd, kHeartbeatTimerId);
    g.client.Stop();
    g.loggedIn = false;
    ApplyUserList({});
    g.groupEpoch = 0;
    g.groupHolder.clear();
    AppendLog(L"已断开连接");
    SetStatus(L"未连接");
    UpdateUiState();
    SendMessageW(GetDlgItem(g.hwnd, IDC_PROGRESS), PBM_SETPOS, 0, 0);
    SetWindowTextW(GetDlgItem(g.hwnd, IDC_STATIC_PROGRESS), L"");
    UpdateSecurityBar();
}

void DoSendMessage() {
    if (!g.loggedIn) {
        AppendLog(L"请先登录");
        return;
    }
    const std::string text = GetTextUtf8(IDC_EDIT_INPUT);
    if (text.empty()) return;

    HWND combo = GetDlgItem(g.hwnd, IDC_COMBO_TARGET);
    const int sel = static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0));

    std::string to;
    if (sel > 0) {
        wchar_t buf[64] = {0};
        SendMessageW(combo, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(buf));
        to = WideToUtf8(buf);
    }

    std::string error;
    if (!g.client.SendText(to, text, error)) {
        AppendLogUtf8("发送失败：" + error);
        return;
    }
    SetWindowTextW(GetDlgItem(g.hwnd, IDC_EDIT_INPUT), L"");
    SetFocus(GetDlgItem(g.hwnd, IDC_EDIT_INPUT));
    UpdateSecurityBar();
}

// 把当前选中的对端（必须是具体用户）取出来，群聊返回空
std::string CurrentTarget() {
    HWND combo = GetDlgItem(g.hwnd, IDC_COMBO_TARGET);
    const int sel = static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0));
    if (sel <= 0) return std::string();
    wchar_t buf[64] = {0};
    SendMessageW(combo, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(buf));
    return WideToUtf8(buf);
}

void DoSendFile() {
    if (!g.loggedIn) {
        AppendLog(L"请先登录");
        return;
    }
    const std::string to = CurrentTarget();
    if (to.empty()) {
        MessageBoxW(g.hwnd, L"发送文件前请先在“发送给”里选择一位在线用户", L"提示",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }

    // 文件类型过滤：常见类型单独列出来，最后保留"所有文件"
    static const wchar_t kFileFilter[] =
        L"常见文件 (*.txt;*.png;*.jpg;*.pdf;*.docx;*.zip;*.mp3;*.mp4)\0"
        L"*.txt;*.log;*.md;*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp;*.pdf;*.doc;*.docx;*.xls;"
        L"*.xlsx;*.ppt;*.pptx;*.zip;*.rar;*.7z;*.mp3;*.mp4;*.avi;*.mkv;*.c;*.cpp;*.h;*.exe\0"
        L"图片 (*.png;*.jpg;*.gif;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp\0"
        L"文档 (*.txt;*.pdf;*.doc;*.docx)\0*.txt;*.log;*.md;*.pdf;*.doc;*.docx\0"
        L"压缩包 (*.zip;*.rar;*.7z)\0*.zip;*.rar;*.7z\0"
        L"音视频 (*.mp3;*.mp4;*.avi;*.mkv)\0*.mp3;*.mp4;*.avi;*.mkv;*.wav;*.flac\0"
        L"所有文件 (*.*)\0*.*\0";

    wchar_t filePath[MAX_PATH] = {0};
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g.hwnd;
    ofn.lpstrFilter = kFileFilter;
    ofn.lpstrFile = filePath;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (!GetOpenFileNameW(&ofn)) return;

    std::string error;
    if (!g.client.SendFile(filePath, to, error)) {
        AppendLogUtf8("发送文件失败：" + error);
    } else {
        AppendLog(L"正在向 " + Utf8ToWide(to) + L" 发送加密文件 " + filePath +
                  L"（SM4 分块加密 + SM2 包裹文件密钥）");
        SetStatus(L"正在发送文件...");
    }
}

void DoHistoryQuery() {
    if (!g.loggedIn) {
        AppendLog(L"请先登录");
        return;
    }
    // 端到端加密后服务器看不到明文，历史检索改为查本机加密历史库
    const std::string keyword = GetTextUtf8(IDC_EDIT_INPUT);
    const std::vector<LocalMessage> hits = g.client.History().Search(keyword, 100);

    const std::wstring title = keyword.empty()
                                   ? L"—— 本地历史（最近 " + std::to_wstring(hits.size()) + L" 条）——"
                                   : L"—— 本地历史检索 \"" + Utf8ToWide(keyword) + L"\" 命中 " +
                                         std::to_wstring(hits.size()) + L" 条 ——";
    AppendLog(title);
    for (const LocalMessage& m : hits) {
        AppendLog(L"[" + FormatTime(m.timestampMs) + L"] " + Utf8ToWide(m.from) + L" → " +
                  (m.isGroup ? std::wstring(L"群聊") : Utf8ToWide(m.peer)) + L"： " +
                  Utf8ToWide(m.text));
    }
    AppendLog(L"—— 以上来自本机加密历史库（服务器保存的只是密文，无法检索）——");
}

void DoRefreshUsers() {
    if (!g.client.Connected()) return;
    // 在线列表由服务器主动广播；这里让用户能手动触发一次刷新提示
    AppendLog(L"在线列表由服务器在成员变化时自动推送，请稍候");
}

// ---------------------------------------------------------------------------
// 界面创建
// ---------------------------------------------------------------------------
HWND MakeControl(const wchar_t* className, const wchar_t* text, DWORD style, int x, int y, int w,
                 int h, int id) {
    HWND ctrl = CreateWindowExW(0, className, text, WS_CHILD | WS_VISIBLE | style, x, y, w, h,
                                g.hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
                                GetModuleHandleW(nullptr), nullptr);
    if (ctrl != nullptr) {
        SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),
                     TRUE);
    }
    return ctrl;
}

void CreateControls(const ClientOptions& options) {
    // 第一行：服务器 / 端口 / 昵称 / 口令 / 连接 / 注册 / 断开
    MakeControl(L"STATIC", L"服务器", 0, 12, 14, 52, 22, -1);
    MakeControl(L"EDIT", Utf8ToWide(options.host).c_str(), WS_BORDER | ES_AUTOHSCROLL, 68, 12, 110,
                24, IDC_EDIT_HOST);
    MakeControl(L"STATIC", L"端口", 0, 186, 14, 40, 22, -1);
    MakeControl(L"EDIT", std::to_wstring(options.port).c_str(), WS_BORDER | ES_NUMBER, 226, 12, 58,
                24, IDC_EDIT_PORT);
    MakeControl(L"STATIC", L"昵称", 0, 292, 14, 40, 22, -1);
    MakeControl(L"EDIT", Utf8ToWide(options.nick).c_str(), WS_BORDER | ES_AUTOHSCROLL, 332, 12, 100,
                24, IDC_EDIT_NICK);
    MakeControl(L"STATIC", L"口令", 0, 440, 14, 40, 22, -1);
    MakeControl(L"EDIT", L"", WS_BORDER | ES_PASSWORD | ES_AUTOHSCROLL, 480, 12, 110, 24,
                IDC_EDIT_PASSWORD);
    MakeControl(L"BUTTON", L"连接并登录", BS_PUSHBUTTON, 602, 12, 100, 26, IDC_BTN_CONNECT);
    MakeControl(L"BUTTON", L"注册", BS_PUSHBUTTON, 708, 12, 70, 26, IDC_BTN_REGISTER);
    MakeControl(L"BUTTON", L"断开", BS_PUSHBUTTON, 784, 12, 70, 26, IDC_BTN_DISCONNECT);

    // 第二行：文件与历史
    MakeControl(L"BUTTON", L"发送加密文件", BS_PUSHBUTTON, 12, 44, 120, 26, IDC_BTN_FILE);
    MakeControl(L"BUTTON", L"查本地历史", BS_PUSHBUTTON, 140, 44, 110, 26, IDC_BTN_HISTORY);
    MakeControl(L"BUTTON", L"刷新在线列表", BS_PUSHBUTTON, 258, 44, 110, 26, IDC_BTN_REFRESH);

    // 左侧：消息显示区
    MakeControl(L"STATIC", L"消息记录", 0, 12, 78, 80, 20, -1);
    MakeControl(L"EDIT", L"",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 12, 100, 640,
                340, IDC_EDIT_LOG);
    // 左侧底部：输入 + 发送对象 + 发送
    MakeControl(L"EDIT", L"", WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL, 12, 450, 430, 60,
                IDC_EDIT_INPUT);
    MakeControl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 452, 450, 200, 200,
                IDC_COMBO_TARGET);
    MakeControl(L"BUTTON", L"发送加密消息", BS_PUSHBUTTON, 452, 484, 120, 26, IDC_BTN_SEND);

    // 右侧：在线用户
    MakeControl(L"STATIC", L"在线用户", 0, 668, 78, 80, 20, -1);
    MakeControl(L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | LBS_NOTIFY, 668, 100, 204, 340,
                IDC_LIST_USERS);

    // 文件传输进度行
    MakeControl(L"STATIC", L"文件传输", 0, 12, 522, 70, 20, -1);
    HWND progress = MakeControl(PROGRESS_CLASSW, L"", 0, 86, 520, 400, 20, IDC_PROGRESS);
    if (progress != nullptr) {
        SendMessageW(progress, PBM_SETRANGE32, 0, 100);
        SendMessageW(progress, PBM_SETPOS, 0, 0);
    }
    MakeControl(L"STATIC", L"", 0, 494, 522, 380, 20, IDC_STATIC_PROGRESS);

    // 安全状态栏（公钥指纹 / 群密钥 epoch / 拦截计数）
    MakeControl(L"STATIC", L"我的公钥指纹：(未登录)", SS_SUNKEN, 12, 552, 860, 22,
                IDC_STATIC_SECURITY);
    // 底部状态栏
    MakeControl(L"STATIC", L"未连接", SS_SUNKEN, 12, 580, 860, 22, IDC_STATIC_STATUS);

    // 初始状态：未连接时禁用发送类按钮
    UpdateUiState();

    // 多行编辑框默认只允许 32K 字符，聊久了就不再刷新（表现为"卡死"），必须放开
    SendMessageW(GetDlgItem(g.hwnd, IDC_EDIT_LOG), EM_SETLIMITTEXT, (WPARAM)0x7FFFFFFE, 0);
    SendMessageW(GetDlgItem(g.hwnd, IDC_EDIT_INPUT), EM_SETLIMITTEXT, (WPARAM)0x7FFFFFFE, 0);

    SendMessageW(GetDlgItem(g.hwnd, IDC_COMBO_TARGET), CB_ADDSTRING, 0,
                 reinterpret_cast<LPARAM>(L"群聊（所有人）"));
    SendMessageW(GetDlgItem(g.hwnd, IDC_COMBO_TARGET), CB_SETCURSEL, 0, 0);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_CREATE:
            return 0;

        case WM_APP_REGISTERRESULT: {
            // 注册成功**不等于**登录成功：会话仍是匿名状态，必须再走一次登录
            auto* event = reinterpret_cast<AuthEvent*>(lParam);
            if (event != nullptr) {
                if (event->result == AUTH_OK) {
                    AppendLogUtf8("注册成功：" + event->text);
                    AppendLog(L"提示：账号已创建、私钥已保存到本机。现在点【连接并登录】完成认证"
                              L"（口令与注册时一致）");
                    SetStatus(L"注册成功，请点【连接并登录】");
                    SetFocus(GetDlgItem(g.hwnd, IDC_BTN_CONNECT));
                } else {
                    AppendLogUtf8("注册失败：" + event->text);
                    SetStatus(L"注册失败");
                }
                delete event;
            }
            UpdateUiState();
            return 0;
        }
        case WM_APP_AUTHRESULT: {
            auto* event = reinterpret_cast<AuthEvent*>(lParam);
            if (event != nullptr) {
                if (event->result == AUTH_OK) {
                    g.loggedIn = true;
                    AppendLogUtf8("认证成功：" + event->text);
                    SetStatus(L"已登录");
                    UpdateSecurityBar();
                    // 记住本次可用的连接信息，下次启动自动填入
                    ClientSettings settings;
                    settings.host = g.connectHost;
                    settings.port = g.connectPort;
                    settings.nick = g.nick;
                    SaveClientSettings(settings);
                } else {
                    AppendLogUtf8("认证失败：" + event->text);
                    SetStatus(L"认证失败");
                }
                delete event;
            }
            UpdateUiState();
            return 0;
        }
        case WM_APP_USERLIST: {
            auto* event = reinterpret_cast<UserListEvent*>(lParam);
            if (event != nullptr) {
                OnUserList(*event);
                delete event;
            }
            return 0;
        }
        case WM_APP_MESSAGE: {
            auto* message_payload = reinterpret_cast<ChatMessage*>(lParam);
            if (message_payload != nullptr) {
                OnChatMessage(*message_payload);
                delete message_payload;
            }
            return 0;
        }
        case WM_APP_SECEVENT: {
            auto* event = reinterpret_cast<SecurityEvent*>(lParam);
            if (event != nullptr) {
                OnSecurityEvent(*event);
                delete event;
            }
            return 0;
        }
        case WM_APP_OFFLINECOUNT: {
            if (wParam > 0) {
                AppendLog(L"服务器补发了 " + std::to_wstring(wParam) + L" 条离线加密消息");
            }
            return 0;
        }
        case WM_APP_NOTICE: {
            std::string* text = reinterpret_cast<std::string*>(lParam);
            if (text != nullptr) {
                AppendLogUtf8("系统：" + *text);
                delete text;
            }
            return 0;
        }
        case WM_APP_DISCONNECTED: {
            g.loggedIn = false;
            KillTimer(hwnd, kHeartbeatTimerId);
            // 必须真正回收一次：把心跳线程、收发线程 join 掉并复位连接状态。
            // 早期版本这里只改了界面标志，线程对象仍处于 joinable 状态，
            // 用户再点"连接并登录"时给 std::thread 赋值 -> std::terminate -> 闪退。
            g.client.Stop();
            AppendLog(L"与服务器的连接已断开");
            SetStatus(L"连接已断开");
            ApplyUserList({});
            UpdateUiState();
            UpdateSecurityBar();
            return 0;
        }
        case WM_APP_FILEPROGRESS: {
            FileProgress* progress = reinterpret_cast<FileProgress*>(lParam);
            if (progress != nullptr) {
                UpdateFileProgress(*progress);
                delete progress;
            }
            return 0;
        }
        case WM_TIMER: {
            if (wParam == kHeartbeatTimerId) {
                if (g.client.Connected()) {
                    // 心跳走网络层（ChatClient 内部持有连接）
                    g.client.Ping();
                }
            }
            return 0;
        }
        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case IDC_BTN_CONNECT: DoConnect(); return 0;
                case IDC_BTN_REGISTER: DoRegister(); return 0;
                case IDC_BTN_DISCONNECT: DoDisconnect(); return 0;
                case IDC_BTN_SEND: DoSendMessage(); return 0;
                case IDC_BTN_REFRESH: DoRefreshUsers(); return 0;
                case IDC_BTN_FILE: DoSendFile(); return 0;
                case IDC_BTN_HISTORY: DoHistoryQuery(); return 0;
                default: break;
            }
            return 0;
        }
        case WM_CLOSE: {
            KillTimer(hwnd, kHeartbeatTimerId);
            g.client.Stop();
            DestroyWindow(hwnd);
            return 0;
        }
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, message, wParam, lParam);
}

}  // namespace

int RunClient(const ClientOptions& options) {
    Logger::Instance().OpenFile("logs/client.log");
    LogInfo(std::string("Pegion ") + PEGION_VERSION_SHORT + " 客户端启动（build " +
            PEGION_VERSION_FULL + "）");

    // 合并启动参数与上次保存的连接信息：命令行优先，其次配置文件
    ClientOptions effective = options;
    const ClientSettings saved = LoadClientSettings();
    if (effective.host.empty()) effective.host = saved.host;
    if (effective.port == 0) effective.port = saved.port;
    if (effective.nick.empty()) effective.nick = saved.nick;

    // 进度条属于公共控件，必须先初始化
    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_PROGRESS_CLASS;
    InitCommonControlsEx(&icc);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
    wc.lpszClassName = L"PegionChatClientWindow";
    if (RegisterClassExW(&wc) == 0) {
        LogError("注册窗口类失败");
        return 1;
    }

    const std::wstring windowTitle =
        std::wstring(L"Pegion 安全即时通信客户端 ") + Utf8ToWide(PEGION_VERSION_SHORT) +
        L"（国密 SM2/SM3/SM4 端到端加密）";
    g.hwnd = CreateWindowExW(0, wc.lpszClassName, windowTitle.c_str(),
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, 100, 60,
                             900, 660, nullptr, nullptr, wc.hInstance, nullptr);
    if (g.hwnd == nullptr) {
        LogError("创建窗口失败");
        return 1;
    }

    CreateControls(effective);
    ShowWindow(g.hwnd, SW_SHOW);
    UpdateWindow(g.hwnd);
    AppendLog(L"欢迎使用 Pegion 安全即时通信客户端 " + Utf8ToWide(PEGION_VERSION_SHORT));
    AppendLog(L"首次使用请填写昵称与口令后点“注册”（本机会生成 SM2 密钥对，私钥用口令加密保存）");
    AppendLog(L"之后点“连接并登录”走挑战应答认证；消息全程 SM4 加密 + SM2 签名，服务器看不到明文");
    if (!saved.nick.empty()) {
        AppendLog(L"已载入上次的连接信息，确认后点“连接并登录”");
    }
    UpdateSecurityBar();

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    Logger::Instance().Close();
    return 0;
}

}  // namespace pegion
