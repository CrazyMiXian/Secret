// ClientMain.cpp —— Win32 图形界面客户端
//
// 界面布局：
//   顶部：服务器地址 / 端口 / 昵称 + 连接、断开、发送文件、查历史
//   左侧：消息显示区（只读多行编辑框）+ 输入框 + “发送给”下拉框 + 发送按钮
//   右侧：在线用户列表 + 刷新按钮
//   底部：状态栏提示
//
// 网络层在 ChatClient 里；接收线程收到报文后通过 PostMessage 投递到界面线程，
// 避免在工作线程里直接操作窗口。
#include "client/ClientMain.h"

#include "common/WindowsHeader.h"  // 必须先于 commdlg.h（后者依赖 windows.h 的类型）

#include <commctrl.h>
#include <commdlg.h>

#include <cstdio>
#include <string>
#include <vector>

#include "client/ChatClient.h"
#include "client/ClientSettings.h"
#include "common/Logger.h"
#include "common/Protocol.h"
#include "common/Text.h"
#include "common/Version.h"
#include "common/WinSockUtil.h"

namespace pegion {
namespace {

// ---- 控件 ID ----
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
    IDC_STATIC_PROGRESS = 1016
};

// ---- 自定义消息：把网络线程收到的数据交给界面线程 ----
constexpr UINT WM_APP_PACKET = WM_APP + 1;        // wParam=命令字, lParam=new std::string*
constexpr UINT WM_APP_NOTICE = WM_APP + 2;        // lParam=new std::string*
constexpr UINT WM_APP_DISCONNECTED = WM_APP + 3;  // 无参数
constexpr UINT WM_APP_FILEPROGRESS = WM_APP + 4;  // lParam=new FileProgress*

constexpr UINT_PTR kHeartbeatTimerId = 1;
constexpr int kHeartbeatIntervalMs = 15000;

struct GuiState {
    HWND hwnd = nullptr;
    ChatClient client;
    bool loggedIn = false;
    std::string nick;
    std::vector<std::string> onlineUsers;
    int logLines = 0;  // 消息区当前行数，用于超长时裁剪
    // 本次连接使用的地址，登录成功后写入配置文件供下次启动回填
    std::string connectHost;
    int connectPort = 0;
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

// ---------------------------------------------------------------------------
// 收到报文后的界面更新
// ---------------------------------------------------------------------------
void OnPacket(uint16_t command, const std::string& payload) {
    PacketReader reader(payload.data(), payload.size());

    switch (command) {
        case CMD_LOGIN_ACK: {
            const uint8_t result = reader.GetU8();
            const std::string text = reader.GetStr();
            if (result == LOGIN_OK) {
                g.loggedIn = true;
                AppendLogUtf8("登录成功：" + text);
                SetStatus(L"已登录");
                EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_SEND), TRUE);
                EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), TRUE);
                EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_HISTORY), TRUE);
                // 记住本次可用的连接信息，下次启动自动填入
                ClientSettings settings;
                settings.host = g.connectHost;
                settings.port = g.connectPort;
                settings.nick = g.nick;
                if (SaveClientSettings(settings)) {
                    AppendLog(L"已记住本次连接信息（" + Utf8ToWide(g.connectHost) + L":" +
                              std::to_wstring(g.connectPort) + L" / " + Utf8ToWide(g.nick) +
                              L"），下次启动自动填入");
                    LogInfo("已记住本次连接信息: " + g.connectHost + ":" +
                            std::to_string(g.connectPort) + " nick=" + g.nick);
                } else {
                    LogWarn("保存连接信息失败");
                }
            } else {
                AppendLogUtf8("登录失败：" + text);
                SetStatus(L"登录失败");
            }
            break;
        }
        case CMD_LOGIN_NOTIFY: {
            const uint8_t event = reader.GetU8();
            const std::string nick = reader.GetStr();
            AppendLogUtf8((event == 1 ? "上线：" : "下线：") + nick);
            break;
        }
        case CMD_GROUP_MSG_BC: {
            const std::string from = reader.GetStr();
            const uint64_t when = reader.GetU64();
            const std::string text = reader.GetStr();
            AppendLog(L"[" + FormatTime(when) + L"] " + Utf8ToWide(from) + L"： " +
                      Utf8ToWide(text));
            break;
        }
        case CMD_PRIVATE_MSG_BC: {
            const std::string from = reader.GetStr();
            const uint64_t when = reader.GetU64();
            const std::string text = reader.GetStr();
            AppendLog(L"[" + FormatTime(when) + L"] （私聊）" + Utf8ToWide(from) + L"： " +
                      Utf8ToWide(text));
            break;
        }
        case CMD_USER_LIST_ACK: {
            const uint16_t count = reader.GetU16();
            std::vector<std::string> users;
            users.reserve(count);
            for (uint16_t i = 0; i < count; ++i) users.push_back(reader.GetStr());
            ApplyUserList(users);
            SetStatus(L"在线 " + std::to_wstring(users.size()) + L" 人");
            break;
        }
        case CMD_SYSTEM_NOTICE: {
            AppendLogUtf8("系统：" + reader.GetStr());
            break;
        }
        case CMD_HISTORY_ACK: {
            const uint16_t count = reader.GetU16();
            AppendLog(L"—— 历史查询结果（" + std::to_wstring(count) + L" 条）——");
            for (uint16_t i = 0; i < count; ++i) {
                const uint64_t when = reader.GetU64();
                const std::string from = reader.GetStr();
                const std::string to = reader.GetStr();
                const std::string text = reader.GetStr();
                AppendLog(L"[" + FormatTime(when) + L"] " + Utf8ToWide(from) + L" → " +
                          Utf8ToWide(to) + L"： " + Utf8ToWide(text));
            }
            break;
        }
        case CMD_RECENT_HISTORY: {
            // 登录后服务端自动推送的“加入前公开消息”
            const uint16_t count = reader.GetU16();
            AppendLog(L"—— 加入前的公开消息（" + std::to_wstring(count) + L" 条）——");
            for (uint16_t i = 0; i < count; ++i) {
                const uint64_t when = reader.GetU64();
                const std::string from = reader.GetStr();
                reader.GetStr();  // to（这里只会是 #group）
                const std::string text = reader.GetStr();
                AppendLog(L"[" + FormatTime(when) + L"] " + Utf8ToWide(from) + L"： " +
                          Utf8ToWide(text));
            }
            AppendLog(L"—— 以上为历史消息，以下开始实时对话 ——");
            break;
        }
        case CMD_FILE_RESULT: {
            reader.GetStr();  // to
            reader.GetU32();  // fileId
            const uint8_t ok = reader.GetU8();
            const std::string text = reader.GetStr();
            AppendLogUtf8((ok == FILE_OK ? "文件传输完成：" : "文件传输失败：") + text);
            break;
        }
        case CMD_PONG:
            break;  // 心跳应答不打扰用户
        default:
            break;
    }
}

// ---------------------------------------------------------------------------
// 网络回调（运行在接收线程里，只做消息投递）
// ---------------------------------------------------------------------------
ChatClient::Callbacks MakeCallbacks() {
    ChatClient::Callbacks callbacks;
    callbacks.onPacket = [](uint16_t command, const std::string& payload) {
        PostMessage(g.hwnd, WM_APP_PACKET, command,
                    reinterpret_cast<LPARAM>(new std::string(payload)));
    };
    callbacks.onNotice = [](const std::string& text) {
        PostMessage(g.hwnd, WM_APP_NOTICE, 0,
                    reinterpret_cast<LPARAM>(new std::string(text)));
    };
    callbacks.onDisconnected = []() { PostMessage(g.hwnd, WM_APP_DISCONNECTED, 0, 0); };
    callbacks.onFileProgress = [](const FileProgress& progress) {
        PostMessage(g.hwnd, WM_APP_FILEPROGRESS, 0,
                    reinterpret_cast<LPARAM>(new FileProgress(progress)));
    };
    return callbacks;
}

// ---------------------------------------------------------------------------
// 文件传输进度：进度条 + 「已发/已收 + 总量 + 速率 + 剩余时间」
// 发送与接收共用同一行，用文本前缀区分方向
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
void DoConnect() {
    if (g.client.Connected()) {
        AppendLog(L"已经连接");
        return;
    }
    const std::string host = GetTextUtf8(IDC_EDIT_HOST);
    const std::string portText = GetTextUtf8(IDC_EDIT_PORT);
    const std::string nick = GetTextUtf8(IDC_EDIT_NICK);
    if (host.empty() || portText.empty() || nick.empty()) {
        MessageBoxW(g.hwnd, L"请填写服务器地址、端口与昵称", L"提示", MB_OK | MB_ICONINFORMATION);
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
    if (!g.client.Connect(host, port, MakeCallbacks(), error)) {
        AppendLogUtf8("连接失败：" + error);
        SetStatus(L"连接失败");
        return;
    }
    g.nick = nick;
    g.connectHost = host;
    g.connectPort = port;
    g.loggedIn = false;
    AppendLogUtf8("已连接 " + host + ":" + std::to_string(port) + "，正在登录...");
    SetStatus(L"已连接，正在登录");

    // 登录
    PacketWriter writer;
    writer.PutStr(nick);
    g.client.Send(CMD_LOGIN, writer.Data());

    // 启动心跳定时器
    SetTimer(g.hwnd, kHeartbeatTimerId, kHeartbeatIntervalMs, nullptr);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_CONNECT), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_DISCONNECT), TRUE);
}

void DoDisconnect() {
    KillTimer(g.hwnd, kHeartbeatTimerId);
    // 顺序很关键：先让后台发送线程知道要中止并关闭连接（shutdown 会唤醒阻塞中的
    // send），再等待线程退出。反过来先 join 就会在“发文件途中断开”时卡死。
    g.client.CancelFileSend();
    g.client.Close();
    g.client.WaitFileSendDone();
    g.loggedIn = false;
    ApplyUserList({});
    AppendLog(L"已断开连接");
    SetStatus(L"未连接");
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_CONNECT), TRUE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_DISCONNECT), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_SEND), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_HISTORY), FALSE);
    SendMessageW(GetDlgItem(g.hwnd, IDC_PROGRESS), PBM_SETPOS, 0, 0);
    SetWindowTextW(GetDlgItem(g.hwnd, IDC_STATIC_PROGRESS), L"");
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

    if (sel <= 0) {
        // 群聊
        PacketWriter writer;
        writer.PutStr(text);
        g.client.Send(CMD_GROUP_MSG, writer.Data());
    } else {
        wchar_t buf[64] = {0};
        SendMessageW(combo, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(buf));
        const std::string to = WideToUtf8(buf);
        PacketWriter writer;
        writer.PutStr(to);
        writer.PutStr(text);
        g.client.Send(CMD_PRIVATE_MSG, writer.Data());
        AppendLog(L"（发给 " + Utf8ToWide(to) + L"）" + Utf8ToWide(text));
    }

    SetWindowTextW(GetDlgItem(g.hwnd, IDC_EDIT_INPUT), L"");
    SetFocus(GetDlgItem(g.hwnd, IDC_EDIT_INPUT));
}

void DoRefreshUsers() {
    if (!g.client.Connected()) return;
    g.client.Send(CMD_USER_LIST, std::string());
}

void DoSendFile() {
    if (!g.loggedIn) {
        AppendLog(L"请先登录");
        return;
    }
    HWND combo = GetDlgItem(g.hwnd, IDC_COMBO_TARGET);
    const int sel = static_cast<int>(SendMessageW(combo, CB_GETCURSEL, 0, 0));
    if (sel <= 0) {
        MessageBoxW(g.hwnd, L"发送文件前请先在“发送给”里选择一位在线用户", L"提示",
                    MB_OK | MB_ICONINFORMATION);
        return;
    }
    wchar_t buf[64] = {0};
    SendMessageW(combo, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(buf));
    const std::string to = WideToUtf8(buf);

    // 文件类型过滤：常见类型单独列出来，最后保留“所有文件”，
    // 免得用户以为某些扩展名不支持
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
    if (!g.client.SendFileAsync(filePath, to, error)) {
        AppendLogUtf8("发送文件失败：" + error);
    } else {
        // 传宽字符路径：中文文件名与中文目录都能正确打开
        AppendLog(L"正在向 " + Utf8ToWide(to) + L" 发送文件 " + filePath);
        SetStatus(L"正在发送文件...");
    }
}

void DoHistoryQuery() {
    if (!g.loggedIn) {
        AppendLog(L"请先登录");
        return;
    }
    // 用输入框内容作为关键词；为空则查询最近 50 条
    const std::string keyword = GetTextUtf8(IDC_EDIT_INPUT);
    PacketWriter writer;
    writer.PutStr(keyword);
    g.client.Send(CMD_HISTORY_QUERY, writer.Data());
    if (keyword.empty()) {
        AppendLog(L"查询最近 50 条历史消息...");
    } else {
        AppendLog(L"查询历史关键词：" + Utf8ToWide(keyword));
    }
}

// ---------------------------------------------------------------------------
// 界面创建与消息循环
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
    // 第一行：服务器 / 端口 / 昵称 / 按钮
    MakeControl(L"STATIC", L"服务器", 0, 12, 14, 52, 22, -1);
    MakeControl(L"EDIT", Utf8ToWide(options.host).c_str(), WS_BORDER | ES_AUTOHSCROLL, 68, 12, 120,
                24, IDC_EDIT_HOST);
    MakeControl(L"STATIC", L"端口", 0, 198, 14, 40, 22, -1);
    MakeControl(L"EDIT", std::to_wstring(options.port).c_str(), WS_BORDER | ES_NUMBER, 240, 12, 60,
                24, IDC_EDIT_PORT);
    MakeControl(L"STATIC", L"昵称", 0, 310, 14, 40, 22, -1);
    MakeControl(L"EDIT", Utf8ToWide(options.nick).c_str(), WS_BORDER | ES_AUTOHSCROLL, 352, 12, 130,
                24, IDC_EDIT_NICK);
    MakeControl(L"BUTTON", L"连接并登录", BS_PUSHBUTTON, 496, 12, 110, 26, IDC_BTN_CONNECT);
    MakeControl(L"BUTTON", L"断开", BS_PUSHBUTTON, 614, 12, 70, 26, IDC_BTN_DISCONNECT);
    MakeControl(L"BUTTON", L"发送文件", BS_PUSHBUTTON, 694, 12, 90, 26, IDC_BTN_FILE);
    MakeControl(L"BUTTON", L"查历史", BS_PUSHBUTTON, 792, 12, 80, 26, IDC_BTN_HISTORY);

    // 左侧：消息显示区
    MakeControl(L"STATIC", L"消息记录", 0, 12, 48, 80, 20, -1);
    MakeControl(L"EDIT", L"",
                WS_BORDER | WS_VSCROLL | ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL, 12, 70, 640,
                360, IDC_EDIT_LOG);
    // 左侧底部：输入 + 发送对象 + 发送
    MakeControl(L"EDIT", L"", WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL, 12, 440, 430, 60,
                IDC_EDIT_INPUT);
    MakeControl(L"COMBOBOX", L"", CBS_DROPDOWNLIST | WS_VSCROLL, 452, 440, 200, 200,
                IDC_COMBO_TARGET);
    MakeControl(L"BUTTON", L"发送", BS_PUSHBUTTON, 452, 474, 90, 26, IDC_BTN_SEND);
    MakeControl(L"BUTTON", L"刷新在线列表", BS_PUSHBUTTON, 550, 474, 110, 26, IDC_BTN_REFRESH);

    // 右侧：在线用户
    MakeControl(L"STATIC", L"在线用户", 0, 668, 48, 80, 20, -1);
    MakeControl(L"LISTBOX", L"", WS_BORDER | WS_VSCROLL | LBS_NOTIFY, 668, 70, 204, 360,
                IDC_LIST_USERS);

    // 文件传输进度行
    MakeControl(L"STATIC", L"文件传输", 0, 12, 512, 70, 20, -1);
    HWND progress = MakeControl(PROGRESS_CLASSW, L"", 0, 86, 510, 400, 20, IDC_PROGRESS);
    if (progress != nullptr) {
        SendMessageW(progress, PBM_SETRANGE32, 0, 100);
        SendMessageW(progress, PBM_SETPOS, 0, 0);
    }
    MakeControl(L"STATIC", L"", 0, 494, 512, 380, 20, IDC_STATIC_PROGRESS);

    // 底部状态栏
    MakeControl(L"STATIC", L"未连接", SS_SUNKEN, 12, 540, 860, 22, IDC_STATIC_STATUS);

    // 初始状态：未连接时禁用发送类按钮
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_SEND), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_FILE), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_HISTORY), FALSE);
    EnableWindow(GetDlgItem(g.hwnd, IDC_BTN_DISCONNECT), FALSE);

    // 多行编辑框默认只允许 32K 字符，聊久了就不再刷新（表现为“卡死”），必须放开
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

        case WM_APP_PACKET: {
            std::string* payload = reinterpret_cast<std::string*>(lParam);
            if (payload != nullptr) {
                OnPacket(static_cast<uint16_t>(wParam), *payload);
                delete payload;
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
            g.client.CancelFileSend();  // 让后台发送线程尽快收尾，避免关窗口时卡住
            AppendLog(L"与服务器的连接已断开");
            SetStatus(L"连接已断开");
            ApplyUserList({});
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_CONNECT), TRUE);
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_DISCONNECT), FALSE);
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_SEND), FALSE);
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_FILE), FALSE);
            EnableWindow(GetDlgItem(hwnd, IDC_BTN_HISTORY), FALSE);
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
                    g.client.Send(CMD_PING, std::string());
                }
            }
            return 0;
        }
        case WM_COMMAND: {
            switch (LOWORD(wParam)) {
                case IDC_BTN_CONNECT: DoConnect(); return 0;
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
            // 同样先取消并关闭连接，再等后台线程结束，避免发文件中关窗口卡死
            g.client.CancelFileSend();
            g.client.Close();
            g.client.WaitFileSendDone();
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
    const bool fromCommandLine = !options.host.empty();
    if (effective.host.empty()) effective.host = saved.host;
    if (effective.port == 0) effective.port = saved.port;
    if (effective.nick.empty()) effective.nick = saved.nick;
    const bool autoLogin = fromCommandLine && !options.nick.empty();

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
        std::wstring(L"Pegion 多人聊天室客户端 ") + Utf8ToWide(PEGION_VERSION_SHORT);
    g.hwnd = CreateWindowExW(0, wc.lpszClassName, windowTitle.c_str(),
                             WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX, 120, 80,
                             900, 650, nullptr, nullptr, wc.hInstance, nullptr);
    if (g.hwnd == nullptr) {
        LogError("创建窗口失败");
        return 1;
    }

    CreateControls(effective);
    ShowWindow(g.hwnd, SW_SHOW);
    UpdateWindow(g.hwnd);
    AppendLog(L"欢迎使用 Pegion 多人聊天室 " + Utf8ToWide(PEGION_VERSION_SHORT));
    AppendLog(L"填写昵称后点击“连接并登录”；“发送给”下拉框选择群聊或某位在线用户");

    // 命令行显式给了昵称（且带了地址）就直接登录，省去手工点一次
    if (autoLogin) {
        AppendLogUtf8("命令行指定昵称 " + options.nick + "，自动连接并登录");
        DoConnect();
    } else if (!saved.nick.empty()) {
        AppendLog(L"已载入上次的连接信息，确认后点“连接并登录”");
        LogInfo("已载入上次的连接信息: " + saved.host + ":" + std::to_string(saved.port) +
                " nick=" + saved.nick);
    }

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    Logger::Instance().Close();
    return 0;
}

}  // namespace pegion





