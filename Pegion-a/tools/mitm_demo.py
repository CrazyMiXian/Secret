#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mitm_demo.py —— 安全即时通信系统的「中间人篡改」演示代理

用途
----
课设答辩时演示"消息在传输途中被截获并修改"会发生什么。它在本机启动一个 TCP 代理：
客户端连到代理端口，代理把流量原样转发给真实服务器，**只对指定的报文做一字节篡改**，
其余字节完全不动。

它是**针对本项目自定义协议**的测试工具，只能用于验证自己这套系统的完整性与验签机制，
不具备攻击其它任何系统的能力。

它改什么
--------
只改客户端 -> 服务器方向的加密消息（CMD_SECURE_MSG / CMD_GROUP_SECURE_MSG），
可选三种策略：

    cipher     改一个密文字节        -> 预期：SM3 摘要不一致，消息被丢弃
    signature  改一个签名字节        -> 预期：SM2 验签失败，消息被丢弃
    digest     改一个摘要字节        -> 预期：摘要不一致，消息被丢弃

握手、心跳、注册、登录等报文一律原样转发，因此不影响你正常登录。

用法
----
    # 终端 1：服务器
    .\\Pegion.exe --server --port 9000

    # 终端 2：代理（监听 9100，转发到 127.0.0.1:9000，篡改第 1 条密文的密文段）
    python tools\\mitm_demo.py --listen 9100 --target 127.0.0.1:9000 --mode cipher

    # 终端 3/4：两个客户端，「服务器」填 127.0.0.1，「端口」填 9100（注意是代理端口）
    .\\Pegion.exe --client --nick alice
    .\\Pegion.exe --client --nick bob

然后在 alice 窗口给 bob 发一条私聊，bob 窗口应立刻出现：

    !!! 安全告警：来自 alice 的消息被拦截 —— 消息摘要不一致（内容可能被篡改）

换 --mode signature / --mode digest 再发一条，会看到对应的另一条告警。

参数
----
    --listen      代理监听端口（客户端连这个）
    --target      真实服务器 host:port
    --mode        cipher | signature | digest（默认 cipher）
    --nth         篡改第几条匹配的消息（默认 1；设为 0 表示每条都改）
    --which       private | group | any（默认 any）
    --dry-run     只打印将要篡改的位置，不真的改（用于确认解析是否正确）
"""

import argparse
import socket
import struct
import sys
import threading

# ---------------------------------------------------------------------------
# 协议常量（与 src/common/Protocol.h 保持一致）
# ---------------------------------------------------------------------------
CMD_SECURE_MSG = 46          # C->S 加密单聊：[str to][SecureMessage]
CMD_GROUP_SECURE_MSG = 48    # C->S 加密群聊：[SecureMessage]
CMD_NAMES = {
    40: "REGISTER", 41: "REGISTER_ACK", 42: "CHALLENGE", 43: "LOGIN_RESPONSE",
    44: "PUBKEY_QUERY", 45: "PUBKEY_ACK", 46: "SECURE_MSG", 47: "SECURE_MSG_BC",
    48: "GROUP_SECURE_MSG", 49: "GROUP_SECURE_MSG_BC", 50: "GROUP_KEY_DIST",
    51: "GROUP_KEY_FWD", 52: "OFFLINE_COUNT",
}

HEADER_LEN = 8               # u32 length + u16 command + u16 seq
MAX_PACKET = 4 * 1024 * 1024

_lock = threading.Lock()
_counter = {"n": 0}          # 已篡改的条数（跨连接共享，便于 --nth 计数）


def log(text):
    # 注意：日志失败绝不能影响转发。早期版本这里直接 print，一旦 stdout 不可用
    # （例如输出被重定向、父进程已退出、管道被关闭），print 会抛 BrokenPipeError，
    # 而它发生在转发循环里 -> 转发线程直接退出 -> 客户端"连上一会儿就断"。
    with _lock:
        try:
            print(text, flush=True)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 报文解析：本项目所有字符串都是「u32 长度 + 内容」，整数一律大端
# ---------------------------------------------------------------------------
def read_str(buf, pos):
    """从 buf[pos:] 读一个长度前缀字符串，返回 (内容, 内容起始偏移, 下一字段偏移)。"""
    if pos + 4 > len(buf):
        raise ValueError("字段越界（读长度时）")
    (n,) = struct.unpack_from(">I", buf, pos)
    start = pos + 4
    if start + n > len(buf):
        raise ValueError("字段越界（读内容时）")
    return buf[start:start + n], start, start + n


def parse_secure_message(buf, pos):
    """解析 SecureMessage，返回 {字段名: (起始偏移, 长度)} 与结束偏移。

    字段顺序（与 common/Protocol.h 的 PutSecureMessage 完全一致）：
      u32 msgId | u64 timestamp | u32 epoch | str nonce | str encKey
      | str cipher | str signature | str digest
    """
    fields = {}
    if pos + 4 + 8 + 4 > len(buf):
        raise ValueError("SecureMessage 头部越界")
    pos += 4          # msgId
    pos += 8          # timestamp
    pos += 4          # epoch
    for name in ("nonce", "encKey", "cipher", "signature", "digest"):
        content, start, pos = read_str(buf, pos)
        fields[name] = (start, len(content))
    return fields, pos


def locate_target(cmd, payload):
    """定位要篡改的字段，返回 (字段名, (起始偏移, 长度), 收件人)。

    CMD_SECURE_MSG 的报文体是 [str to][SecureMessage]；
    CMD_GROUP_SECURE_MSG 的报文体直接就是 SecureMessage（群聊无收件人字段）。
    """
    if cmd == CMD_SECURE_MSG:
        to, _, pos = read_str(payload, 0)
        fields, _ = parse_secure_message(payload, pos)
        return fields, to.decode("utf-8", "replace")
    if cmd == CMD_GROUP_SECURE_MSG:
        fields, _ = parse_secure_message(payload, 0)
        return fields, "#group"
    raise ValueError("不是加密消息")


def mutate(payload, cmd, mode, dry_run):
    """返回 (new_payload, 说明)；无法篡改时返回 (None, 原因)。"""
    fields, target = locate_target(cmd, payload)
    if mode not in fields:
        return None, "报文体里没有 %s 字段" % mode
    start, length = fields[mode]
    if length == 0:
        return None, "%s 字段为空（群聊消息没有密钥包裹是正常的）" % mode

    # 挑字段中间的一个字节来改，避免刚好碰到长度前缀之类的元数据
    offset = start + length // 2
    old = payload[offset:offset + 1]
    if len(old) != 1:
        return None, "偏移越界"
    new = bytes([old[0] ^ 0x01])          # 翻转最低位，保证一定变化

    desc = "cmd=%-16s 收件人=%-16s 字段=%s 第 %d 字节: %02x -> %02x" % (
        CMD_NAMES.get(cmd, str(cmd)), target, mode, length // 2, old[0], new[0])
    if dry_run:
        return None, "[dry-run] 将篡改 " + desc

    data = bytearray(payload)
    data[offset:offset + 1] = new
    return bytes(data), desc


# ---------------------------------------------------------------------------
# 转发
# ---------------------------------------------------------------------------
def relay_raw(src, dst, tag):
    """原样转发一个方向（服务器 -> 客户端），不做解析。"""
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    except Exception as exc:  # 任何意外都不该让另一方向静默僵死
        log("[%s] 转发异常（服务器->客户端）：%r" % (tag, exc))
    finally:
        log("[%s] 连接结束" % tag)
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay_with_tamper(src, dst, tag, args):
    """客户端 -> 服务器方向：按报文分帧，对加密消息按策略篡改。"""
    buf = bytearray()
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            buf.extend(data)

            # 尽可能多地把完整报文切出来
            while len(buf) >= HEADER_LEN:
                (total,) = struct.unpack_from(">I", buf, 0)
                if total < HEADER_LEN or total > MAX_PACKET:
                    log("[%s] 报文长度非法(%d)，改为原样透传剩余字节" % (tag, total))
                    dst.sendall(bytes(buf))
                    buf.clear()
                    break
                if len(buf) < total:
                    break                     # 半包，等更多数据
                (cmd,) = struct.unpack_from(">H", buf, 4)
                packet = bytes(buf[:total])
                buf = buf[total:]

                payload = packet[HEADER_LEN:]
                new_payload = None          # None 表示"不改，原样转发"
                note = None
                if cmd in (CMD_SECURE_MSG, CMD_GROUP_SECURE_MSG):
                    which = args.which
                    is_private = (cmd == CMD_SECURE_MSG)
                    if which == "any" or (which == "private" and is_private) or \
                       (which == "group" and not is_private):
                        with _lock:
                            index = _counter["n"]
                        if args.nth == 0 or index < args.nth:
                            try:
                                new_payload, note = mutate(payload, cmd, args.mode, args.dry_run)
                            except ValueError as exc:
                                note = "解析失败：%s" % exc
                            if note:
                                _counter["n"] += 1
                                log("[%s] %s" % (tag, ("篡改 " if new_payload else "") + note))
                        elif index == args.nth:
                            log("[%s] 已篡改 %d 条，后续报文原样转发" % (tag, index))

                if new_payload is not None:
                    packet = packet[:HEADER_LEN] + new_payload
                dst.sendall(packet)
    except OSError:
        pass
    except Exception as exc:
        log("[%s] 转发异常（客户端->服务器）：%r" % (tag, exc))
    finally:
        log("[%s] 连接结束" % tag)
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle_client(client_sock, addr, args, conn_id):
    tag = "C%d" % conn_id
    try:
        server_sock = socket.create_connection(args.target, timeout=5)
        # ===== 关键修复 =====
        # create_connection(timeout=5) 会把 5 秒超时**留在返回的 socket 上**。
        # 之后 relay_raw 里 src.recv() 一旦空闲 5 秒就会抛 socket.timeout
        # （TimeoutError 是 OSError 的子类，被 except OSError 静默吞掉），
        # 转发线程退出 -> finally 里 shutdown(SHUT_WR) -> 客户端"连上 5 秒后被断开"。
        # 这个现象在空闲时最明显（不聊天就没有数据流动），实测正是登录后 5 秒断开。
        # 连接已经建立，后续必须是阻塞模式。
        server_sock.settimeout(None)
    except OSError as exc:
        log("[%s] 无法连接目标服务器：%s" % (tag, exc))
        client_sock.close()
        return

    # 客户端侧同样确保是阻塞模式（accept 出的 socket 默认继承监听 socket，
    # 这里显式设置，避免将来改动 listen socket 的超时又踩同一个坑）
    try:
        client_sock.settimeout(None)
    except OSError:
        pass

    log("[%s] 新连接 %s:%d -> 服务器 %s:%d（mode=%s, nth=%s）" % (
        tag, addr[0], addr[1], args.target[0], args.target[1], args.mode,
        "全部" if args.nth == 0 else args.nth))

    t1 = threading.Thread(target=relay_with_tamper,
                          args=(client_sock, server_sock, tag, args), daemon=True)
    t2 = threading.Thread(target=relay_raw,
                          args=(server_sock, client_sock, tag), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    client_sock.close()
    server_sock.close()


def main():
    parser = argparse.ArgumentParser(
        description="安全即时通信系统 —— 中间人篡改演示代理（仅用于验证本项目的完整性校验）")
    parser.add_argument("--listen", type=int, default=9100, help="代理监听端口（默认 9100）")
    parser.add_argument("--target", default="127.0.0.1:9000",
                        help="真实服务器地址，形如 127.0.0.1:9000（默认）")
    parser.add_argument("--mode", choices=["cipher", "signature", "digest"],
                        default="cipher", help="篡改哪个字段（默认 cipher）")
    parser.add_argument("--nth", type=int, default=1,
                        help="只篡改第几条匹配的消息，0 表示全改（默认 1）")
    parser.add_argument("--which", choices=["private", "group", "any"],
                        default="any", help="只处理单聊/群聊/全部（默认 any）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只打印将要篡改的位置，不真的修改")
    args = parser.parse_args()

    host, _, port = args.target.partition(":")
    args.target = (host, int(port or "9000"))

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Windows 上 SO_REUSEADDR 允许多个进程绑同一端口并且互相抢连接，
    # 很容易出现"上一个代理没退干净、新代理抢不到连接"的怪现象。
    # 这里改用独占绑定：端口被占时直接报错，而不是悄悄起一个收不到连接的实例。
    if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", args.listen))
    except OSError as exc:
        log("端口 %d 绑定失败：%s" % (args.listen, exc))
        log("提示：可能已经有一个代理在跑。用下面的命令清掉残留的 python 进程：")
        log("      Get-Process | Where-Object { $_.ProcessName -like '*python*' } | Stop-Process -Force")
        sys.exit(1)
    srv.listen(8)

    log("=" * 72)
    log("中间人篡改演示代理已启动")
    log("  监听 0.0.0.0:%d  ->  转发到 %s:%d" % (args.listen, args.target[0], args.target[1]))
    log("  篡改策略: %s（第 %s 条%s）%s" % (
        args.mode,
        "全部" if args.nth == 0 else str(args.nth),
        {"private": "单聊", "group": "群聊", "any": "单聊+群聊"}[args.which],
        "  [dry-run：不会真的改]" if args.dry_run else ""))
    log("  说明：客户端的「服务器端口」要填 %d（代理端口），而不是 %d" % (
        args.listen, args.target[1]))
    log("  预期结果：接收方弹出「!!! 安全告警：…被拦截…」，消息不会显示")
    log("=" * 72)

    conn_id = 0
    try:
        while True:
            client_sock, addr = srv.accept()
            conn_id += 1
            threading.Thread(target=handle_client,
                             args=(client_sock, addr, args, conn_id), daemon=True).start()
    except KeyboardInterrupt:
        log("\n代理已停止")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
