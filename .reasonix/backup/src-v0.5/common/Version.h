// Version.h —— 全局唯一版本号定义
//
// 约定：每次功能更新都要在这里递增版本号，并同步更新 Pegion.rc 的 VERSIONINFO，
// 这样资源管理器「属性 → 详细信息」里的文件版本与程序内打印的版本始终一致。
//
// 版本历史：
//   v0.1  首版：群聊 / 单聊 / 在线列表 / 心跳 / 文件传输 / 历史查询 + 万次并发测试
//   v0.2  修复大文件卡死（流式收发 + 队列字节限流 + 背压）、中文文件名、
//         文件类型过滤、私聊历史越权可见；新增登录后回放最近公开消息
//   v0.3  客户端增加发送队列与独立发送线程（网络差不再卡界面）、修复发送中途
//         断开导致卡死；新增文件发送进度条与实时速率
//   v0.4  接收方也显示进度条与速率（FileProgress 增加 outgoing 区分方向）
//   v0.5  客户端/服务端发送队列拆成高优先级与文件两条，传大文件时聊天消息不再
//         被文件块堵住；新增记住上次的服务器地址/端口/昵称；修复命令行中文参数乱码
#pragma once

#define PEGION_VERSION_MAJOR 0
#define PEGION_VERSION_MINOR 5
#define PEGION_VERSION_PATCH 0

// 简短版本，用于窗口标题与命令行输出
#define PEGION_VERSION_SHORT "v0.5"

// 完整版本，用于文件属性与详细输出
#define PEGION_VERSION_FULL "0.5.0.0"

#define PEGION_PRODUCT_NAME "Pegion 多人聊天室"
