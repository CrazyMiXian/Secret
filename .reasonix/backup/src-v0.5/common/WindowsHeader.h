// WindowsHeader.h —— 统一包含 Windows / WinSock 头文件，避免 winsock.h 与 winsock2.h 冲突
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
