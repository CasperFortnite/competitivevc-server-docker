#pragma once
// Competitive VC - small compatibility layer so the server core builds on Windows and Linux.
// On Windows everything maps to the calls the code always used; on Linux it maps to POSIX sockets.

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

inline void cvcSleepMs(int ms) { Sleep(static_cast<DWORD>(ms)); }
inline void cvcCloseSocket(SOCKET s) { closesocket(s); }
inline void cvcShutdownBoth(SOCKET s) { shutdown(s, SD_BOTH); }
// optName: SO_RCVTIMEO or SO_SNDTIMEO
inline void cvcSetTimeoutMs(SOCKET s, int optName, int ms) {
    DWORD v = static_cast<DWORD>(ms);
    setsockopt(s, SOL_SOCKET, optName, reinterpret_cast<const char*>(&v), sizeof(v));
}
typedef int cvcSockLen;
inline bool cvcTimedOut() { return WSAGetLastError() == WSAETIMEDOUT; }

#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <cerrno>

typedef int SOCKET;
constexpr SOCKET INVALID_SOCKET = -1;
constexpr int SOCKET_ERROR = -1;

inline void cvcSleepMs(int ms) { usleep(static_cast<useconds_t>(ms) * 1000); }
inline void cvcCloseSocket(SOCKET s) { shutdown(s, SHUT_RDWR); close(s); }   // shutdown also wakes a thread blocked on it
inline void cvcShutdownBoth(SOCKET s) { shutdown(s, SHUT_RDWR); }
inline void cvcSetTimeoutMs(SOCKET s, int optName, int ms) {
    timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, optName, &tv, sizeof(tv));
}
typedef socklen_t cvcSockLen;
inline bool cvcTimedOut() { return errno == EAGAIN || errno == EWOULDBLOCK; }
#endif
