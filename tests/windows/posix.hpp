// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The POSIX calls the socket tests use, on Winsock and the C runtime. Only the tests see this: the headers of the same
// names in this folder (sys/socket.h, unistd.h, ...) include it, and the folder is on the tests' include path only.
#pragma once

#if !defined(NOMINMAX)
#define NOMINMAX
#endif
#if !defined(WIN32_LEAN_AND_MEAN)
#define WIN32_LEAN_AND_MEAN
#endif
// The build turns off the C runtime's close, read, unlink and so on (_CRT_DECLARE_NONSTDC_NAMES=0): here close takes a
// socket too.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <direct.h>
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <sys/stat.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

using ssize_t = long long;
using pid_t = int;
using nfds_t = unsigned long;

#define MSG_NOSIGNAL 0
#define SHUT_RD SD_RECEIVE
#define SHUT_WR SD_SEND
#define SHUT_RDWR SD_BOTH
#if !defined(F_OK)
#define F_OK 0
#define W_OK 2
#define R_OK 4
#endif

namespace testsupport {
inline const int winsockStarted = [] {
    // A test that closes a descriptor two times gets EBADF from POSIX. The C runtime ends the process
    // for that, unless it has a handler that returns.
    ::_set_invalid_parameter_handler([](const wchar_t*, const wchar_t*, const wchar_t*, unsigned, uintptr_t) {});
    WSADATA data;
    return ::WSAStartup(MAKEWORD(2, 2), &data);
}();
}  // namespace testsupport

// A socket, or else a descriptor of the C runtime.
inline int close(int fd)
{
    if (::closesocket(static_cast<SOCKET>(fd)) == 0)
        return 0;
    return ::_close(fd);
}
inline int read(int fd, void* data, std::size_t size) { return ::_read(fd, data, static_cast<unsigned>(size)); }
inline int write(int fd, const void* data, std::size_t size) { return ::_write(fd, data, static_cast<unsigned>(size)); }
inline int unlink(const char* path) { return ::_unlink(path); }
inline int rmdir(const char* path) { return ::_rmdir(path); }
inline int getpid() { return ::_getpid(); }
inline FILE* fdopen(int fd, const char* mode) { return ::_fdopen(fd, mode); }

// A "/tmp/" name goes into the working folder: Windows has no /tmp.
inline int mkstemp(char* pattern)
{
    if (std::strncmp(pattern, "/tmp/", 5) == 0)
        std::memmove(pattern, pattern + 5, std::strlen(pattern + 5) + 1);
    if (::_mktemp_s(pattern, std::strlen(pattern) + 1) != 0)
        return -1;
    return ::_open(pattern, _O_CREAT | _O_EXCL | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
}

// Two ends of one loopback TCP connection (the arguments are the AF_UNIX stream pair's and are not used).
inline int socketpair(int, int, int, int ends[2])
{
    const SOCKET listener = ::socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int size = sizeof address;
    SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
    if (::bind(listener, reinterpret_cast<sockaddr*>(&address), size) == 0 && ::listen(listener, 1) == 0 &&
        ::getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) == 0) {
        a = ::socket(AF_INET, SOCK_STREAM, 0);
        if (::connect(a, reinterpret_cast<sockaddr*>(&address), size) == 0)
            b = ::accept(listener, nullptr, nullptr);
    }
    ::closesocket(listener);
    if (b == INVALID_SOCKET) {
        ::closesocket(a);
        return -1;
    }
    ends[0] = static_cast<int>(a);
    ends[1] = static_cast<int>(b);
    return 0;
}
inline int usleep(unsigned microseconds)
{
    ::Sleep((microseconds + 999) / 1000);
    return 0;
}
inline unsigned sleep(unsigned seconds)
{
    ::Sleep(seconds * 1000);
    return 0;
}
inline int poll(WSAPOLLFD* fds, nfds_t count, int timeoutMs) { return ::WSAPoll(fds, count, timeoutMs); }

// The CPU time of this process (RUSAGE_SELF only), from GetProcessTimes.
#define RUSAGE_SELF 0
struct rusage
{
    timeval ru_utime;
    timeval ru_stime;
};
inline int getrusage(int, rusage* usage)
{
    FILETIME created, exited, kernel, user;
    if (!::GetProcessTimes(::GetCurrentProcess(), &created, &exited, &kernel, &user))
        return -1;
    const auto toTimeval = [](const FILETIME& f) {  // 100-nanosecond ticks
        const unsigned long long ticks = (static_cast<unsigned long long>(f.dwHighDateTime) << 32) | f.dwLowDateTime;
        return timeval{static_cast<long>(ticks / 10000000), static_cast<long>(ticks % 10000000 / 10)};
    };
    usage->ru_utime = toTimeval(user);
    usage->ru_stime = toTimeval(kernel);
    return 0;
}

// Winsock takes `const char*` where POSIX takes `const void*`, and SO_RCVTIMEO is a count of milliseconds, not a timeval.
inline int setsockopt(int s, int level, int name, const void* value, socklen_t length)
{
    DWORD ms = 0;
    if (level == SOL_SOCKET && (name == SO_RCVTIMEO || name == SO_SNDTIMEO) && length == sizeof(timeval)) {
        const auto* t = static_cast<const timeval*>(value);
        ms = static_cast<DWORD>(t->tv_sec * 1000 + t->tv_usec / 1000);
        value = &ms;
        length = sizeof ms;
    }
    return ::setsockopt(static_cast<SOCKET>(s), level, name, static_cast<const char*>(value), static_cast<int>(length));
}
inline int getsockopt(int s, int level, int name, void* value, socklen_t* length)
{
    return ::getsockopt(static_cast<SOCKET>(s), level, name, static_cast<char*>(value), length);
}
