// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/client.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <deque>
#include <map>
#include <random>

#include "http/base64.hpp"
#include "http/internal/tls_stream.hpp"
#include "http/thread_pool.hpp"
#include "http/utf8.hpp"
#include "http/websocket.hpp"

namespace http {

namespace {

bool equalsNoCase(std::string_view a, std::string_view b)
{
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i)
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i])))
            return false;
    return true;
}

bool containsTokenNoCase(std::string_view list, std::string_view token)
{
    std::size_t start = 0;
    while (start <= list.size()) {
        std::size_t end = list.find(',', start);
        if (end == std::string_view::npos)
            end = list.size();
        std::string_view item = list.substr(start, end - start);
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t'))
            item.remove_prefix(1);
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t'))
            item.remove_suffix(1);
        if (equalsNoCase(item, token))
            return true;
        start = end + 1;
    }
    return false;
}

}  // namespace

struct Exchange;

/// A connection to one host and port: in use by one exchange, or idle in the pool.
struct Conn
{
    std::string key;
    std::shared_ptr<net::TcpConnection> tcp;
    std::shared_ptr<internal::TlsStream> tls;  ///< https: the bytes go through it
    std::uint64_t idleTimer = 0;
    bool reused = false;

    bool isOpen() const { return tls ? tls->isOpen() : tcp->isOpen(); }
    void write(const unsigned char* data, std::size_t size, net::IoCallback done)
    {
        if (tls)
            tls->asyncWrite(data, size, std::move(done));
        else
            tcp->asyncWrite(data, size, std::move(done));
    }
    void read(net::IoCallback done)
    {
        if (tls)
            tls->asyncRead(nullptr, 0, std::move(done));
        else
            tcp->asyncRead(nullptr, 0, std::move(done));
    }
    void close()
    {
        if (tls)
            tls->close();
        else
            tcp->close();
    }
};

struct Exchange
{
    std::uint64_t id = 0;
    ClientRequest request;
    ClientHandlers handlers;
    std::shared_ptr<Conn> conn;
    std::string out;  ///< the bytes being written; alive until the write completes
    std::string in;   ///< bytes read and not parsed yet
    enum class Body : std::uint8_t { None, Length, Chunked, UntilClose } body = Body::None;
    enum class Stage : std::uint8_t { Waiting, Connecting, Head, Body, Done } stage = Stage::Waiting;
    std::uint64_t remaining = 0;  ///< of the Content-Length, or of the current chunk
    bool inChunkData = false;
    bool keepConnection = true;
    bool gotBytes = false;
    bool retried = false;
    /// A WebSocket handshake: the key sent, and what to call once it is open (or not).
    bool webSocket = false;
    std::string webSocketKey;
    std::size_t maxMessageBytes = 0;
    ClientWebSocketHandlers webSocketHandlers;
    std::uint64_t timeoutTimer = 0;
    std::uint64_t connectTimer = 0;
    std::unique_ptr<net::FdWatcher> connectWatch;
    int connectFd = -1;
};

struct Client::Impl : std::enable_shared_from_this<Client::Impl>
{
    net::IoLoop& loop;
    ClientOptions options;
    std::unique_ptr<ThreadPool> resolver;
    std::map<std::uint64_t, std::shared_ptr<Exchange>> exchanges;
    std::map<std::string, std::vector<std::shared_ptr<Conn>>> idle;
    std::map<std::string, std::size_t> active;  ///< connections in use or being opened, by host
    std::map<std::string, std::deque<std::uint64_t>> waiting;
    std::uint64_t nextId = 1;
    std::uint64_t connects = 0, reused = 0;
    bool closed = false;
    internal::TlsContext tlsContext;  ///< made with the first https request

    Impl(net::IoLoop& l, ClientOptions o) : loop(l), options(o) {}

    static std::string keyOf(const ClientRequest& r)
    {
        return (r.tls ? "https:" : "") + r.host + ":" + std::to_string(r.port);
    }

    void start(std::uint64_t id)
    {
        const auto it = exchanges.find(id);
        if (it == exchanges.end())
            return;
        const std::shared_ptr<Exchange> e = it->second;
        if (e->request.timeout.count() > 0 && !e->timeoutTimer) {
            std::weak_ptr<Impl> weak = shared_from_this();
            try {
                e->timeoutTimer = loop.addTimer(e->request.timeout, [weak, id] {
                    if (auto self = weak.lock())
                        self->fail(id, ETIMEDOUT, "The request timed out", true);
                });
            } catch (const std::exception&) {
                fail(id, ENOBUFS, "No timer is free for the request's timeout", true);
                return;
            }
        }
        const std::string key = keyOf(e->request);
        auto& pool = idle[key];
        while (!pool.empty() && !e->webSocket) {
            std::shared_ptr<Conn> c = pool.back();
            pool.pop_back();
            if (c->idleTimer)
                loop.cancelTimer(c->idleTimer);
            c->idleTimer = 0;
            if (!c->isOpen())
                continue;
            c->reused = true;
            ++reused;
            ++active[key];
            e->conn = c;
            send(e);
            return;
        }
        if (active[key] >= options.maxConnectionsPerHost) {
            waiting[key].push_back(id);
            return;
        }
        ++active[key];
        e->stage = Exchange::Stage::Connecting;
        resolve(e);
    }

    void resolve(const std::shared_ptr<Exchange>& e)
    {
        const std::string host = e->request.host;
        const std::uint16_t port = e->request.port;
        sockaddr_storage address{};
        socklen_t length = 0;
        if (numeric(host, port, address, length)) {
            connectTo(e, address, length);
            return;
        }
        if (!resolver)
            resolver = std::make_unique<ThreadPool>(options.resolverThreads ? options.resolverThreads : 1, 1024);
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        resolver->enqueue([weak, host, port, id, &loop = this->loop] {
            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_STREAM;
            addrinfo* result = nullptr;
            const int rc = ::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &result);
            sockaddr_storage address{};
            socklen_t length = 0;
            if (rc == 0 && result) {
                // IPv4 first: a server that listens on 0.0.0.0 answers there, and most do.
                const addrinfo* pick = result;
                for (const addrinfo* a = result; a; a = a->ai_next)
                    if (a->ai_family == AF_INET) {
                        pick = a;
                        break;
                    }
                std::memcpy(&address, pick->ai_addr, pick->ai_addrlen);
                length = socklen_t(pick->ai_addrlen);
            }
            if (result)
                ::freeaddrinfo(result);
            loop.post([weak, id, rc, address, length] {
                auto self = weak.lock();
                if (!self)
                    return;
                const auto it = self->exchanges.find(id);
                if (it == self->exchanges.end())
                    return;
                if (rc != 0 || length == 0) {
                    self->fail(id, EHOSTUNREACH, std::string("Unable to resolve the host: ") + ::gai_strerror(rc), false);
                    return;
                }
                self->connectTo(it->second, address, length);
            });
        });
    }

    static bool numeric(const std::string& host, std::uint16_t port, sockaddr_storage& address, socklen_t& length)
    {
        auto* v4 = reinterpret_cast<sockaddr_in*>(&address);
        if (::inet_pton(AF_INET, host.c_str(), &v4->sin_addr) == 1) {
            v4->sin_family = AF_INET;
            v4->sin_port = htons(port);
            length = sizeof(sockaddr_in);
            return true;
        }
        auto* v6 = reinterpret_cast<sockaddr_in6*>(&address);
        if (::inet_pton(AF_INET6, host.c_str(), &v6->sin6_addr) == 1) {
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(port);
            length = sizeof(sockaddr_in6);
            return true;
        }
        if (host == "localhost") {
            v4->sin_family = AF_INET;
            v4->sin_port = htons(port);
            v4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            length = sizeof(sockaddr_in);
            return true;
        }
        return false;
    }

    void connectTo(const std::shared_ptr<Exchange>& e, const sockaddr_storage& address, socklen_t length)
    {
        const int fd = ::socket(address.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            fail(e->id, errno, std::strerror(errno), false);
            return;
        }
        int one = 1;
        ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        ++connects;
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&address), length) == 0) {
            connected(e, fd);
            return;
        }
        if (errno != EINPROGRESS) {
            const int err = errno;
            ::close(fd);
            fail(e->id, err, std::strerror(err), false);
            return;
        }
        e->connectFd = fd;
        e->connectWatch = std::make_unique<net::FdWatcher>(loop, fd);
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        e->connectWatch->start(net::FdWatcher::Writable, [weak, id](std::uint32_t) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->exchanges.find(id);
            if (it == self->exchanges.end())
                return;
            const std::shared_ptr<Exchange> ex = it->second;
            const int cfd = ex->connectFd;
            ex->connectWatch->stop();
            if (ex->connectTimer)
                self->loop.cancelTimer(ex->connectTimer);
            ex->connectTimer = 0;
            int err = 0;
            socklen_t len = sizeof err;
            ::getsockopt(cfd, SOL_SOCKET, SO_ERROR, &err, &len);
            ex->connectFd = -1;
            if (err) {
                ::close(cfd);
                self->fail(id, err, std::strerror(err), false);
                return;
            }
            self->connected(ex, cfd);
        });
        try {
            e->connectTimer = loop.addTimer(options.connectTimeout, [weak, id] {
                if (auto self = weak.lock())
                    self->fail(id, ETIMEDOUT, "Connection timed out", true);
            });
        } catch (const std::exception&) {
            // The loop's timer slots are all taken: the connect goes on without its own timeout (the system's applies).
        }
    }

    void connected(const std::shared_ptr<Exchange>& e, int fd)
    {
        auto c = std::make_shared<Conn>();
        c->key = keyOf(e->request);
        c->tcp = std::make_shared<net::TcpConnection>(loop, fd);
        e->conn = c;
        if (e->request.tls) {
            try {
                if (!tlsContext)
                    tlsContext = internal::makeClientTlsContext(options.verifyPeer, options.caFile);
                c->tls = std::make_shared<internal::TlsStream>(c->tcp, tlsContext, e->request.host);
            } catch (const std::exception& error) {
                c->close();
                fail(e->id, EPROTO, error.what(), false);
                return;
            }
        }
        send(e);
    }

    void send(const std::shared_ptr<Exchange>& e)
    {
        const ClientRequest& r = e->request;
        std::string& out = e->out;
        out.clear();
        out.reserve(256 + r.body.size());
        out += r.method;
        out += ' ';
        out += r.target.empty() ? "/" : r.target;
        out += " HTTP/1.1\r\n";
        bool hasHost = false, hasLength = false, hasConnection = false, hasTransfer = false;
        for (const auto& [name, value] : r.headers) {
            hasHost = hasHost || equalsNoCase(name, "host");
            hasLength = hasLength || equalsNoCase(name, "content-length");
            hasConnection = hasConnection || equalsNoCase(name, "connection");
            hasTransfer = hasTransfer || equalsNoCase(name, "transfer-encoding");
            out += name;
            out += ": ";
            out += value;
            out += "\r\n";
        }
        if (!hasHost) {
            out += "Host: ";
            const bool v6 = r.host.find(':') != std::string::npos;
            out += v6 ? "[" + r.host + "]" : r.host;
            if (r.port != (r.tls ? 443 : 80)) {
                out += ':';
                out += std::to_string(r.port);
            }
            out += "\r\n";
        }
        if (!hasLength && !hasTransfer && (!r.body.empty() || r.method == "POST" || r.method == "PUT" || r.method == "PATCH")) {
            out += "Content-Length: ";
            out += std::to_string(r.body.size());
            out += "\r\n";
        }
        if (!hasConnection)
            out += r.keepAlive ? "Connection: keep-alive\r\n" : "Connection: close\r\n";
        out += "\r\n";
        out += r.body;
        e->keepConnection = r.keepAlive;
        e->stage = Exchange::Stage::Head;
        e->in.clear();
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        e->conn->write(reinterpret_cast<const unsigned char*>(out.data()), out.size(), [weak, id](net::IoResult res) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->exchanges.find(id);
            if (it == self->exchanges.end())
                return;
            if (!res.ok) {
                self->connectionFailed(it->second, res.errorCode ? res.errorCode : EPIPE);
                return;
            }
            self->readMore(it->second);
        });
    }

    void readMore(const std::shared_ptr<Exchange>& e)
    {
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        e->conn->read([weak, id](net::IoResult res) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->exchanges.find(id);
            if (it == self->exchanges.end())
                return;
            const std::shared_ptr<Exchange> ex = it->second;
            if (!res.ok || res.bytes == 0) {
                if (ex->stage == Exchange::Stage::Body && ex->body == Exchange::Body::UntilClose) {
                    ex->keepConnection = false;
                    self->finish(ex);
                    return;
                }
                self->connectionFailed(ex, res.ok ? ECONNRESET : (res.errorCode ? res.errorCode : ECONNRESET));
                return;
            }
            ex->gotBytes = true;
            ex->in.append(reinterpret_cast<const char*>(res.data), res.bytes);
            if (!self->parse(ex))
                return;
            if (ex->stage != Exchange::Stage::Done)
                self->readMore(ex);
        });
    }

    /// Parse what is in `e->in`: false when the exchange ended (finished or failed) here.
    bool parse(const std::shared_ptr<Exchange>& e)
    {
        const std::uint64_t id = e->id;
        if (e->stage == Exchange::Stage::Head) {
            const std::size_t end = e->in.find("\r\n\r\n");
            if (end == std::string::npos) {
                if (e->in.size() > 64 * 1024) {
                    fail(id, EPROTO, "The response head is too large", true);
                    return false;
                }
                return true;
            }
            ClientResponseHead head;
            const std::string_view text(e->in.data(), end);
            std::size_t lineEnd = text.find("\r\n");
            const std::string_view status = text.substr(0, lineEnd);
            if (status.size() < 12 || status.compare(0, 5, "HTTP/") != 0) {
                fail(id, EPROTO, "Bad response line", true);
                return false;
            }
            const bool http10 = status.compare(0, 8, "HTTP/1.0") == 0;
            head.status = std::atoi(std::string(status.substr(9, 3)).c_str());
            if (status.size() > 13)
                head.reason = std::string(status.substr(13));
            std::size_t pos = lineEnd == std::string_view::npos ? text.size() : lineEnd + 2;
            std::string_view contentLength, transferEncoding, connection;
            while (pos < text.size()) {
                std::size_t next = text.find("\r\n", pos);
                if (next == std::string_view::npos)
                    next = text.size();
                const std::string_view line = text.substr(pos, next - pos);
                const std::size_t colon = line.find(':');
                if (colon != std::string_view::npos) {
                    std::string_view value = line.substr(colon + 1);
                    while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                        value.remove_prefix(1);
                    while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
                        value.remove_suffix(1);
                    const std::string_view name = line.substr(0, colon);
                    head.headers.emplace_back(std::string(name), std::string(value));
                    if (equalsNoCase(name, "content-length"))
                        contentLength = value;
                    else if (equalsNoCase(name, "transfer-encoding"))
                        transferEncoding = value;
                    else if (equalsNoCase(name, "connection"))
                        connection = value;
                }
                pos = next + 2;
            }
            if (e->webSocket) {
                e->in.erase(0, end + 4);
                upgraded(e, std::move(head));
                return false;
            }
            if (head.status >= 100 && head.status < 200 && head.status != 101) {
                // An interim answer (100 Continue): the real one follows.
                e->in.erase(0, end + 4);
                return parse(e);
            }
            if (containsTokenNoCase(connection, "close") || (http10 && !containsTokenNoCase(connection, "keep-alive")))
                e->keepConnection = false;
            if (e->request.method == "HEAD" || head.status == 204 || head.status == 304 || head.status == 101) {
                e->body = Exchange::Body::None;
            } else if (containsTokenNoCase(transferEncoding, "chunked")) {
                e->body = Exchange::Body::Chunked;
                e->inChunkData = false;
            } else if (!contentLength.empty()) {
                e->body = Exchange::Body::Length;
                e->remaining = std::strtoull(std::string(contentLength).c_str(), nullptr, 10);
            } else {
                e->body = Exchange::Body::UntilClose;
                e->keepConnection = false;
            }
            // The views above point into the head: it goes only now.
            e->in.erase(0, end + 4);
            e->stage = Exchange::Stage::Body;
            if (e->handlers.onHead)
                e->handlers.onHead(std::move(head));
            if (exchanges.find(id) == exchanges.end())
                return false;  // canceled from the handler
            if (e->body == Exchange::Body::None || (e->body == Exchange::Body::Length && e->remaining == 0)) {
                finish(e);
                return false;
            }
        }
        if (e->stage != Exchange::Stage::Body)
            return true;
        switch (e->body) {
            case Exchange::Body::Length: {
                const std::size_t n = std::size_t(std::min<std::uint64_t>(e->remaining, e->in.size()));
                if (n) {
                    deliver(e, std::string_view(e->in.data(), n));
                    if (exchanges.find(id) == exchanges.end())
                        return false;
                    e->in.erase(0, n);
                    e->remaining -= n;
                }
                if (e->remaining == 0) {
                    finish(e);
                    return false;
                }
                return true;
            }
            case Exchange::Body::UntilClose:
                if (!e->in.empty()) {
                    deliver(e, e->in);
                    if (exchanges.find(id) == exchanges.end())
                        return false;
                    e->in.clear();
                }
                return true;
            case Exchange::Body::Chunked:
                for (;;) {
                    if (!e->inChunkData) {
                        const std::size_t lineEnd = e->in.find("\r\n");
                        if (lineEnd == std::string::npos)
                            return true;
                        const std::uint64_t size = std::strtoull(e->in.c_str(), nullptr, 16);
                        if (size == 0) {
                            // The last chunk, then trailers up to an empty line.
                            const bool noTrailers = e->in.compare(lineEnd + 2, 2, "\r\n") == 0;
                            const std::size_t trailersEnd = e->in.find("\r\n\r\n", lineEnd);
                            if (!noTrailers && trailersEnd == std::string::npos)
                                return true;
                            e->in.erase(0, noTrailers ? lineEnd + 4 : trailersEnd + 4);
                            finish(e);
                            return false;
                        }
                        e->remaining = size;
                        e->inChunkData = true;
                        e->in.erase(0, lineEnd + 2);
                    }
                    if (e->in.empty())
                        return true;
                    const std::size_t n = std::size_t(std::min<std::uint64_t>(e->remaining, e->in.size()));
                    deliver(e, std::string_view(e->in.data(), n));
                    if (exchanges.find(id) == exchanges.end())
                        return false;
                    e->in.erase(0, n);
                    e->remaining -= n;
                    if (e->remaining > 0)
                        return true;
                    if (e->in.size() < 2)
                        return true;  // the CRLF after the data comes with the next read
                    e->in.erase(0, 2);
                    e->inChunkData = false;
                }
            case Exchange::Body::None: break;
        }
        return true;
    }

    // ---------------------------------------------------------------- WebSockets ---

    struct Socket
    {
        std::uint64_t id = 0;
        std::shared_ptr<Conn> conn;
        ClientWebSocketHandlers handlers;
        std::size_t maxMessageBytes = 0;
        std::string in;        ///< bytes read and not parsed yet
        std::string message;   ///< the fragments of a message so far
        bool messageBinary = false;
        bool inMessage = false;
        std::string out;       ///< frames queued behind the write in flight
        std::string writing;   ///< the frames being written
        bool closeSent = false;
        bool ended = false;
        int closeCode = 1005;
        std::string closeReason;
        std::uint64_t closeTimer = 0;
    };
    std::map<std::uint64_t, std::shared_ptr<Socket>> sockets;
    std::uint64_t maskState = 0;

    /// Masking keys: xorshift from a seed the system gave (RFC 6455 asks keys a peer cannot guess ahead).
    std::uint32_t maskKey()
    {
        if (maskState == 0) {
            std::random_device device;
            maskState = (std::uint64_t(device()) << 32) | device() | 1;
        }
        maskState ^= maskState << 13;
        maskState ^= maskState >> 7;
        maskState ^= maskState << 17;
        return std::uint32_t(maskState >> 16);
    }

    void appendMasked(WsOpcode opcode, std::string_view payload, std::string& out)
    {
        char head[14];
        std::size_t n = encodeFrameHeader(opcode, payload.size(), true, head);
        head[1] = char(static_cast<unsigned char>(head[1]) | 0x80);  // masked
        const std::uint32_t key = maskKey();
        std::memcpy(head + n, &key, 4);
        n += 4;
        out.append(head, n);
        const std::size_t at = out.size();
        out.append(payload);
        applyMask(&out[at], payload.size(), reinterpret_cast<const std::uint8_t*>(&key));
    }

    void upgraded(const std::shared_ptr<Exchange>& e, ClientResponseHead&& head)
    {
        std::string_view accept;
        for (const auto& [name, value] : head.headers)
            if (equalsNoCase(name, "sec-websocket-accept"))
                accept = value;
        if (head.status != 101) {
            fail(e->id, EPROTO, "Expected 101 status code, got " + std::to_string(head.status), false);
            return;
        }
        if (accept != computeWebSocketAccept(e->webSocketKey)) {
            fail(e->id, EPROTO, "Mismatch websocket accept header", false);
            return;
        }
        // The connection leaves the exchanges and the pool's count: it is the socket's now.
        clearTimers(e);
        exchanges.erase(e->id);
        e->stage = Exchange::Stage::Done;
        auto s = std::make_shared<Socket>();
        s->id = e->id;
        s->conn = std::move(e->conn);
        s->handlers = std::move(e->webSocketHandlers);
        s->maxMessageBytes = e->maxMessageBytes;
        s->in = std::move(e->in);
        sockets[s->id] = s;
        const std::string key = keyOf(e->request);
        --active[key];
        next(key);
        if (s->handlers.onOpen)
            s->handlers.onOpen(std::move(head));
        if (sockets.find(s->id) == sockets.end())
            return;
        if (!s->in.empty() && !frames(s))
            return;
        readSocket(s);
    }

    void readSocket(const std::shared_ptr<Socket>& s)
    {
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = s->id;
        s->conn->read([weak, id](net::IoResult res) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->sockets.find(id);
            if (it == self->sockets.end())
                return;
            const std::shared_ptr<Socket> sock = it->second;
            if (!res.ok || res.bytes == 0) {
                self->endSocket(sock, sock->closeSent && sock->closeCode != 1005 ? sock->closeCode : 1006, sock->closeReason);
                return;
            }
            sock->in.append(reinterpret_cast<const char*>(res.data), res.bytes);
            if (self->frames(sock))
                self->readSocket(sock);
        });
    }

    /// Parse the frames in `s->in`; false when the socket ended here.
    bool frames(const std::shared_ptr<Socket>& s)
    {
        for (;;) {
            WsFrameHeader h;
            if (!tryParseFrameHeader(s->in, h))
                return true;
            if (h.masked) {
                protocolError(s, 1002, "masked frame from the server");
                return false;
            }
            if (h.payloadLen > s->maxMessageBytes) {
                protocolError(s, 1009, "message too big");
                return false;
            }
            if (s->in.size() - h.headerSize < h.payloadLen)
                return true;
            const std::string_view payload(s->in.data() + h.headerSize, std::size_t(h.payloadLen));
            const std::uint64_t id = s->id;
            switch (h.opcode) {
                case WsOpcode::Text:
                case WsOpcode::Binary:
                case WsOpcode::Continuation: {
                    const bool start = h.opcode != WsOpcode::Continuation;
                    if (start == s->inMessage) {
                        protocolError(s, 1002, "bad fragment order");
                        return false;
                    }
                    if (start) {
                        s->messageBinary = h.opcode == WsOpcode::Binary;
                        s->message.clear();
                    }
                    if (s->message.size() + payload.size() > s->maxMessageBytes) {
                        protocolError(s, 1009, "message too big");
                        return false;
                    }
                    if (!h.fin) {
                        s->message.append(payload);
                        s->inMessage = true;
                        break;
                    }
                    s->inMessage = false;
                    const bool whole = start;  // one frame: no copy
                    const std::string_view data = whole ? payload : (s->message.append(payload), std::string_view(s->message));
                    if (!s->messageBinary && !isValidUtf8(data)) {
                        protocolError(s, 1007, "invalid UTF-8 in a text message");
                        return false;
                    }
                    if (s->handlers.onMessage && !s->ended && !s->closeSent)
                        s->handlers.onMessage(data, s->messageBinary);
                    if (sockets.find(id) == sockets.end())
                        return false;
                    if (!whole)
                        s->message.clear();
                    break;
                }
                case WsOpcode::Ping: {
                    std::string pong;
                    appendMasked(WsOpcode::Pong, payload, pong);
                    queue(s, pong);
                    break;
                }
                case WsOpcode::Pong: break;
                case WsOpcode::Close: {
                    int code = 1005;
                    std::string reason;
                    if (payload.size() >= 2) {
                        code = (static_cast<unsigned char>(payload[0]) << 8) | static_cast<unsigned char>(payload[1]);
                        reason.assign(payload.substr(2));
                    }
                    if (!s->closeSent) {
                        // Echo the close, then the connection ends once it is written.
                        std::string body;
                        if (code != 1005) {
                            body += char(code >> 8);
                            body += char(code & 0xFF);
                        }
                        std::string frame;
                        appendMasked(WsOpcode::Close, body, frame);
                        s->closeSent = true;
                        queue(s, frame);
                    }
                    endSocket(s, code, std::move(reason));
                    return false;
                }
                default:
                    protocolError(s, 1002, "unknown opcode");
                    return false;
            }
            s->in.erase(0, h.headerSize + std::size_t(h.payloadLen));
        }
    }

    void protocolError(const std::shared_ptr<Socket>& s, int code, const char* why)
    {
        if (!s->closeSent) {
            std::string body;
            body += char(code >> 8);
            body += char(code & 0xFF);
            body += why;
            std::string frame;
            appendMasked(WsOpcode::Close, body, frame);
            s->closeSent = true;
            queue(s, frame);
        }
        endSocket(s, code, why);
    }

    void queue(const std::shared_ptr<Socket>& s, const std::string& frames)
    {
        s->out += frames;
        if (s->writing.empty())
            flushSocket(s);
    }

    void flushSocket(const std::shared_ptr<Socket>& s)
    {
        if (s->out.empty() || !s->conn)
            return;
        s->writing.swap(s->out);
        s->out.clear();
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<Socket> weakSocket = s;
        s->conn->write(reinterpret_cast<const unsigned char*>(s->writing.data()), s->writing.size(), [weak, weakSocket](net::IoResult res) {
            auto self = weak.lock();
            auto sock = weakSocket.lock();
            if (!self || !sock)
                return;
            sock->writing.clear();
            if (!res.ok) {
                self->endSocket(sock, 1006, std::string());
                return;
            }
            if (sock->ended) {
                if (sock->out.empty() && sock->conn) {
                    sock->conn->close();
                    sock->conn.reset();
                } else {
                    self->flushSocket(sock);
                }
                return;
            }
            self->flushSocket(sock);
        });
    }

    /// The socket is over: its last frames go out, then the connection closes; onClose runs once.
    void endSocket(const std::shared_ptr<Socket>& s, int code, std::string reason)
    {
        if (s->ended)
            return;
        s->ended = true;
        sockets.erase(s->id);
        if (s->closeTimer)
            loop.cancelTimer(s->closeTimer);
        s->closeTimer = 0;
        if (s->writing.empty() && s->out.empty() && s->conn) {
            s->conn->close();
            s->conn.reset();
        }
        const auto onClose = std::move(s->handlers.onClose);
        s->handlers = ClientWebSocketHandlers{};
        if (onClose)
            onClose(code, std::move(reason));
    }

    void closeSocket(const std::shared_ptr<Socket>& s, int code, std::string_view reason)
    {
        if (s->closeSent || s->ended)
            return;
        std::string body;
        if (code != 1005) {
            body += char(code >> 8);
            body += char(code & 0xFF);
            body.append(reason.substr(0, 123));
        }
        std::string frame;
        appendMasked(WsOpcode::Close, body, frame);
        s->closeSent = true;
        s->closeCode = code;
        s->closeReason = std::string(reason);
        queue(s, frame);
        // The peer has a while to answer the close; then the connection goes regardless.
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<Socket> weakSocket = s;
        try {
            s->closeTimer = loop.addTimer(std::chrono::milliseconds(5000), [weak, weakSocket] {
                auto self = weak.lock();
                auto sock = weakSocket.lock();
                if (self && sock) {
                    sock->closeTimer = 0;
                    self->endSocket(sock, 1006, std::string());
                }
            });
        } catch (const std::exception&) {
        }
    }

    void deliver(const std::shared_ptr<Exchange>& e, std::string_view bytes)
    {
        if (e->handlers.onBody)
            e->handlers.onBody(bytes);
    }

    void finish(const std::shared_ptr<Exchange>& e)
    {
        e->stage = Exchange::Stage::Done;
        clearTimers(e);
        exchanges.erase(e->id);
        std::shared_ptr<Conn> c = std::move(e->conn);
        if (c) {
            --active[c->key];
            if (e->keepConnection && e->in.empty() && c->isOpen() && !closed)
                park(c);
            else
                c->close();
            next(c->key);
        }
        const auto onEnd = std::move(e->handlers.onEnd);
        if (onEnd)
            onEnd();
    }

    void park(const std::shared_ptr<Conn>& c)
    {
        // A kept connection the server has closed meanwhile is found out when it is used again: a request on it that
        // gets nothing back is sent once more on a new connection (connectionFailed).
        idle[c->key].push_back(c);
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<Conn> weakConn = c;
        try {
            c->idleTimer = loop.addTimer(options.idleTimeout, [weak, weakConn] {
                auto self = weak.lock();
                auto conn = weakConn.lock();
                if (self && conn) {
                    conn->idleTimer = 0;
                    self->drop(conn);
                }
            });
        } catch (const std::exception&) {
            drop(c);  // no timer to close it later: not kept
        }
    }

    void drop(const std::shared_ptr<Conn>& c)
    {
        auto& pool = idle[c->key];
        for (std::size_t i = 0; i < pool.size(); ++i)
            if (pool[i] == c) {
                pool.erase(pool.begin() + std::ptrdiff_t(i));
                if (c->idleTimer)
                    loop.cancelTimer(c->idleTimer);
                c->idleTimer = 0;
                c->close();
                return;
            }
    }

    void next(const std::string& key)
    {
        auto& queue = waiting[key];
        if (queue.empty())
            return;
        const std::uint64_t id = queue.front();
        queue.pop_front();
        start(id);
    }

    /// The connection broke. A request sent on a kept connection that gave nothing back is sent once more on a new one.
    void connectionFailed(const std::shared_ptr<Exchange>& e, int code)
    {
        if (e->conn && e->conn->reused && !e->gotBytes && !e->retried) {
            e->retried = true;
            e->conn->close();
            e->conn.reset();
            --active[keyOf(e->request)];
            e->stage = Exchange::Stage::Waiting;
            start(e->id);
            return;
        }
        if (e->conn && e->conn->tls && !e->gotBytes) {
            const std::string why = e->conn->tls->verifyError();
            if (!why.empty()) {
                fail(e->id, EPROTO, "certificate verify failed: " + why, false);
                return;
            }
        }
        fail(e->id, code, std::strerror(code), false);
    }

    void clearTimers(const std::shared_ptr<Exchange>& e)
    {
        if (e->timeoutTimer)
            loop.cancelTimer(e->timeoutTimer);
        if (e->connectTimer)
            loop.cancelTimer(e->connectTimer);
        e->timeoutTimer = e->connectTimer = 0;
        if (e->connectWatch)
            e->connectWatch->stop();
        if (e->connectFd >= 0) {
            ::close(e->connectFd);
            e->connectFd = -1;
        }
    }

    /// End an exchange with an error. `fromTimer` or a cancel: the handler runs on a posted task, not on this frame.
    void fail(std::uint64_t id, int code, std::string message, bool deferred)
    {
        const auto it = exchanges.find(id);
        if (it == exchanges.end())
            return;
        const std::shared_ptr<Exchange> e = it->second;
        exchanges.erase(it);
        const Exchange::Stage stage = e->stage;
        e->stage = Exchange::Stage::Done;
        clearTimers(e);
        const std::string key = keyOf(e->request);
        if (e->conn) {
            e->conn->close();
            e->conn.reset();
        }
        // A request that waited for a connection, or whose start had not run yet, held no slot.
        if (stage != Exchange::Stage::Waiting)
            --active[key];
        auto& queue = waiting[key];
        for (auto q = queue.begin(); q != queue.end(); ++q)
            if (*q == id) {
                queue.erase(q);
                break;
            }
        auto onError = std::move(e->handlers.onError);
        if (onError) {
            if (deferred)
                loop.post([onError, code, message] { onError(code, message); });
            else
                onError(code, message);
        }
        next(key);
    }
};

Client::Client(net::IoLoop& loop, ClientOptions options) : impl_(std::make_shared<Impl>(loop, options)) {}

Client::~Client()
{
    impl_->closed = true;
    for (auto& [key, pool] : impl_->idle)
        for (auto& c : pool) {
            if (c->idleTimer)
                impl_->loop.cancelTimer(c->idleTimer);
            c->close();
        }
    impl_->idle.clear();
    // Open WebSockets: their connections close, with no callback.
    for (auto& [id, sock] : impl_->sockets) {
        if (sock->closeTimer)
            impl_->loop.cancelTimer(sock->closeTimer);
        sock->handlers = ClientWebSocketHandlers{};
        sock->ended = true;
        if (sock->conn)
            sock->conn->close();
    }
    impl_->sockets.clear();
    std::vector<std::uint64_t> ids;
    for (auto& [id, e] : impl_->exchanges)
        ids.push_back(id);
    for (std::uint64_t id : ids) {
        const auto it = impl_->exchanges.find(id);
        if (it == impl_->exchanges.end())
            continue;
        it->second->handlers = ClientHandlers{};
        impl_->fail(id, ECANCELED, "The client was destroyed", false);
    }
    if (impl_->resolver)
        impl_->resolver->shutdown();
}

std::uint64_t Client::request(ClientRequest request, ClientHandlers handlers)
{
    auto e = std::make_shared<Exchange>();
    e->id = impl_->nextId++;
    e->request = std::move(request);
    e->handlers = std::move(handlers);
    impl_->exchanges[e->id] = e;
    std::weak_ptr<Impl> weak = impl_;
    const std::uint64_t id = e->id;
    impl_->loop.post([weak, id] {
        if (auto self = weak.lock())
            self->start(id);
    });
    return id;
}

void Client::cancel(std::uint64_t id) { impl_->fail(id, ECANCELED, "The request was canceled", true); }

void Client::closeIdle()
{
    for (auto& [key, pool] : impl_->idle) {
        for (auto& c : pool) {
            if (c->idleTimer)
                impl_->loop.cancelTimer(c->idleTimer);
            c->idleTimer = 0;
            c->close();
        }
        pool.clear();
    }
}

std::uint64_t Client::webSocket(ClientRequest request, ClientWebSocketHandlers handlers, std::size_t maxMessageBytes)
{
    auto e = std::make_shared<Exchange>();
    e->id = impl_->nextId++;
    std::uint8_t nonce[16];
    for (int i = 0; i < 16; i += 4) {
        const std::uint32_t r = impl_->maskKey();
        std::memcpy(nonce + i, &r, 4);
    }
    e->webSocketKey = base64Encode(nonce, sizeof nonce);
    request.method = "GET";
    request.body.clear();
    request.keepAlive = false;
    request.headers.emplace_back("Connection", "Upgrade");
    request.headers.emplace_back("Upgrade", "websocket");
    request.headers.emplace_back("Sec-WebSocket-Version", "13");
    request.headers.emplace_back("Sec-WebSocket-Key", e->webSocketKey);
    e->request = std::move(request);
    e->webSocket = true;
    e->maxMessageBytes = maxMessageBytes;
    e->webSocketHandlers = std::move(handlers);
    // The exchange's own error handler is the socket's: the handshake failed.
    e->handlers.onError = e->webSocketHandlers.onError;
    impl_->exchanges[e->id] = e;
    std::weak_ptr<Impl> weak = impl_;
    const std::uint64_t id = e->id;
    impl_->loop.post([weak, id] {
        if (auto self = weak.lock())
            self->start(id);
    });
    return id;
}

bool Client::webSocketSend(std::uint64_t id, std::string_view data, bool binary)
{
    const auto it = impl_->sockets.find(id);
    if (it == impl_->sockets.end() || it->second->closeSent)
        return false;
    std::string frame;
    impl_->appendMasked(binary ? WsOpcode::Binary : WsOpcode::Text, data, frame);
    impl_->queue(it->second, frame);
    return true;
}

void Client::webSocketClose(std::uint64_t id, int code, std::string_view reason)
{
    const auto it = impl_->sockets.find(id);
    if (it == impl_->sockets.end()) {
        impl_->fail(id, ECANCELED, "The WebSocket was closed before it opened", true);
        return;
    }
    impl_->closeSocket(it->second, code, reason);
}

std::size_t Client::webSocketBuffered(std::uint64_t id) const
{
    const auto it = impl_->sockets.find(id);
    return it == impl_->sockets.end() ? 0 : it->second->out.size() + it->second->writing.size();
}

Client::Stats Client::stats() const
{
    Stats s;
    s.active = impl_->exchanges.size();
    for (const auto& [key, pool] : impl_->idle)
        s.idle += pool.size();
    s.connects = impl_->connects;
    s.reused = impl_->reused;
    return s;
}

}  // namespace http
