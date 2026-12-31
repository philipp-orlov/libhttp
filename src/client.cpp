// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/client.hpp"

#if !defined(_WIN32)
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <random>

#include "net/connect.hpp"
#include "http/base64.hpp"
#include "http/http_types.hpp"
#include "http/internal/h2_frame.hpp"
#include "http/internal/hpack.hpp"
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

// HTTP/2: what the server may send ahead on a stream, and on the whole connection.
constexpr std::uint32_t kH2StreamWindow = 1u << 20;
constexpr std::uint32_t kH2ConnectionWindow = 16u << 20;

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
    /// What the socket takes of `data` right now, with nothing queued and no callback (0 through TLS). Only while no
    /// write is in flight.
    std::size_t tryWrite(const unsigned char* data, std::size_t size)
    {
        return tls ? tls->tryWrite(data, size, nullptr, 0) : tcp->tryWrite(data, size, nullptr, 0);
    }
    void close()
    {
        if (tls)
            tls->close();
        else
            tcp->close();
    }
};

/// Bytes read and not parsed yet. What is parsed goes when more arrives and it is half of what is held, so taking the
/// parts of a large read one by one moves nothing. The views stay good until the next `append`.
class Unread
{
public:
    std::string_view view() const { return std::string_view(bytes_).substr(at_); }
    const char* data() const { return bytes_.data() + at_; }
    std::size_t size() const { return bytes_.size() - at_; }
    bool empty() const { return at_ == bytes_.size(); }
    void append(const unsigned char* data, std::size_t size)
    {
        if (at_ && at_ >= bytes_.size() / 2) {
            bytes_.erase(0, at_);
            at_ = 0;
        }
        bytes_.append(reinterpret_cast<const char*>(data), size);
    }
    void consume(std::size_t size) { at_ += size; }
    void clear()
    {
        bytes_.clear();
        at_ = 0;
    }

private:
    std::string bytes_;
    std::size_t at_ = 0;
};

struct Exchange
{
    std::uint64_t id = 0;
    ClientRequest request;
    ClientHandlers handlers;
    std::shared_ptr<Conn> conn;
    std::string out;  ///< the bytes being written; alive until the write completes
    Unread in;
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
    std::unique_ptr<net::TcpConnect> connecting;
    /// The connection being opened for this exchange decides, by its protocol, for the requests that wait on it.
    bool negotiating = false;
    // HTTP/2: the session this exchange is a stream of (the connection is the session's), and its stream.
    std::shared_ptr<struct H2Session> h2;
    std::uint32_t stream = 0;
    std::int64_t sendWindow = 0;
    std::size_t bodySent = 0;
    std::uint32_t unacknowledged = 0;
    bool headDelivered = false;
};

/// One HTTP/2 connection to a host: the streams on it, the windows, and HPACK in both directions.
struct H2Session
{
    std::string key;
    std::shared_ptr<Conn> conn;
    http::hpack::Encoder encoder;
    http::hpack::Decoder decoder;
    std::map<std::uint32_t, std::uint64_t> streams;  ///< stream -> exchange id
    std::uint32_t nextStream = 1;
    std::uint32_t peerMaxStreams = 100;  ///< until the server's SETTINGS say otherwise
    std::uint32_t peerInitialWindow = h2::kDefaultWindow;
    std::uint32_t peerMaxFrame = h2::kDefaultMaxFrameSize;
    std::int64_t sendWindow = h2::kDefaultWindow;
    std::uint64_t unacknowledged = 0;
    Unread in;
    std::string out;      ///< frames queued behind the write in flight
    std::string writing;  ///< the frames being written
    std::string headerBlock;
    std::uint32_t continuation = 0;
    bool continuationEnd = false;
    std::string decoded;
    std::vector<http::hpack::Field> fields;
    std::vector<std::uint64_t> blocked;  ///< exchanges whose body waits for a window
    bool goingAway = false;
    bool dead = false;
    std::uint64_t idleTimer = 0;

    bool usable() const
    {
        return !dead && !goingAway && conn->isOpen() && streams.size() < peerMaxStreams && nextStream < 0x7fffffff;
    }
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
    std::uint64_t connects = 0, reused = 0, lookups = 0;
    struct Resolved
    {
        sockaddr_storage address{};
        socklen_t length = 0;
        std::chrono::steady_clock::time_point until;
    };
    std::map<std::string, Resolved> dns;                          ///< host:port -> its address, until `dnsTtl` is up
    std::map<std::string, std::vector<std::uint64_t>> resolving;  ///< host:port being looked up -> exchanges waiting
    bool closed = false;
    internal::TlsContext tlsContext;    ///< made with the first https request
    internal::TlsContext tlsContextH2;  ///< the same, offering h2 in ALPN
    std::map<std::string, std::vector<std::shared_ptr<H2Session>>> sessions;
    /// A connection is being opened to the host whose protocol is not known yet: the requests waiting for it.
    std::map<std::string, std::vector<std::uint64_t>> negotiating;
    /// Hosts whose server chose http/1.1 in ALPN: requests to them open connections without waiting on one another.
    std::map<std::string, bool> http1Hosts;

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
        const bool h2 = !e->webSocket && wantsHttp2(e->request) && !http1Hosts.count(key);
        if (h2) {
            bool full = false;
            for (const auto& session : sessions[key]) {
                if (session->usable()) {
                    ++reused;
                    openStream(session, e);
                    return;
                }
                full = full || (!session->dead && !session->goingAway);
            }
            if (full) {
                waiting[key].push_back(id);  // a stream of the session once one ends
                return;
            }
            const auto pending = negotiating.find(key);
            if (pending != negotiating.end()) {
                pending->second.push_back(id);  // joins that connection if it turns out HTTP/2
                return;
            }
        }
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
        if (h2) {
            negotiating[key];
            e->negotiating = true;
        }
        resolve(e);
    }

    bool wantsHttp2(const ClientRequest& r) const { return r.tls ? options.http2 : options.http2PriorKnowledge; }

    void resolve(const std::shared_ptr<Exchange>& e)
    {
        std::string host = e->request.host;
        for (const auto& [name, address] : options.hostAddresses)
            if (name.size() == host.size() && std::equal(name.begin(), name.end(), host.begin(), [](char a, char b) {
                    return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
                })) {
                host = address;
                break;
            }
        const std::uint16_t port = e->request.port;
        sockaddr_storage address{};
        socklen_t length = 0;
        if (net::numericAddress(host, port, address, length)) {
            connectTo(e, address, length);
            return;
        }
        const std::string key = host + ":" + std::to_string(port);
        if (options.dnsTtl.count() > 0) {
            const auto known = dns.find(key);
            if (known != dns.end() && std::chrono::steady_clock::now() < known->second.until) {
                connectTo(e, known->second.address, known->second.length);
                return;
            }
        }
        // One lookup at a time for a name: the exchanges that ask meanwhile wait for its answer.
        std::vector<std::uint64_t>& waiters = resolving[key];
        waiters.push_back(e->id);
        if (waiters.size() > 1)
            return;
        ++lookups;
        std::weak_ptr<Impl> weak = shared_from_this();
        if (options.resolve) {
            // The resolver of the application: its answer comes to the loop.
            options.resolve(host, [weak, key, port, &loop = this->loop](int error, std::string answer) {
                loop.post([weak, key, port, error, answer = std::move(answer)] {
                    auto self = weak.lock();
                    if (!self)
                        return;
                    sockaddr_storage address{};
                    socklen_t length = 0;
                    if (error == 0 && !net::numericAddress(answer, port, address, length))
                        self->resolved(key, false, "Unable to resolve the host: not an address: " + answer, address, length);
                    else
                        self->resolved(key, error == 0, "Unable to resolve the host: " + answer, address, length);
                });
            });
            return;
        }
        if (!resolver)
            resolver = std::make_unique<ThreadPool>(options.resolverThreads ? options.resolverThreads : 1, 1024);
        resolver->enqueue([weak, host, port, key, &loop = this->loop] {
            sockaddr_storage address{};
            socklen_t length = 0;
            const int rc = net::resolveAddress(host, port, address, length);
            loop.post([weak, key, rc, address, length] {
                if (auto self = weak.lock())
                    self->resolved(key, rc == 0, rc ? std::string("Unable to resolve the host: ") + ::gai_strerror(rc) : std::string(), address,
                                   length);
            });
        });
    }

    /// The answer for `key` (name:port): connect each exchange that waits for it, or fail it.
    void resolved(const std::string& key, bool ok, const std::string& message, const sockaddr_storage& address, socklen_t length)
    {
        const auto w = resolving.find(key);
        if (w == resolving.end())
            return;
        const std::vector<std::uint64_t> ids = std::move(w->second);
        resolving.erase(w);
        if (ok && options.dnsTtl.count() > 0)
            dns[key] = Resolved{address, length, std::chrono::steady_clock::now() + options.dnsTtl};
        for (const std::uint64_t id : ids) {
            const auto it = exchanges.find(id);
            if (it == exchanges.end())
                continue;  // canceled meanwhile
            if (!ok)
                fail(id, EHOSTUNREACH, message, false);
            else
                connectTo(it->second, address, length);
        }
    }

    void connectTo(const std::shared_ptr<Exchange>& e, const sockaddr_storage& address, socklen_t length)
    {
        ++connects;
        e->connecting = std::make_unique<net::TcpConnect>(loop);
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        e->connecting->start(address, length, options.connectTimeout, [weak, id](int fd, int error) {
            auto self = weak.lock();
            if (!self) {
                if (fd >= 0)
                    sys::closeSocket(net::socket_t(fd));
                return;
            }
            const auto it = self->exchanges.find(id);
            if (it == self->exchanges.end()) {
                if (fd >= 0)
                    sys::closeSocket(net::socket_t(fd));
                return;
            }
            if (error) {
                self->fail(id, error, error == ETIMEDOUT ? "Connection timed out" : std::strerror(error), false);
                return;
            }
            self->connected(it->second, fd);
        });
    }

    void connected(const std::shared_ptr<Exchange>& e, int fd)
    {
        auto c = std::make_shared<Conn>();
        c->key = keyOf(e->request);
        c->tcp = std::make_shared<net::TcpConnection>(loop, fd);
        e->conn = c;
        const bool h2 = !e->webSocket && wantsHttp2(e->request);
        if (e->request.tls) {
            try {
                internal::TlsContext& context = h2 ? tlsContextH2 : tlsContext;
                if (!context && options.tls) {
                    TlsSettings settings = *options.tls;
                    settings.verify = options.verifyPeer ? TlsSettings::Verify::Require : TlsSettings::Verify::None;
                    settings.protocols = h2 ? std::vector<std::string>{"h2", "http/1.1"} : std::vector<std::string>{"http/1.1"};
                    context = internal::makeClientTlsContext(settings);
                } else if (!context) {
                    context = internal::makeClientTlsContext(options.verifyPeer, options.caFile, h2);
                }
                c->tls = std::make_shared<internal::TlsStream>(
                    c->tcp, context, options.tlsServerName.empty() ? e->request.host : options.tlsServerName, !options.checkServer);
            } catch (const std::exception& error) {
                c->close();
                fail(e->id, EPROTO, error.what(), false);
                return;
            }
        }
        const bool check = e->request.tls && options.checkServer;
        if (!h2 && !check) {
            send(e);
            return;
        }
        if (!e->request.tls) {
            beginSession(e);
            return;
        }
        // The handshake first: a write of nothing completes once it is done, and ALPN has chosen.
        std::weak_ptr<Impl> weak = shared_from_this();
        const std::uint64_t id = e->id;
        static const unsigned char kNothing = 0;
        c->tls->asyncWrite(&kNothing, 0, [weak, id, h2, check](net::IoResult res) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->exchanges.find(id);
            if (it == self->exchanges.end())
                return;
            const std::shared_ptr<Exchange> ex = it->second;
            if (!res.ok || !ex->conn) {
                self->connectionFailed(ex, res.errorCode ? res.errorCode : ECONNRESET);
                return;
            }
            if (check) {
                const TlsDetails details = ex->conn->tls->details();
                const std::string& host = self->options.tlsServerName.empty() ? ex->request.host : self->options.tlsServerName;
                const std::string why = self->options.checkServer(host, details.peer.empty() ? std::string() : details.peer.front());
                if (!why.empty()) {
                    self->fail(id, EPROTO, why, false);
                    return;
                }
                if (!self->exchanges.count(id))  // the check canceled it
                    return;
            }
            if (ex->conn->tls->selectedProtocol() == "h2") {
                self->beginSession(ex);
                return;
            }
            if (!h2) {
                self->send(ex);
                return;
            }
            const std::string key = self->keyOf(ex->request);
            self->http1Hosts[key] = true;
            self->protocolKnown(key, ex);
            self->send(ex);
        });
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
        // Sent again only when a connection used before turns out closed (connectionFailed).
        if (!e->conn->reused)
            std::string().swap(e->request.body);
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
            ex->in.append(res.data, res.bytes);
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
            const std::size_t end = e->in.view().find("\r\n\r\n");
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
                e->in.consume(end + 4);
                upgraded(e, std::move(head));
                return false;
            }
            if (head.status >= 100 && head.status < 200 && head.status != 101) {
                // An interim answer (100 Continue): the real one follows.
                e->in.consume(end + 4);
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
            e->in.consume(end + 4);
            e->stage = Exchange::Stage::Body;
            fillTlsInfo(head, e->conn);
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
                    e->in.consume(n);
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
                    deliver(e, e->in.view());
                    if (exchanges.find(id) == exchanges.end())
                        return false;
                    e->in.clear();
                }
                return true;
            case Exchange::Body::Chunked:
                for (;;) {
                    if (!e->inChunkData) {
                        const std::size_t lineEnd = e->in.view().find("\r\n");
                        if (lineEnd == std::string::npos)
                            return true;
                        const std::uint64_t size = std::strtoull(e->in.data(), nullptr, 16);
                        if (size == 0) {
                            // The last chunk, then trailers up to an empty line.
                            const bool noTrailers = e->in.view().compare(lineEnd + 2, 2, "\r\n") == 0;
                            const std::size_t trailersEnd = e->in.view().find("\r\n\r\n", lineEnd);
                            if (!noTrailers && trailersEnd == std::string::npos)
                                return true;
                            e->in.consume(noTrailers ? lineEnd + 4 : trailersEnd + 4);
                            finish(e);
                            return false;
                        }
                        e->remaining = size;
                        e->inChunkData = true;
                        e->in.consume(lineEnd + 2);
                    }
                    if (e->in.empty())
                        return true;
                    const std::size_t n = std::size_t(std::min<std::uint64_t>(e->remaining, e->in.size()));
                    deliver(e, std::string_view(e->in.data(), n));
                    if (exchanges.find(id) == exchanges.end())
                        return false;
                    e->in.consume(n);
                    e->remaining -= n;
                    if (e->remaining > 0)
                        return true;
                    if (e->in.size() < 2)
                        return true;  // the CRLF after the data comes with the next read
                    e->in.consume(2);
                    e->inChunkData = false;
                }
            case Exchange::Body::None: break;
        }
        return true;
    }

    // ---------------------------------------------------------------- HTTP/2 ---

    /// The connection `e` opened has settled its protocol: the requests that waited for it go on, onto the session
    /// if there is one now, or each to a connection of its own.
    void protocolKnown(const std::string& key, const std::shared_ptr<Exchange>& e)
    {
        e->negotiating = false;
        const auto it = negotiating.find(key);
        if (it == negotiating.end())
            return;
        const std::vector<std::uint64_t> ids = std::move(it->second);
        negotiating.erase(it);
        for (const std::uint64_t id : ids)
            start(id);
    }

    /// `e`'s connection speaks HTTP/2: it becomes a session, with `e` its first stream.
    void beginSession(const std::shared_ptr<Exchange>& e)
    {
        auto s = std::make_shared<H2Session>();
        s->key = keyOf(e->request);
        s->conn = std::move(e->conn);
        sessions[s->key].push_back(s);
        s->out.assign(h2::kPreface.data(), h2::kPreface.size());
        h2::putFrameHeader(s->out, 12, h2::FrameType::Settings, 0, 0);
        h2::putSetting(s->out, h2::Setting::EnablePush, 0);
        h2::putSetting(s->out, h2::Setting::InitialWindowSize, kH2StreamWindow);
        h2::putWindowUpdate(s->out, 0, kH2ConnectionWindow - h2::kDefaultWindow);
        openStream(s, e);
        readSession(s);
        protocolKnown(s->key, e);
    }

    void openStream(const std::shared_ptr<H2Session>& s, const std::shared_ptr<Exchange>& e)
    {
        if (s->idleTimer) {
            loop.cancelTimer(s->idleTimer);
            s->idleTimer = 0;
        }
        const ClientRequest& r = e->request;
        e->h2 = s;
        e->stream = s->nextStream;
        s->nextStream += 2;
        s->streams[e->stream] = e->id;
        e->sendWindow = s->peerInitialWindow;
        e->bodySent = 0;
        e->unacknowledged = 0;
        e->headDelivered = false;
        e->gotBytes = false;
        e->stage = Exchange::Stage::Head;

        std::string block;
        s->encoder.begin(block);
        s->encoder.header(block, ":method", r.method);
        s->encoder.header(block, ":scheme", r.tls ? "https" : "http");
        std::string authority;
        bool hasLength = false;
        for (const auto& [name, value] : r.headers) {
            if (equalsNoCase(name, "host"))
                authority = value;
            hasLength = hasLength || equalsNoCase(name, "content-length");
        }
        if (authority.empty()) {
            const bool v6 = r.host.find(':') != std::string::npos;
            authority = v6 ? "[" + r.host + "]" : r.host;
            if (r.port != (r.tls ? 443 : 80))
                authority += ":" + std::to_string(r.port);
        }
        s->encoder.header(block, ":authority", authority);
        s->encoder.header(block, ":path", r.target.empty() ? "/" : r.target);
        for (const auto& [name, value] : r.headers) {
            if (equalsNoCase(name, "host") || equalsNoCase(name, "connection") || equalsNoCase(name, "keep-alive") ||
                equalsNoCase(name, "proxy-connection") || equalsNoCase(name, "transfer-encoding") ||
                equalsNoCase(name, "upgrade") || (equalsNoCase(name, "te") && !equalsNoCase(value, "trailers")))
                continue;  // HTTP/1.1's, which HTTP/2 refuses (RFC 9113 §8.2.2)
            s->encoder.header(block, name, value);
        }
        if (!hasLength && (!r.body.empty() || r.method == "POST" || r.method == "PUT" || r.method == "PATCH"))
            s->encoder.header(block, "content-length", std::to_string(r.body.size()));
        for (std::size_t offset = 0, first = 1; first || offset < block.size(); first = 0) {
            const std::size_t length = std::min<std::size_t>(block.size() - offset, s->peerMaxFrame);
            std::uint8_t flags = offset + length == block.size() ? h2::kEndHeaders : 0;
            if (first && r.body.empty())
                flags |= h2::kEndStream;
            h2::putFrameHeader(s->out, std::uint32_t(length),
                               first ? h2::FrameType::Headers : h2::FrameType::Continuation, flags, e->stream);
            s->out.append(block, offset, length);
            offset += length;
        }
        if (!r.body.empty())
            pumpBody(s, e);
        flushSession(s);
    }

    /// As much of `e`'s body as the windows allow; the rest waits for a WINDOW_UPDATE.
    void pumpBody(const std::shared_ptr<H2Session>& s, const std::shared_ptr<Exchange>& e)
    {
        const std::string& body = e->request.body;
        while (e->bodySent < body.size()) {
            const std::int64_t window = std::min(e->sendWindow, s->sendWindow);
            if (window <= 0) {
                if (std::find(s->blocked.begin(), s->blocked.end(), e->id) == s->blocked.end())
                    s->blocked.push_back(e->id);
                return;
            }
            const std::size_t length = std::size_t(
                std::min<std::int64_t>(std::min<std::int64_t>(std::int64_t(body.size() - e->bodySent), window),
                                       s->peerMaxFrame));
            const bool last = e->bodySent + length == body.size();
            h2::putFrameHeader(s->out, std::uint32_t(length), h2::FrameType::Data, last ? h2::kEndStream : 0,
                               e->stream);
            s->out.append(body, e->bodySent, length);
            e->bodySent += length;
            e->sendWindow -= std::int64_t(length);
            s->sendWindow -= std::int64_t(length);
        }
        unblock(s, e->id);
    }

    void unblock(const std::shared_ptr<H2Session>& s, std::uint64_t id)
    {
        s->blocked.erase(std::remove(s->blocked.begin(), s->blocked.end(), id), s->blocked.end());
    }

    void pumpBlocked(const std::shared_ptr<H2Session>& s)
    {
        const std::vector<std::uint64_t> ids = s->blocked;
        for (const std::uint64_t id : ids) {
            const auto it = exchanges.find(id);
            if (it == exchanges.end() || it->second->h2 != s)
                unblock(s, id);
            else
                pumpBody(s, it->second);
        }
    }

    void flushSession(const std::shared_ptr<H2Session>& s)
    {
        if (s->dead || !s->writing.empty() || s->out.empty())
            return;
        s->writing.swap(s->out);
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<H2Session> weakSession = s;
        s->conn->write(reinterpret_cast<const unsigned char*>(s->writing.data()), s->writing.size(),
                       [weak, weakSession](net::IoResult res) {
                           auto self = weak.lock();
                           auto session = weakSession.lock();
                           if (!self || !session || session->dead)
                               return;
                           session->writing.clear();
                           if (!res.ok) {
                               self->sessionLost(session, res.errorCode ? res.errorCode : EPIPE);
                               return;
                           }
                           self->flushSession(session);
                       });
    }

    void readSession(const std::shared_ptr<H2Session>& s)
    {
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<H2Session> weakSession = s;
        s->conn->read([weak, weakSession](net::IoResult res) {
            auto self = weak.lock();
            auto session = weakSession.lock();
            if (!self || !session || session->dead)
                return;
            if (!res.ok || res.bytes == 0) {
                self->sessionLost(session, res.ok ? ECONNRESET : (res.errorCode ? res.errorCode : ECONNRESET));
                return;
            }
            session->in.append(res.data, res.bytes);
            if (self->sessionFrames(session)) {
                self->flushSession(session);
                self->readSession(session);
            }
        });
    }

    /// The frames in `s->in`; false when the session ended here.
    bool sessionFrames(const std::shared_ptr<H2Session>& s)
    {
        std::size_t at = 0;
        const auto* bytes = reinterpret_cast<const unsigned char*>(s->in.data());
        while (s->in.size() - at >= h2::kFrameHeaderSize) {
            const h2::FrameHeader frame = h2::parseFrameHeader(bytes + at);
            if (frame.length > h2::kDefaultMaxFrameSize)
                return sessionError(s, h2::Error::FrameSizeError, "frame too large");
            if (s->in.size() - at < h2::kFrameHeaderSize + frame.length)
                break;
            const unsigned char* payload = bytes + at + h2::kFrameHeaderSize;
            at += h2::kFrameHeaderSize + frame.length;
            if (!sessionFrame(s, frame, payload))
                return false;
        }
        s->in.consume(at);
        return true;
    }

    bool sessionFrame(const std::shared_ptr<H2Session>& s, const h2::FrameHeader& frame, const unsigned char* p)
    {
        if (s->continuation && (frame.type != h2::FrameType::Continuation || frame.stream != s->continuation))
            return sessionError(s, h2::Error::ProtocolError, "CONTINUATION expected");
        switch (frame.type) {
            case h2::FrameType::Data: {
                if (frame.stream == 0)
                    return sessionError(s, h2::Error::ProtocolError, "DATA on stream 0");
                std::size_t offset = 0, length = frame.length;
                if (frame.flags & h2::kPadded) {
                    if (frame.length < 1 || p[0] >= frame.length)
                        return sessionError(s, h2::Error::ProtocolError, "DATA padding");
                    offset = 1;
                    length = frame.length - 1 - p[0];
                }
                s->unacknowledged += frame.length;
                if (s->unacknowledged >= kH2ConnectionWindow / 2) {
                    h2::putWindowUpdate(s->out, 0, std::uint32_t(s->unacknowledged));
                    s->unacknowledged = 0;
                }
                const std::shared_ptr<Exchange> e = streamExchange(s, frame.stream);
                if (!e)
                    return true;  // a stream we reset
                e->gotBytes = true;
                const bool end = (frame.flags & h2::kEndStream) != 0;
                if (!end) {
                    e->unacknowledged += frame.length;
                    if (e->unacknowledged >= kH2StreamWindow / 2) {
                        h2::putWindowUpdate(s->out, e->stream, e->unacknowledged);
                        e->unacknowledged = 0;
                    }
                }
                if (length) {
                    deliver(e, std::string_view(reinterpret_cast<const char*>(p + offset), length));
                    if (exchanges.find(e->id) == exchanges.end())
                        return !s->dead;  // canceled from the handler
                }
                if (end)
                    finishStream(s, e);
                return !s->dead;
            }
            case h2::FrameType::Headers: {
                if (frame.stream == 0)
                    return sessionError(s, h2::Error::ProtocolError, "HEADERS on stream 0");
                std::size_t offset = 0, padding = 0;
                if (frame.flags & h2::kPadded) {
                    if (frame.length < 1)
                        return sessionError(s, h2::Error::ProtocolError, "HEADERS padding");
                    padding = p[0];
                    offset = 1;
                }
                if (frame.flags & h2::kPriority)
                    offset += 5;
                if (offset + padding > frame.length)
                    return sessionError(s, h2::Error::ProtocolError, "HEADERS padding");
                s->headerBlock.assign(reinterpret_cast<const char*>(p + offset), frame.length - offset - padding);
                if (!(frame.flags & h2::kEndHeaders)) {
                    s->continuation = frame.stream;
                    s->continuationEnd = (frame.flags & h2::kEndStream) != 0;
                    return true;
                }
                return headersDone(s, frame.stream, (frame.flags & h2::kEndStream) != 0);
            }
            case h2::FrameType::Continuation: {
                if (!s->continuation)
                    return sessionError(s, h2::Error::ProtocolError, "CONTINUATION without HEADERS");
                s->headerBlock.append(reinterpret_cast<const char*>(p), frame.length);
                if (s->headerBlock.size() > 1024 * 1024)
                    return sessionError(s, h2::Error::EnhanceYourCalm, "header block too large");
                if (!(frame.flags & h2::kEndHeaders))
                    return true;
                const std::uint32_t stream = s->continuation;
                s->continuation = 0;
                return headersDone(s, stream, s->continuationEnd);
            }
            case h2::FrameType::RstStream: {
                if (frame.length != 4 || frame.stream == 0)
                    return sessionError(s, h2::Error::ProtocolError, "RST_STREAM");
                const std::shared_ptr<Exchange> e = streamExchange(s, frame.stream);
                if (!e)
                    return true;
                const std::uint32_t code = h2::read32(p);
                if (code == std::uint32_t(h2::Error::RefusedStream) && !e->retried) {
                    retry(s, e);  // RFC 9113 §8.7: the server did not process it
                    sessionIdle(s);
                    return !s->dead;
                }
                if (code == std::uint32_t(h2::Error::NoError) && e->headDelivered) {
                    finishStream(s, e);  // the server needs no more of the request (§8.1)
                    return !s->dead;
                }
                failStream(s, e, ECONNRESET, "The server reset the stream (HTTP/2 error " + std::to_string(code) + ")",
                           false);
                return !s->dead;
            }
            case h2::FrameType::Settings: {
                if (frame.stream != 0)
                    return sessionError(s, h2::Error::ProtocolError, "SETTINGS on a stream");
                if (frame.flags & h2::kAck)
                    return true;
                if (frame.length % 6)
                    return sessionError(s, h2::Error::FrameSizeError, "SETTINGS size");
                for (std::size_t at = 0; at < frame.length; at += 6) {
                    const auto id = static_cast<h2::Setting>(std::uint16_t(p[at]) << 8 | p[at + 1]);
                    const std::uint32_t value = h2::read32(p + at + 2);
                    switch (id) {
                        case h2::Setting::HeaderTableSize: s->encoder.setPeerTableSize(value); break;
                        case h2::Setting::MaxConcurrentStreams: s->peerMaxStreams = value; break;
                        case h2::Setting::InitialWindowSize: {
                            if (value > h2::kMaxWindow)
                                return sessionError(s, h2::Error::FlowControlError, "INITIAL_WINDOW_SIZE");
                            const std::int64_t delta = std::int64_t(value) - s->peerInitialWindow;
                            for (const auto& [stream, id] : s->streams) {
                                const auto it = exchanges.find(id);
                                if (it != exchanges.end())
                                    it->second->sendWindow += delta;
                            }
                            s->peerInitialWindow = value;
                            break;
                        }
                        case h2::Setting::MaxFrameSize:
                            if (value < h2::kDefaultMaxFrameSize || value > h2::kMaxMaxFrameSize)
                                return sessionError(s, h2::Error::ProtocolError, "MAX_FRAME_SIZE");
                            s->peerMaxFrame = value;
                            break;
                        default: break;
                    }
                }
                h2::putFrameHeader(s->out, 0, h2::FrameType::Settings, h2::kAck, 0);
                pumpBlocked(s);
                return true;
            }
            case h2::FrameType::Ping:
                if (frame.length != 8 || frame.stream != 0)
                    return sessionError(s, h2::Error::ProtocolError, "PING");
                if (!(frame.flags & h2::kAck)) {
                    h2::putFrameHeader(s->out, 8, h2::FrameType::Ping, h2::kAck, 0);
                    s->out.append(reinterpret_cast<const char*>(p), 8);
                }
                return true;
            case h2::FrameType::Goaway: {
                if (frame.length < 8)
                    return sessionError(s, h2::Error::FrameSizeError, "GOAWAY size");
                const std::uint32_t last = h2::read32(p) & 0x7fffffff;
                s->goingAway = true;
                // Streams above `last` were not processed: they go again on another connection.
                std::vector<std::shared_ptr<Exchange>> again;
                for (const auto& [stream, id] : s->streams)
                    if (stream > last)
                        if (const auto it = exchanges.find(id); it != exchanges.end())
                            again.push_back(it->second);
                for (const auto& e : again)
                    retry(s, e);
                sessionIdle(s);
                return !s->dead;
            }
            case h2::FrameType::WindowUpdate: {
                if (frame.length != 4)
                    return sessionError(s, h2::Error::FrameSizeError, "WINDOW_UPDATE size");
                const std::uint32_t increment = h2::read32(p) & 0x7fffffff;
                if (frame.stream == 0) {
                    s->sendWindow += increment;
                } else if (const std::shared_ptr<Exchange> e = streamExchange(s, frame.stream)) {
                    e->sendWindow += increment;
                }
                pumpBlocked(s);
                return true;
            }
            case h2::FrameType::PushPromise: return sessionError(s, h2::Error::ProtocolError, "PUSH_PROMISE");
            default: return true;
        }
    }

    static void fillTlsInfo(ClientResponseHead& head, const std::shared_ptr<Conn>& conn)
    {
        if (conn && conn->tls)
            head.tlsInfo = ClientTlsInfo{conn->tls->tlsVersion(), conn->tls->peerIssuer()};
    }

    std::shared_ptr<Exchange> streamExchange(const std::shared_ptr<H2Session>& s, std::uint32_t stream)
    {
        const auto found = s->streams.find(stream);
        if (found == s->streams.end())
            return nullptr;
        const auto it = exchanges.find(found->second);
        return it == exchanges.end() ? nullptr : it->second;
    }

    bool headersDone(const std::shared_ptr<H2Session>& s, std::uint32_t stream, bool endStream)
    {
        s->decoded.clear();
        if (s->decoder.decode(reinterpret_cast<const std::uint8_t*>(s->headerBlock.data()), s->headerBlock.size(),
                              s->decoded, s->fields, 1024 * 1024) == http::hpack::Decoder::Result::Error)
            return sessionError(s, h2::Error::CompressionError, "bad header block");
        const std::shared_ptr<Exchange> e = streamExchange(s, stream);
        if (!e)
            return true;
        e->gotBytes = true;
        if (!e->headDelivered) {
            ClientResponseHead head;
            for (const auto& f : s->fields) {
                const std::string_view name(s->decoded.data() + f.nameOffset, f.nameLength);
                const std::string_view value(s->decoded.data() + f.valueOffset, f.valueLength);
                if (name == ":status")
                    head.status = std::atoi(std::string(value).c_str());
                else if (!name.empty() && name.front() != ':')
                    head.headers.emplace_back(std::string(name), std::string(value));
            }
            if (head.status < 100 || head.status > 999) {
                failStream(s, e, EPROTO, "Bad HTTP/2 response: no :status", true);
                return !s->dead;
            }
            if (head.status < 200)
                return true;  // an interim answer (100 Continue): the real one follows
            head.reason = reasonPhrase(head.status);
            e->headDelivered = true;
            e->stage = Exchange::Stage::Body;
            fillTlsInfo(head, s->conn);  // (the connection of a stream is that of its session)
            if (e->handlers.onHead)
                e->handlers.onHead(std::move(head));
            if (exchanges.find(e->id) == exchanges.end())
                return !s->dead;  // canceled from the handler
        }
        if (endStream)
            finishStream(s, e);  // (a second block is the trailers: dropped)
        return !s->dead;
    }

    void finishStream(const std::shared_ptr<H2Session>& s, const std::shared_ptr<Exchange>& e)
    {
        if (!e->headDelivered) {
            failStream(s, e, EPROTO, "The HTTP/2 stream ended without a response", false);
            return;
        }
        s->streams.erase(e->stream);
        unblock(s, e->id);
        e->h2.reset();
        e->stage = Exchange::Stage::Done;
        clearTimers(e);
        exchanges.erase(e->id);
        const auto onEnd = std::move(e->handlers.onEnd);
        e->handlers.onEnd = nullptr;
        if (onEnd)
            onEnd();
        sessionIdle(s);
    }

    /// `e` ends with an error; the session goes on. `reset`: tell the server (never in answer to its own reset).
    void failStream(const std::shared_ptr<H2Session>& s, const std::shared_ptr<Exchange>& e, int code,
                    std::string message, bool reset)
    {
        s->streams.erase(e->stream);
        unblock(s, e->id);
        if (reset)
            h2::putRstStream(s->out, e->stream, h2::Error::ProtocolError);
        e->h2.reset();
        e->stage = Exchange::Stage::Waiting;  // (a stream holds no connection slot of its own)
        fail(e->id, code, std::move(message), false);
        sessionIdle(s);
    }

    /// `e` goes again from the start, on another connection (or this one, if it is still usable).
    void retry(const std::shared_ptr<H2Session>& s, const std::shared_ptr<Exchange>& e)
    {
        s->streams.erase(e->stream);
        unblock(s, e->id);
        e->h2.reset();
        e->retried = true;
        e->stage = Exchange::Stage::Waiting;
        start(e->id);
    }

    /// A session with no stream left: closed if the server is going away, kept for idleTimeout otherwise.
    void sessionIdle(const std::shared_ptr<H2Session>& s)
    {
        // A stream ended: the requests that wait for one go on.
        for (std::size_t n = waiting[s->key].size(); n > 0 && s->usable(); --n)
            next(s->key);
        if (s->dead || !s->streams.empty())
            return;
        if (s->goingAway || closed) {
            closeSession(s);
            return;
        }
        if (s->idleTimer)
            return;
        std::weak_ptr<Impl> weak = shared_from_this();
        std::weak_ptr<H2Session> weakSession = s;
        try {
            s->idleTimer = loop.addTimer(options.idleTimeout, [weak, weakSession] {
                auto self = weak.lock();
                auto session = weakSession.lock();
                if (self && session) {
                    session->idleTimer = 0;
                    self->closeSession(session);
                }
            });
        } catch (const std::exception&) {
            closeSession(s);
        }
    }

    bool sessionError(const std::shared_ptr<H2Session>& s, h2::Error error, const char* why)
    {
        h2::putGoaway(s->out, 0, error, why);
        flushSession(s);
        sessionLost(s, EPROTO);
        return false;
    }

    void closeSession(const std::shared_ptr<H2Session>& s)
    {
        if (s->dead)
            return;
        if (s->streams.empty() && s->conn->isOpen()) {
            h2::putGoaway(s->out, 0, h2::Error::NoError);
            flushSession(s);
        }
        sessionLost(s, ECONNRESET);
    }

    /// The session's connection is gone: its streams fail, or go again when nothing came back for them yet.
    void sessionLost(const std::shared_ptr<H2Session>& s, int code)
    {
        if (s->dead)
            return;
        s->dead = true;
        if (s->idleTimer) {
            loop.cancelTimer(s->idleTimer);
            s->idleTimer = 0;
        }
        auto& list = sessions[s->key];
        list.erase(std::remove(list.begin(), list.end(), s), list.end());
        --active[s->key];
        // Closed once what is queued (a GOAWAY) has had its chance to go. The session holds the bytes being written:
        // it stays until then.
        if (s->writing.empty())
            s->conn->close();
        else
            loop.post([s] { s->conn->close(); });
        std::vector<std::shared_ptr<Exchange>> streams;
        for (const auto& [stream, id] : s->streams)
            if (const auto it = exchanges.find(id); it != exchanges.end())
                streams.push_back(it->second);
        s->streams.clear();
        for (const auto& e : streams) {
            e->h2.reset();
            if (!e->gotBytes && !e->retried) {
                e->retried = true;
                e->stage = Exchange::Stage::Waiting;
                start(e->id);
            } else {
                e->stage = Exchange::Stage::Waiting;  // (it holds no connection slot)
                fail(e->id, code, code == EPROTO ? "HTTP/2 protocol error" : std::strerror(code), false);
            }
        }
        next(s->key);
    }

    // ---------------------------------------------------------------- WebSockets ---

    struct Socket
    {
        std::uint64_t id = 0;
        std::shared_ptr<Conn> conn;
        ClientWebSocketHandlers handlers;
        std::size_t maxMessageBytes = 0;
        Unread in;
        std::string message;   ///< the fragments of a message so far
        bool messageBinary = false;
        bool inMessage = false;
        std::string out;       ///< frames queued behind the write in flight
        std::string writing;   ///< the frames being written
        bool closeSent = false;
        bool ended = false;
        bool paused = false;
        bool reading = false;  ///< a read is on its way
        int closeCode = 1005;
        std::string closeReason;
        std::uint64_t closeTimer = 0;
    };
    std::map<std::uint64_t, std::shared_ptr<Socket>> sockets;
    std::uint64_t maskState = 0;
    std::string frameScratch;  ///< the frame `webSocketSend` hands to the socket at once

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
        if (s->paused || s->reading)
            return;
        s->reading = true;
        std::weak_ptr<Impl> weak = weak_from_this();
        const std::uint64_t id = s->id;
        s->conn->read([weak, id](net::IoResult res) {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->sockets.find(id);
            if (it == self->sockets.end())
                return;
            const std::shared_ptr<Socket> sock = it->second;
            sock->reading = false;
            if (!res.ok || res.bytes == 0) {
                self->endSocket(sock, sock->closeSent && sock->closeCode != 1005 ? sock->closeCode : 1006, sock->closeReason);
                return;
            }
            sock->in.append(res.data, res.bytes);
            if (self->frames(sock))
                self->readSocket(sock);
        });
    }

    /// Parse the frames in `s->in`; false when the socket ended here.
    bool frames(const std::shared_ptr<Socket>& s)
    {
        for (;;) {
            if (s->paused && !s->closeSent)
                return true;
            WsFrameHeader h;
            if (!tryParseFrameHeader(s->in.view(), h))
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
                    [[fallthrough]];
                }
                case WsOpcode::Pong:
                    if (s->handlers.onControl && !s->ended && !s->closeSent)
                        s->handlers.onControl(payload, h.opcode == WsOpcode::Pong);
                    if (sockets.find(id) == sockets.end())
                        return false;
                    break;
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
            s->in.consume(h.headerSize + std::size_t(h.payloadLen));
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

    /// Reads on, from the loop: the frames kept meanwhile must not run a handler inside its own call.
    void resumeSocket(const std::shared_ptr<Socket>& s)
    {
        if (!s->paused)
            return;
        s->paused = false;
        std::weak_ptr<Impl> weak = weak_from_this();
        loop.post([weak, id = s->id] {
            auto self = weak.lock();
            if (!self)
                return;
            const auto it = self->sockets.find(id);
            if (it == self->sockets.end())
                return;
            const std::shared_ptr<Socket> sock = it->second;
            if (!sock->paused && self->frames(sock))
                self->readSocket(sock);
        });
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
        resumeSocket(s);  // the peer's answer is read, paused or not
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
        e->handlers.onEnd = nullptr;  // (a std::function of libc++ can keep its target after a move)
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
            const std::string reason = e->conn->tls->failure();
            if (!reason.empty()) {
                fail(e->id, EPROTO, "TLS handshake failed: " + reason, false);
                return;
            }
        }
        fail(e->id, code, std::strerror(code), false);
    }

    void clearTimers(const std::shared_ptr<Exchange>& e)
    {
        if (e->timeoutTimer)
            loop.cancelTimer(e->timeoutTimer);
        e->timeoutTimer = 0;
        if (e->connecting)
            e->connecting->cancel();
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
        if (e->h2) {
            // A stream: reset, and the session goes on. It held no connection slot of its own.
            const std::shared_ptr<H2Session> session = std::move(e->h2);
            if (!session->dead && session->streams.erase(e->stream)) {
                h2::putRstStream(session->out, e->stream, h2::Error::Cancel);
                unblock(session, e->id);
                flushSession(session);
                sessionIdle(session);
            }
        } else {
            if (e->conn) {
                e->conn->close();
                e->conn.reset();
            }
            // A request that waited for a connection, or whose start had not run yet, held no slot.
            if (stage != Exchange::Stage::Waiting)
                --active[key];
        }
        if (e->negotiating)
            protocolKnown(key, e);
        auto& queue = waiting[key];
        for (auto q = queue.begin(); q != queue.end(); ++q)
            if (*q == id) {
                queue.erase(q);
                break;
            }
        auto onError = std::move(e->handlers.onError);
        e->handlers.onError = nullptr;  // (a std::function of libc++ can keep its target after a move)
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
    for (auto& [key, list] : impl_->sessions)
        for (auto& session : list) {
            if (session->idleTimer)
                impl_->loop.cancelTimer(session->idleTimer);
            session->idleTimer = 0;
        }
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
    std::vector<std::shared_ptr<H2Session>> sessions;
    for (auto& [key, list] : impl_->sessions)
        sessions.insert(sessions.end(), list.begin(), list.end());
    for (auto& session : sessions)
        impl_->sessionLost(session, ECANCELED);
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
    std::vector<std::shared_ptr<H2Session>> idleSessions;
    for (auto& [key, list] : impl_->sessions)
        for (auto& session : list)
            if (session->streams.empty())
                idleSessions.push_back(session);
    for (auto& session : idleSessions)
        impl_->closeSession(session);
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
    Impl::Socket& s = *it->second;
    const WsOpcode opcode = binary ? WsOpcode::Binary : WsOpcode::Text;
    if (!s.writing.empty() || !s.out.empty() || !s.conn || s.conn->tls) {
        // Behind the write in flight, which sends the queue when it completes. (TLS takes nothing at once.)
        impl_->appendMasked(opcode, data, s.out);
        if (s.writing.empty())
            impl_->flushSocket(it->second);
        return true;
    }
    // Nothing is queued or in flight (the common case): the frame goes to the socket now, from a buffer kept for
    // this, with no callback. What the socket does not take is queued.
    std::string& frame = impl_->frameScratch;
    frame.clear();
    impl_->appendMasked(opcode, data, frame);
    const std::size_t sent = s.conn->tryWrite(reinterpret_cast<const unsigned char*>(frame.data()), frame.size());
    if (sent < frame.size()) {
        s.out.append(frame, sent, std::string::npos);
        impl_->flushSocket(it->second);
    }
    if (frame.capacity() > 64 * 1024)
        std::string().swap(frame);  // a large message does not stay in memory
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

void Client::webSocketTerminate(std::uint64_t id)
{
    std::weak_ptr<Impl> weak = impl_;
    impl_->loop.post([weak, id] {
        const auto self = weak.lock();
        if (!self)
            return;
        const auto it = self->sockets.find(id);
        if (it == self->sockets.end())
            return;
        const std::shared_ptr<Impl::Socket> s = it->second;
        if (s->conn)
            s->conn->close();
        self->endSocket(s, 1006, {});
    });
}

bool Client::webSocketPause(std::uint64_t id, bool paused)
{
    const auto it = impl_->sockets.find(id);
    if (it == impl_->sockets.end() || it->second->closeSent)
        return false;
    if (paused)
        it->second->paused = true;
    else
        impl_->resumeSocket(it->second);
    return true;
}

bool Client::webSocketControl(std::uint64_t id, bool pong, std::string_view payload)
{
    const auto it = impl_->sockets.find(id);
    if (it == impl_->sockets.end() || it->second->closeSent)
        return false;
    std::string frame;
    impl_->appendMasked(pong ? WsOpcode::Pong : WsOpcode::Ping, payload.substr(0, 125), frame);
    impl_->queue(it->second, frame);
    return true;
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
    s.lookups = impl_->lookups;
    return s;
}

}  // namespace http
