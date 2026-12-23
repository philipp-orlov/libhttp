// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// An asynchronous HTTP/1.1 client on a loop the caller runs: every callback runs on that loop's thread.
//
// Connections are kept per host and port and used again (keep-alive), up to a limit per host, and closed after an
// idle time. A response comes as its head, then its body in pieces (Content-Length, chunked, or up to the close),
// then the end, or an error. Names are resolved on a small thread pool of the client's own; a numeric address
// needs none. Redirects, cookies, decompression and the other rules of fetch are the caller's.
//
// A WebSocket (`webSocket`) is a request whose 101 answer turns its connection over to frames: messages both ways,
// pings answered, the closing handshake, all on the same loop. It never takes a kept connection, nor counts toward
// the limit per host once open.
//
// https (`ClientRequest::tls`) goes through the TLS layer's client mode: TLS 1.2 or later, SNI, and the certificate
// checked against the system's roots and the host name unless `verifyPeer` is off.
//
// HTTP/2 (`ClientOptions::http2`, `http2PriorKnowledge`): requests to one host share one connection as streams, as
// many at once as the server allows. The handlers see what they see on HTTP/1.1, except that header names come in
// lower case and the reason phrase is the standard one for the status (HTTP/2 carries none).
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "http/tls_settings.hpp"
#include "net/io_loop.hpp"

namespace http {

struct ClientOptions
{
    std::size_t maxConnectionsPerHost = 64;
    std::chrono::milliseconds idleTimeout{30000};   ///< an idle kept connection closes after this
    std::chrono::milliseconds connectTimeout{30000};
    unsigned resolverThreads = 2;
    /// A name's address is used again for this long, and one lookup serves every connection waiting for it; 0: each
    /// connection looks the name up.
    std::chrono::milliseconds dnsTtl{30000};
    /// https: offer HTTP/2 in ALPN, and use it when the server picks it (the OpenSSL build; SChannel stays on
    /// HTTP/1.1). WebSockets stay on HTTP/1.1.
    bool http2 = false;
    /// http: speak HTTP/2 from the first byte (h2c by prior knowledge), for a server known to take it.
    bool http2PriorKnowledge = false;
    bool verifyPeer = true;  ///< https: check the server's certificate and name
    std::string caFile;      ///< https: a PEM bundle of trusted roots; empty for the system's
    /// https: authorities, a client certificate, ciphers and versions as PEM text and names, in place of `caFile`;
    /// `verifyPeer` and `http2` hold for its `verify` and `protocols`.
    std::optional<TlsSettings> tls;
    std::string tlsServerName;  ///< https: the name in the hello and in the certificate; empty: the request's host
    /// https: the check of the certificate's name in place of the client's own, called once per connection on the
    /// loop's thread with the name and the certificate in DER; an empty answer accepts it, else it is the error.
    std::function<std::string(const std::string& host, const std::string& certificate)> checkServer;
    /// Names with a fixed numeric address, in place of the resolver (as /etc/hosts, for tests): a name (any case, no
    /// subdomains) and its address. TLS still checks the certificate against the name.
    std::vector<std::pair<std::string, std::string>> hostAddresses;
    /// A resolver in place of the system's (DNS over HTTPS, say): called on the loop's thread with a name (not one of
    /// hostAddresses, not numeric); call `done` once, from any thread, with 0 and a numeric address, or with an
    /// errno-style code and a message. One call serves every connection that waits for the name; the answer is used
    /// again for dnsTtl. Null: the system's resolver.
    std::function<void(const std::string& host, std::function<void(int error, std::string address)> done)> resolve;
};

struct ClientRequest
{
    std::string method = "GET";
    std::string host;           ///< a name or a numeric address (IPv6 without brackets)
    std::uint16_t port = 80;    ///< 443 for https, as a rule
    bool tls = false;           ///< https
    std::string target = "/";   ///< path and query
    std::vector<std::pair<std::string, std::string>> headers;  ///< Host and Content-Length are added when missing
    std::string body;
    std::chrono::milliseconds timeout{0};  ///< for the whole exchange; 0: none
    bool keepAlive = true;
};

/// https: what the connection's TLS layer tells about it.
struct ClientTlsInfo
{
    std::string version;  ///< the TLS version ("TLSv1.3")
    std::string issuer;   ///< who issued the server's certificate: its organization, or else its common name
};

struct ClientResponseHead
{
    int status = 0;
    std::string reason;
    std::vector<std::pair<std::string, std::string>> headers;
    ClientTlsInfo tlsInfo;  ///< https; empty for http
};

struct ClientHandlers
{
    std::function<void(ClientResponseHead&&)> onHead;
    std::function<void(std::string_view chunk)> onBody;
    std::function<void()> onEnd;
    /// errno-style code (ECONNREFUSED, ETIMEDOUT, ECANCELED, EPROTO for a bad response, ...) and a message.
    std::function<void(int code, std::string message)> onError;
};

struct ClientWebSocketHandlers
{
    std::function<void(ClientResponseHead&&)> onOpen;  ///< the 101 answer's head
    std::function<void(std::string_view data, bool binary)> onMessage;
    std::function<void(std::string_view payload, bool pong)> onControl;  ///< a ping (already answered) or a pong
    /// The end, after onOpen: the peer's close code and reason (1005: none), or 1006 when the connection was lost.
    std::function<void(int code, std::string reason)> onClose;
    /// The handshake failed (no onOpen, no onClose): an errno-style code and a message.
    std::function<void(int code, std::string message)> onError;
};

class Client
{
public:
    explicit Client(net::IoLoop& loop, ClientOptions options = {});
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    /// Start a request; the handlers run later, on the loop's thread (never from inside this call). An id for cancel.
    std::uint64_t request(ClientRequest request, ClientHandlers handlers);
    /// Stop a request: its connection closes, onError(ECANCELED) runs. Unknown or finished ids are ignored.
    void cancel(std::uint64_t id);
    /// Close the kept connections that are idle now.
    void closeIdle();

    /// Open a WebSocket: `request` names the host, port, tls, target and extra headers (Sec-WebSocket-Protocol, say);
    /// the handshake headers are added. An id for the calls below. Messages over `maxMessageBytes` close with 1009.
    std::uint64_t webSocket(ClientRequest request, ClientWebSocketHandlers handlers,
                            std::size_t maxMessageBytes = std::size_t(64) << 20);
    /// Queue a message; false when the socket is not open (yet, or any more).
    bool webSocketSend(std::uint64_t id, std::string_view data, bool binary);
    /// Start the closing handshake (or stop the opening one: onError(ECANCELED)). onClose follows.
    void webSocketClose(std::uint64_t id, int code = 1000, std::string_view reason = {});
    /// Close the connection now, with no closing handshake: onClose(1006) follows, from the loop.
    void webSocketTerminate(std::uint64_t id);
    /// Bytes queued and not written yet.
    std::size_t webSocketBuffered(std::uint64_t id) const;
    /// Paused, a socket reads nothing and no message arrives; after that, messages come from the loop. True when it is open.
    bool webSocketPause(std::uint64_t id, bool paused);
    /// A ping or pong frame with at most 125 bytes; false when the socket is not open.
    bool webSocketControl(std::uint64_t id, bool pong, std::string_view payload = {});

    struct Stats
    {
        std::size_t active = 0;      ///< requests not finished
        std::size_t idle = 0;        ///< kept connections waiting for a request
        std::uint64_t connects = 0;  ///< connections opened, over the client's life
        std::uint64_t reused = 0;    ///< requests sent on a kept connection
        std::uint64_t lookups = 0;   ///< names looked up, over the client's life
    };
    Stats stats() const;

    struct Impl;

private:
    std::shared_ptr<Impl> impl_;
};

}  // namespace http
