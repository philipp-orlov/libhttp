// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// An asynchronous HTTP/1.1 client on a loop the caller runs: every callback runs on that loop's thread.
//
// Connections are kept per host and port and used again (keep-alive), up to a limit per host, and closed after an
// idle time. A response comes as its head, then its body in pieces (Content-Length, chunked, or up to the close),
// then the end, or an error. Names are resolved on a small thread pool of the client's own; a numeric address
// needs none. Redirects, cookies, decompression and the other rules of fetch are the caller's.
//
// https (`ClientRequest::tls`) goes through the TLS layer's client mode: TLS 1.2 or later, SNI, and the certificate
// checked against the system's roots and the host name unless `verifyPeer` is off.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "net/io_loop.hpp"

namespace http {

struct ClientOptions
{
    std::size_t maxConnectionsPerHost = 64;
    std::chrono::milliseconds idleTimeout{30000};   ///< an idle kept connection closes after this
    std::chrono::milliseconds connectTimeout{30000};
    unsigned resolverThreads = 2;
    bool verifyPeer = true;  ///< https: check the server's certificate and name
    std::string caFile;      ///< https: a PEM bundle of trusted roots; empty for the system's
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

struct ClientResponseHead
{
    int status = 0;
    std::string reason;
    std::vector<std::pair<std::string, std::string>> headers;
};

struct ClientHandlers
{
    std::function<void(ClientResponseHead&&)> onHead;
    std::function<void(std::string_view chunk)> onBody;
    std::function<void()> onEnd;
    /// errno-style code (ECONNREFUSED, ETIMEDOUT, ECANCELED, EPROTO for a bad response, ...) and a message.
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

    struct Stats
    {
        std::size_t active = 0;      ///< requests not finished
        std::size_t idle = 0;        ///< kept connections waiting for a request
        std::uint64_t connects = 0;  ///< connections opened, over the client's life
        std::uint64_t reused = 0;    ///< requests sent on a kept connection
    };
    Stats stats() const;

    struct Impl;

private:
    std::shared_ptr<Impl> impl_;
};

}  // namespace http
