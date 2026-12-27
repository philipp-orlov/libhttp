// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HTTP/2 (RFC 9113) over a byte stream the caller carries: a tunnel, an encrypted channel, a pipe. Neither side knows a
// socket. The caller passes the peer's bytes to receive() and sends what the write function is given; both run on one
// thread. H2ServerSession answers with the routes of a Router; H2ClientSession sends requests.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "http/internal/h2_frame.hpp"
#include "http/internal/hpack.hpp"
#include "http/router.hpp"
#include "http/server.hpp"

namespace http
{

class H2ServerSession
{
public:
    using Write = std::function<void(std::string_view)>;

    /// `config` (its HTTP/2 and size limits), `pool` and `router` outlive the session. `loop` and `peerAddress` are what
    /// each request's context reports. The write function is called at once with the server's settings.
    H2ServerSession(const ServerConfig& config, BufferPool& pool, const Router& router, IoLoop& loop,
                    std::string peerAddress, Write write);
    /// Requests whose handler has not called `done` may still do so afterwards; nothing is sent for them.
    ~H2ServerSession();
    H2ServerSession(const H2ServerSession&) = delete;
    H2ServerSession& operator=(const H2ServerSession&) = delete;

    /// Bytes from the client. False when the connection must close once what was written has gone.
    bool receive(std::string_view data);
    /// The transport has sent everything it was given: responses that waited go on. A transport that never calls this
    /// must not carry responses larger than 256 KiB.
    void writable();

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

class H2ClientSession
{
public:
    using Write = std::function<void(std::string_view)>;
    using Headers = std::vector<std::pair<std::string, std::string>>;

    struct Request
    {
        std::string method = "GET";
        std::string scheme = "https";
        std::string authority;
        std::string path = "/";
        Headers headers;  ///< names in lower case
        std::string body;
    };
    struct Handlers
    {
        std::function<void(int status, const Headers& headers)> onHead;
        std::function<void(std::string_view data)> onBody;
        /// The end of the exchange, once: `error` is empty when the response is complete.
        std::function<void(std::string_view error)> onEnd;
    };

    explicit H2ClientSession(Write write);
    /// No handler runs after it, nor in it.
    ~H2ClientSession() = default;
    H2ClientSession(const H2ClientSession&) = delete;
    H2ClientSession& operator=(const H2ClientSession&) = delete;

    /// Starts a request; its id for cancel(). 0 when the connection takes no more (`onEnd` does not run).
    std::uint32_t request(Request request, Handlers handlers);
    void cancel(std::uint32_t id);
    /// Bytes from the server. A handler may start and cancel requests, but not destroy the session. False when the
    /// connection is broken: every request has ended with error().
    bool receive(std::string_view data);
    /// The transport is gone: every request ends with `error`.
    void lost(std::string_view error);
    const std::string& error() const noexcept { return error_; }

private:
    struct Stream
    {
        Handlers handlers;
        std::string unsent;  ///< of the body, for lack of window
        std::int64_t sendWindow = h2::kDefaultWindow;
        std::uint32_t unacknowledged = 0;
        bool headSeen = false;
    };

    bool frame(const h2::FrameHeader& header, std::string_view payload);
    bool headers(std::uint32_t id, bool end);
    void finish(std::uint32_t id, std::string_view error);
    void pump(std::uint32_t id, Stream& stream);
    bool fail(h2::Error code, std::string text);
    void flush();

    Write write_;
    std::string out_, in_, block_, text_;
    hpack::Encoder encoder_;
    hpack::Decoder decoder_;
    std::vector<hpack::Field> fields_;
    std::map<std::uint32_t, Stream> streams_;
    std::uint32_t next_ = 1, blockStream_ = 0;
    bool blockEnds_ = false;
    std::int64_t sendWindow_ = h2::kDefaultWindow, initialWindow_ = h2::kDefaultWindow;
    std::uint32_t maxFrame_ = h2::kDefaultMaxFrameSize, unacknowledged_ = 0;
    bool goingAway_ = false, receiving_ = false;
    std::string error_;
};

}  // namespace http
