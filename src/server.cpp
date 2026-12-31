// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/server.hpp"
#include "net/log.hpp"
#include "h2_server.hpp"
#include "ws_out_queue.hpp"

#include <atomic>
#include <cstring>
#include <deque>
#include <exception>
#include <unordered_map>

#if defined(__linux__)
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#endif

#include "http/http_context.hpp"
#include "http/base64.hpp"
#include "http/utf8.hpp"
#include "http/http_parser.hpp"
#include "http/logger.hpp"
#include "http/websocket.hpp"
#include "http/internal/ipv6_network.hpp"
#include "http/internal/tls_stream.hpp"

namespace http {

struct internal::ServerTls
{
    TlsContext context;  // read and replaced with std::atomic_load and std::atomic_store
    std::shared_ptr<AcmeChallenge> challenge;

    static TlsContext make(const ServerConfig& config, const std::shared_ptr<AcmeChallenge>& challenge)
    {
        const TlsConfig& tls = *config.tls;
        const auto withProtocols = [&config](TlsSettings settings) {
            settings.protocols = config.http2 ? std::vector<std::string>{"h2", "http/1.1"} : std::vector<std::string>{"http/1.1"};
            return settings;
        };
        std::vector<std::pair<std::string, TlsSettings>> names;
        for (const auto& [name, settings] : tls.names)
            names.emplace_back(name, withProtocols(settings));
        TlsContext context = tls.settings ? makeServerTlsContext(withProtocols(*tls.settings), names)
                             : tls.certificateFile.empty()
                                 ? makeTlsContextFromPem(tls.certificatePem, tls.privateKeyPem, tls.passphrase)
                                 : makeTlsContext(tls.certificateFile, tls.privateKeyFile);
        if (config.http2 && !tls.settings)
            offerHttp2(context);
        return challenge ? withAcmeChallenge(context, challenge) : context;
    }
};

namespace {
// A response body up to this size is corked along with its head; a larger
// one is written from the handler's string rather than copied.
constexpr size_t kMaxCoalescedBodyBytes = 16 * 1024;

// Corked output is handed to the socket once it reaches this much even if
// there is still input to answer; and if the socket has not taken the
// previous batch by then, parsing pauses until it has (see processHttp).
constexpr size_t kFlushThresholdBytes = 64 * 1024;

// A flush that hands a head and a large body to the socket in one call can
// finish the write on the spot and go on to the next pipelined request from
// there; past this many such completions nested on one thread it takes the
// ordinary asynchronous path, which bounds the stack.
constexpr int kMaxInlineCompletions = 8;
thread_local int t_inlineCompletions = 0;

// The status a response goes out with: a value no status line can carry
// (a handler wrote one straight into HttpResponse::status) becomes 500.
int wireStatus(int status)
{
    return status >= 100 && status <= 999 ? status : 500;
}

// "HTTP/1.1 200 OK\r\n": the status line of a status a response can go out with, assembled at its first use and kept.
std::string_view statusLine(int status)
{
    static std::atomic<const std::string*> lines[900];
    std::atomic<const std::string*>& line = lines[status - 100];
    const std::string* text = line.load(std::memory_order_acquire);
    if (!text) {
        auto made = std::make_unique<const std::string>("HTTP/1.1 " + std::to_string(status) + ' ' + reasonPhrase(status) + "\r\n");
        if (line.compare_exchange_strong(text, made.get(), std::memory_order_acq_rel))
            text = made.release();  // (else the line of another thread is there)
    }
    return *text;
}

size_t bodySize(const HttpResponse& response)
{
    return response.pooledBody.empty() ? response.body.size() : response.pooledBody.size();
}

// Server frames, as encodeFrameHeader writes them (never masked): the opcode
// and the whole frame length of the one at the start of `frame`.
size_t frameLength(std::string_view frame, WsOpcode& opcode)
{
    const auto byte = [&frame](size_t index) { return static_cast<unsigned char>(frame[index]); };
    opcode = static_cast<WsOpcode>(byte(0) & 0x0F);
    uint64_t length = byte(1) & 0x7F;
    size_t header = 2;
    if (length == 126) {
        length = (uint64_t{byte(2)} << 8) | byte(3);
        header = 4;
    } else if (length == 127) {
        length = 0;
        for (size_t index = 2; index < 10; ++index)
            length = (length << 8) | byte(index);
        header = 10;
    }
    return header + static_cast<size_t>(length);
}

// A WebSocket frame with at least this much payload is offered to the
// socket at once, straight from the caller's memory, rather than copied into
// the corked output first (see sendWebSocketFrameRaw).
constexpr size_t kDirectFrameBytes = 8 * 1024;

// HTTP/2: past this much output waiting for the socket, the connection reads no more frames until it has gone.
constexpr size_t kH2BacklogBytes = 1024 * 1024;

// Assembles a response head in a stack buffer and hands it to the output
// string in one append, instead of a dozen small appends (each a call into
// libstdc++, and a strlen for a literal). A head that outgrows the buffer
// spills to the string as it goes.
class HeadWriter
{
public:
    explicit HeadWriter(std::string& out) : out_(out) {}
    ~HeadWriter() { spill(); }

    void put(std::string_view s)
    {
        if (s.size() > sizeof(buffer_) - used_) {
            spill();
            if (s.size() > sizeof(buffer_)) {
                out_.append(s.data(), s.size());
                return;
            }
        }
        std::memcpy(buffer_ + used_, s.data(), s.size());
        used_ += s.size();
    }

    void put(char c)
    {
        if (used_ == sizeof(buffer_))
            spill();

        buffer_[used_++] = c;
    }

    void putDecimal(size_t value)
    {
        char digits[20];
        size_t count = 0;
        do {
            digits[count++] = static_cast<char>('0' + value % 10);
            value /= 10;
        } while (value);
        while (count)
            put(digits[--count]);
    }

private:
    void spill()
    {
        if (used_) {
            out_.append(buffer_, used_);
            used_ = 0;
        }
    }

    std::string& out_;
    char buffer_[1024];
    size_t used_ = 0;
};

// The host part of a Host header value: no port, IPv6 literals keep their brackets.
std::string_view hostWithoutPort(std::string_view value)
{
    if (!value.empty() && value.front() == '[') {
        const size_t close = value.find(']');
        return close == std::string_view::npos ? value : value.substr(0, close + 1);
    }
    const size_t colon = value.rfind(':');
    return colon == std::string_view::npos ? value : value.substr(0, colon);
}

bool listedIgnoreCase(const std::vector<std::string>& list, std::string_view value)
{
    for (const std::string& item : list)
        if (equalsIgnoreCase(item, value))
            return true;

    return false;
}

// Whether a comma-separated header value lists `token`, exactly.
bool offersToken(std::string_view offers, std::string_view token)
{
    while (!offers.empty()) {
        const size_t comma = offers.find(',');
        std::string_view item = offers.substr(0, comma);
        while (!item.empty() && (item.front() == ' ' || item.front() == '\t'))
            item.remove_prefix(1);
        while (!item.empty() && (item.back() == ' ' || item.back() == '\t'))
            item.remove_suffix(1);
        if (item == token)
            return true;
        if (comma == std::string_view::npos)
            break;
        offers.remove_prefix(comma + 1);
    }
    return false;
}

// The names in a comma-separated header value that the allowlist contains,
// in the client's spelling.
std::string allowedHeaderNames(std::string_view requested, const std::vector<std::string>& allowed)
{
    std::string result;
    while (!requested.empty()) {
        const size_t comma = requested.find(',');
        std::string_view name = requested.substr(0, comma);
        while (!name.empty() && (name.front() == ' ' || name.front() == '\t'))
            name.remove_prefix(1);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t'))
            name.remove_suffix(1);
        if (!name.empty() && listedIgnoreCase(allowed, name)) {
            if (!result.empty())
                result += ", ";

            result.append(name.data(), name.size());
        }
        if (comma == std::string_view::npos)
            break;

        requested.remove_prefix(comma + 1);
    }
    return result;
}
}  // namespace

// ---------------------------------------------------------------------
// Session: owns one accepted connection's whole lifecycle -- HTTP request
// parsing/dispatch/response, keep-alive, and (after an upgrade) WebSocket
// framing. Sessions are recycled: each loop keeps a pool of them (see
// internal::SessionPool), a closed connection's Session goes back to the
// pool, and an accepted socket is attached to an idle one -- so a
// connection costs no Session allocation, and the completion callbacks a
// Session registers capture nothing but `this`, small enough to live inside
// std::function without a heap block of their own.
//
// A Session therefore outlives any single connection, and anything that can
// reach one after its connection is gone -- a handler's `done`, a
// WebSocketConnection a handler kept -- checks a generation first. The pool
// hands a Session out again only from a later loop round than the one it
// was released in: callers up the stack that released it may still be
// unwinding through its members during the current round.
//
// Output is corked: a response is appended to `writeData_` rather than sent
// on the spot, and everything appended is handed to the socket in one write
// once the input at hand has been worked through (flush()). A client that
// pipelines its requests thereby gets all their responses in one send() and
// one segment, and a client that does not pays nothing for it -- one request
// in the buffer, one response, one send(). Only the input already in hand is
// answered in a batch; the Session never waits for more to arrive.
// ---------------------------------------------------------------------
class alignas(64) Session final : private internal::H2ServerHost
{
public:
    Session(Server& server, IoLoop& loop, size_t loopIndex)
        : server_(server),
          loop_(loop),
          readBuffer_(server.buffers_),
          loopIndex_(loopIndex),
          context_(request_, response_)
    {
        // One context serves every request of the Session (reset() between
        // them), so what it parses keeps its storage from one to the next.
        context_.referRemoteAddress(peerAddress_);
        context_.setLoop(&loop_);
        context_.watch_ = [this] {
            if (handlerPending_ && !processing_ && !closing_ && readBuffer_.empty())
                readMore();
        };
        request_.body = Buffer(server_.buffers_);
        parser_.setMaxHeaderBytes(server_.config().maxHeaderBytes);
        parser_.setMaxBodyBytes(server_.config().maxBodyBytes);
        parser_.setIncrementalConsumption(true);
        writeData_.reserve(1024);
        pendingWrite_.reserve(1024);
    }

    // Begins serving `connection`; the Session must be idle.
    void attach(std::shared_ptr<internal::TlsStream> connection, std::string peerIp = {})
    {
        connection_ = std::move(connection);
        plain_ = connection_->plain();
        peerIp_ = std::move(peerIp);
        peerAddress_.assign(connection_->peerAddress());
        ++connectionGeneration_;
        // A `done` kept from the previous connection must not answer on this one.
        ++requestGeneration_;
        closing_ = false;
        responseStarted_ = false;
        handlerPending_ = false;
        zombie_ = false;
        parser_.reset();
        resetRequest();
        resetResponse();
        readBuffer_.clear();
        writeData_.clear();
        pendingWrite_.clear();
        largeBody_.clear();
        largePooledBody_ = Buffer();
        largeBodyOffset_ = 0;
        hasLargeBody_ = false;
        writeInFlight_ = false;
        reading_ = false;
        processing_ = false;
        stalled_ = false;
        afterFlush_ = AfterFlush::None;
        upgradeHandler_ = nullptr;
        context_.reset();
        timeoutTimerId_ = 0;
        timerDue_ = {};
        deadline_ = {};

        isH2_ = false;
        isWebSocket_ = false;
        webSocketConnection_.reset();
        webSocketFrameBytesNeeded_ = 0;
        webSocketCorkedFrames_ = 0;
        webSocketInFlightFrames_ = 0;
        webSocketPartialBytes_ = 0;
        outFrames_.clear();
        webSocketMaxMessageBytes_ = server_.config().maxWebSocketMessageBytes;
        webSocketUnqueuedFits_ = false;
        webSocketTimeoutFresh_ = false;
        webSocketIdleSeconds_ = server_.config().keepAliveTimeoutSeconds;
        webSocketClosing_ = false;
        webSocketPaused_ = false;
        webSocketWaited_ = false;
        webSocketPendingMessage_.clear();
        webSocketPendingOpcode_ = WsOpcode::Text;
        webSocketHasPendingMessage_ = false;

        requestFresh_ = true;
        isRaw_ = false;
        rawConnection_.reset();
        rawPaused_ = false;
        rawEof_ = false;
        rawCloseAfterFlush_ = false;
        rawInWrite_ = false;

        isStreaming_ = false;
        streamConnection_.reset();
        streamWriteInFlight_ = false;
        streamWriteBuffer_.clear();
        bodyStream_.reset();
        webSocketPings_ = webSocketPinged_ = false;

        requestDeadline_ = std::chrono::steady_clock::now() +
                           std::chrono::seconds(server_.config().requestTimeoutSeconds);
        requestStarted_ = false;
        served_ = false;
        headerPhase_ = true;
        headerDeadline_ = std::chrono::steady_clock::now() +
                          std::chrono::seconds(server_.config().headerReadTimeoutSeconds);
        resetTimeout();
        readMore();
    }

    // A raw route claimed the request starting at `bytes` (its head is `head`): the connection is the handler's from here.
    void takeOver(const Server::RawRoute& route, std::string_view head, std::string_view bytes)
    {
        isRaw_ = true;
        requestStarted_ = false;
        headerPhase_ = false;
        webSocketIdleSeconds_ = route.options.idleTimeoutSeconds > 0 ? route.options.idleTimeoutSeconds
                                                                       : server_.config().keepAliveTimeoutSeconds;
#if defined(__linux__)
        if (route.options.unacknowledgedTimeoutSeconds > 0) {
            const unsigned milliseconds = unsigned(route.options.unacknowledgedTimeoutSeconds) * 1000;
            ::setsockopt(connection_->nativeHandle(), IPPROTO_TCP, TCP_USER_TIMEOUT, &milliseconds, sizeof milliseconds);
        }
#endif
        rawConnection_ = std::make_shared<RawConnection>();
        const uint64_t generation = connectionGeneration_;
        IoLoop* loop = &loop_;
        rawConnection_->bind(
            [this, generation](std::string_view data) {
                if (connectionGeneration_ != generation || closing_ || rawCloseAfterFlush_)
                    return false;
                writeData_.append(data.data(), data.size());
                if (!processing_) {
                    // A write the socket takes at once completes inside flush(); onDrained must not run inside the
                    // caller's own write() (see onWriteComplete).
                    rawInWrite_ = true;
                    flush();
                    rawInWrite_ = false;
                }
                return true;
            },
            [this, generation]() -> size_t {
                if (connectionGeneration_ != generation || closing_)
                    return 0;
                return writeData_.size() + (writeInFlight_ ? pendingWrite_.size() : 0);
            },
            [this, generation](bool pause) {
                if (connectionGeneration_ != generation || closing_)
                    return;
                rawPaused_ = pause;
                if (!pause && !reading_ && !processing_)
                    readMore();
            },
            [this, generation](bool now) {
                if (connectionGeneration_ != generation || closing_)
                    return;
                if (now || (!writeInFlight_ && writeData_.empty())) {
                    closeAndCleanup();
                    return;
                }
                rawCloseAfterFlush_ = true;
            },
            [loop](std::function<void()> task) { return loop->tryPost(std::move(task)); }, peerAddress_);
        resetTimeout();
        // Bytes of `bytes` live in the loop's buffer or readBuffer_: both are ours until this returns, and the handler
        // sees them before anything else can happen.
        processing_ = true;
        try {
            route.handler(head, rawConnection_);
            if (!closing_ && rawConnection_ && rawConnection_->dataCallback())
                rawConnection_->dataCallback()(bytes);
        } catch (...) {
            processing_ = false;
            closeAndCleanup();
            return;
        }
        processing_ = false;
        if (closing_)
            return;
        readBuffer_.clear();
        flush();
        readMore();
    }

    void onRawRead(const IoResult& result)
    {
        if (!result.ok) {
            closeAndCleanup();
            return;
        }
        resetTimeout();
        if (result.bytes == 0) {
            rawEof_ = true;
            if (rawConnection_ && rawConnection_->eofCallback()) {
                try {
                    rawConnection_->eofCallback()();
                } catch (...) {
                    closeAndCleanup();
                }
            } else {
                closeAndCleanup();
            }
            return;
        }
        processing_ = true;
        try {
            if (rawConnection_ && rawConnection_->dataCallback())
                rawConnection_->dataCallback()(
                    std::string_view(reinterpret_cast<const char*>(result.data), result.bytes));
        } catch (...) {
            processing_ = false;
            closeAndCleanup();
            return;
        }
        processing_ = false;
        if (closing_)
            return;
        flush();
        readMore();
    }

    bool attached() const { return connection_ != nullptr; }
    void shutdown() { closeAndCleanup(); }

    // Server::drain(): a connection that waits for a request closes now, or when its last answer is written; one with a
    // request at work closes after its answer (see sendResponse).
    void drain()
    {
        if (closing_ || !connection_ || isWebSocket_ || isRaw_ || isStreaming_)
            return;
        if (isH2_) {
            h2_->goAway();
            h2Flush();
            return;
        }
        bodyKeepAlive_ = false;
        if (requestStarted_ || bodyStream_ || afterFlush_ != AfterFlush::None)
            return;
        if (writeInFlight_ || !writeData_.empty() || hasLargeBody())
            afterFlush_ = AfterFlush::Close;
        else
            closeAndCleanup();
    }

    // From the loop's idle sweep (ServerConfig::idleTrimSeconds): a connection
    // that has carried nothing since the last sweep, with no request at work
    // and nothing half read or half written, gives back every buffer it holds
    // and what its last request left behind. A connection that is busy keeps
    // them, so its steady state still allocates nothing.
    void trimIfIdle()
    {
        if (isRaw_ || isStreaming_ || closing_ || !connection_)
            return;
        if (active_) {
            active_ = false;
            return;
        }
        if (trimmed_ || writeInFlight_ || !writeData_.empty() || !outFrames_.empty() ||
            !readBuffer_.empty() || webSocketHasPendingMessage_)
            return;
        if (!isWebSocket_ && (requestStarted_ || handlerPending_ || processing_ || bodyStream_ || hasLargeBody() ||
                              !pendingWrite_.empty() || afterFlush_ != AfterFlush::None || (isH2_ && !h2_->idle())))
            return;
        if (isH2_)
            h2_->trim(0);
        std::string().swap(writeData_);
        std::string().swap(pendingWrite_);
        std::string().swap(largeBody_);
        std::string().swap(webSocketPendingMessage_);
        std::string().swap(response_.body);
        std::string().swap(request_.head);
        std::string().swap(request_.decodedPath);
        readBuffer_ = Buffer(server_.buffers_);  // a pending read lands in the loop's buffer
        request_.body = Buffer(server_.buffers_);
        response_.headers.trimSpare(0);
        context_.trimSpare(0);
        decltype(routeParams_)().swap(routeParams_);
        outFrames_.release();
        trimmed_ = true;
    }

private:
    // What to do once every corked byte has been written.
    enum class AfterFlush : uint8_t
    {
        None,
        Close,    // the last response asked for (or forced) Connection: close
        Upgrade,  // the 101 is out: hand the connection to the WebSocket handler
        Stream    // the head of a streaming response is out: start pushing
    };

    // --- HTTP path ---

    // Where a read lands. The loop's own receive buffer serves whenever what
    // arrives will be consumed at once; bytes known to belong to something
    // still incomplete -- a request body, a WebSocket frame whose start is
    // already in readBuffer_ -- are read straight into place instead, so
    // they are never copied.
    enum class ReadTarget
    {
        LoopBuffer,
        Body,
        ReadBuffer
    };

    void readMore()
    {
        if (closing_ || !server_.running_) {
            closeAndCleanup();
            return;
        }
        if (reading_)
            return;

        if (isRaw_ && (rawPaused_ || rawEof_))
            return;
        reading_ = true;
        if (isRaw_ || isH2_) {
            connection_->asyncRead(nullptr, 0, [this](IoResult result) { onReadComplete(result, ReadTarget::LoopBuffer); });
            return;
        }
        if (isWebSocket_) {
            if (!readBuffer_.empty()) {
                const size_t want =
                    std::max(webSocketFrameBytesNeeded_, readBuffer_.size() + 4096);
                readBuffer_.reserve(want);
                connection_->asyncRead(readBuffer_.data() + readBuffer_.size(),
                                       readBuffer_.capacity() - readBuffer_.size(),
                                       [this](IoResult result) {
                                           onReadComplete(result, ReadTarget::ReadBuffer);
                                       });
                return;
            }
        } else if (!isStreaming_) {
            // As much as the body block has room for: it is leased whole.
            const size_t remaining = parser_.writableBodyBytes(request_);
            if (remaining) {
                connection_->asyncRead(
                    request_.body.data() + request_.body.size(), remaining,
                    [this](IoResult result) { onReadComplete(result, ReadTarget::Body); });
                return;
            }
        }
        const auto completed = [this](IoResult result) { onReadComplete(result, ReadTarget::LoopBuffer); };
        if (plain_)
            plain_->asyncRead(nullptr, 0, completed);
        else
            connection_->asyncRead(nullptr, 0, completed);
    }

    void onReadComplete(IoResult result, ReadTarget target)
    {
        reading_ = false;
        if (closing_)
            return;

        if (isRaw_) {
            onRawRead(result);
            return;
        }
        if (!result.ok || result.bytes == 0) {
            closeAndCleanup();
            return;
        }
        // A streaming response never expects input beyond the request that
        // opened it; anything arriving here (data or the peer closing) just
        // ends it -- there is no request to parse and nothing to reply to.
        if (isStreaming_) {
            closeAndCleanup();
            return;
        }
        if (bodyStream_ || handlerPending_) {
            // The next request, before this one's answer is complete: kept until then.
            readBuffer_.append(result.data, result.bytes);
            return;
        }
        try {
            if (isH2_) {
                resetTimeout();
                if (readBuffer_.empty()) {
                    h2Input(std::string_view(reinterpret_cast<const char*>(result.data), result.bytes));
                } else {
                    readBuffer_.append(result.data, result.bytes);
                    h2Input(readBuffer_.view());
                }
                return;
            }
            if (!isWebSocket_ && !requestStarted_) {
                // The first bytes of a request: it has requestTimeoutSeconds
                // from now, however long the connection sat idle before.
                requestStarted_ = true;
                requestDeadline_ = loop_.now() + std::chrono::seconds(
                                                     server_.config().requestTimeoutSeconds);
                if (served_) {
                    headerPhase_ = true;
                    headerDeadline_ = loop_.now() + std::chrono::seconds(
                                                        server_.config().headerReadTimeoutSeconds);
                }
            }
            resetTimeout();
            // Bytes that arrived in the loop's buffer: ours until this
            // callback returns.
            const unsigned char* arrived = result.data;
            if (isWebSocket_) {
                // The idle timeout is set as of now: what the handling of these frames and the write of the
                // answers would set again is the same, so those calls return at once (see resetTimeout).
                struct Fresh
                {
                    explicit Fresh(bool& flag) : flag_(flag) { flag_ = true; }
                    ~Fresh() { flag_ = false; }
                    bool& flag_;
                } fresh(webSocketTimeoutFresh_);
                if (target == ReadTarget::ReadBuffer) {
                    readBuffer_.setSize(readBuffer_.size() + result.bytes);
                    processWebSocketInput(readBuffer_.view());
                } else if (readBuffer_.empty()) {
                    processWebSocketInput(
                        std::string_view(reinterpret_cast<const char*>(arrived), result.bytes));
                } else {
                    readBuffer_.append(arrived, result.bytes);
                    processWebSocketInput(readBuffer_.view());
                }
            } else if (target == ReadTarget::Body) {
                parser_.commitBodyBytes(result.bytes, request_);
                processHttp(readBuffer_.view());
            } else if (readBuffer_.empty()) {
                // The common case: parse straight out of the read, with
                // nothing copied; only what the parser leaves over (a
                // partial or pipelined next request) is kept.
                processHttp(std::string_view(reinterpret_cast<const char*>(arrived), result.bytes));
            } else {
                readBuffer_.append(arrived, result.bytes);
                processHttp(readBuffer_.view());
            }
        } catch (...) {
            closeAndCleanup();
        }
    }

    // Works through `input` -- either readBuffer_'s own contents or a fresh
    // read -- answering every complete request in it whose handler answers
    // synchronously, then flushes. Stops early at a request whose response
    // is still to come (its `done` resumes via continueProcessing()), at an
    // upgrade or streaming response, at a response body too large to cork,
    // or when more output is corked than the socket has taken. On return
    // readBuffer_ holds exactly what was not consumed.
    void processHttp(std::string_view input)
    try {
        processing_ = true;
        size_t offset = 0;
        for (;;) {
            if (closing_) {
                processing_ = false;
                return;
            }
            if (offset == 0 && !served_ && requestFresh_ && server_.config().http2 && !input.empty() &&
                connection_->selectedProtocol() == "h2") {
                // ALPN chose h2: whatever the client sends is HTTP/2, and a bad preface its error to report.
                processing_ = false;
                startHttp2(input);
                return;
            }
            if (offset == 0 && !served_ && requestFresh_ && server_.config().http2 && !input.empty() &&
                input.front() == h2::kPreface.front()) {
                // A connection that starts with the HTTP/2 preface: prior knowledge on plain TCP, or h2 chosen in
                // ALPN. Only the first bytes of a connection are looked at.
                const size_t n = std::min(input.size(), h2::kPreface.size());
                if (input.substr(0, n) == h2::kPreface.substr(0, n)) {
                    processing_ = false;
                    if (n < h2::kPreface.size()) {
                        keepUnconsumed(input, 0);
                        readMore();
                    } else {
                        startHttp2(input);
                    }
                    return;
                }
            }
            if (requestFresh_ && !server_.rawRoutes_.empty()) {
                const std::string_view rest = input.substr(offset);
                const size_t end = rest.find("\r\n\r\n");
                if (end == std::string_view::npos && rest.size() <= server_.config().maxHeaderBytes) {
                    // The whole head first: a raw route decides on it, and takes the bytes as they came.
                    keepUnconsumed(input, offset);
                    processing_ = false;
                    flush();
                    if (!closing_)
                        readMore();
                    return;
                }
                if (end != std::string_view::npos) {
                    const std::string_view head = rest.substr(0, end + 4);
                    for (const auto& route : server_.rawRoutes_) {
                        if (route.match(head)) {
                            processing_ = false;
                            takeOver(route, head, rest);
                            return;
                        }
                    }
                }
                requestFresh_ = false;  // the parser has it now; at the next request a route may look again
            }
            size_t consumed = 0;
            std::string error;
            const ParseStatus status = parser_.parse(input.substr(offset), consumed, request_, error);
            if (status != ParseStatus::NeedMore || !parser_.inHead())
                headerPhase_ = false;

            offset += consumed;
            if (status == ParseStatus::Error) {
                // Whatever followed the malformed request goes unanswered.
                readBuffer_.clear();
                const int errorStatus = parser_.errorStatus();
                if (errorStatus == 503)
                    HTTP_LOG_WARN("request refused: buffer pool exhausted");
                else
                    HTTP_LOG_DEBUG("request rejected: %s", error.c_str());

                // The reason phrase only: the parser's own text stays in the log.
                sendErrorAndClose(errorStatus, reasonPhrase(errorStatus));
                processing_ = false;
                flush();
                return;
            }
            if (status == ParseStatus::NeedMore) {
                keepUnconsumed(input, offset);
                if (parser_.takeExpectContinue()) {
                    // RFC 9110 §10.1.1. Without this a libcurl client posting
                    // an image sits on the body for its full one-second
                    // timeout before every request; measured as exactly that
                    // on /api/alpr.
                    writeData_ += "HTTP/1.1 100 Continue\r\n\r\n";
                }
                processing_ = false;
                flush();
                if (!closing_)
                    readMore();

                return;
            }
            parser_.reset();
            requestFresh_ = true;
            if (offset < input.size())
                connection_->preferEdgeTriggered();  // the client pipelines (see TcpConnection)
            dispatchRequest();
            // A handler that answers later, an upgrade, a stream, a body
            // written uncorked, or a close: nothing further is parsed for now.
            if (!responseStarted_ || afterFlush_ != AfterFlush::None || stalled_ || bodyStream_ || closing_)
                break;

            if (writeData_.size() >= kFlushThresholdBytes) {
                if (writeInFlight_) {
                    // The socket has not taken the previous batch yet; parsing
                    // on would only pile up more. Resumed by onWriteComplete.
                    stalled_ = true;
                    break;
                }
                flush();
            }
        }
        keepUnconsumed(input, offset);
        // A block grown for a long head or a pipelined burst goes back to
        // the pool rather than staying leased to this connection.
        if (readBuffer_.empty() && readBuffer_.capacity() > server_.config().maxRetainedSessionBytes)
            readBuffer_ = Buffer(server_.buffers_);

        processing_ = false;
        flush();
        if ((bodyStream_ || (handlerPending_ && context_.disconnected_)) && !closing_ && readBuffer_.empty())
            readMore();  // to hear of a peer that goes away
    } catch (...) {
        processing_ = false;
        closeAndCleanup();
    }

    // Picks parsing up again once a response that had stopped it is corked.
    void continueProcessing()
    {
        if (closing_ || processing_ || stalled_ || bodyStream_ || afterFlush_ != AfterFlush::None)
            return;

        if (!readBuffer_.empty())
            processHttp(readBuffer_.view());
        else
            readMore();
    }

    void keepUnconsumed(std::string_view input, size_t consumed)
    {
        if (input.data() == reinterpret_cast<const char*>(readBuffer_.data())) {
            readBuffer_.consumeFront(consumed);
            return;
        }
        readBuffer_.clear();
        if (consumed < input.size())
            readBuffer_.append(input.data() + consumed, input.size() - consumed);
    }

    void dispatchRequest()
    {
        if (!server_.running_) {
            closeAndCleanup();
            return;
        }
        responseStarted_ = false;
        const uint64_t generation = ++requestGeneration_;
        resetResponse();
        context_.reset();

        if (!server_.config().allowedHosts.empty() &&
            !listedIgnoreCase(server_.config().allowedHosts,
                              hostWithoutPort(request_.headers.get("Host")))) {
            context_.status(421).text("Misdirected Request");
            sendResponse();
            return;
        }
        // One vector for every match, reused across requests: the context
        // swaps its previous storage back into it (see swapRouteParams).
        std::vector<std::pair<std::string, std::string>>& params = routeParams_;
        params.clear();
        if (request_.isUpgrade && request_.upgradeTo == "websocket") {
            const Server::WebSocketRoute* route =
                server_.webSocketRoutes_.match(HttpMethod::Get, request_.path, params);
            if (!route && server_.webSocketFallback_)
                route = &*server_.webSocketFallback_;
            if (route) {
                if (upgradeToWebSocket(*route, std::move(params)))
                    return;
                params.clear();  // not a WebSocket after all (the accept hook said 0): routed as a plain request
            }
        }

        if (request_.method == HttpMethod::Get) {
            const StreamHandler* handler = server_.streamRoutes_.match(HttpMethod::Get, request_.path, params);
            if (handler) {
                beginStream(*handler);
                return;
            }
        }

        const Handler* handler = server_.router_.match(request_.method, request_.path, params);
        if (!handler && server_.fallback_)
            handler = &server_.fallback_;
        if (handler) {
            context_.swapRouteParams(params);
            try {
                // `done` may outlive this request -- a handler that answers
                // from a worker keeps it -- and the Session it names may by
                // then serve another connection, or none: the generation
                // check makes a late call a no-op.
                (*handler)(context_, [this, generation]() {
                    try {
                        if (requestGeneration_ != generation)
                            return;

                        if (handlerPending_) {
                            handlerPending_ = false;
                            if (zombie_) {
                                retire();
                                return;
                            }
                        }
                        if (!responseStarted_ && !closing_)
                            sendResponse();
                    } catch (...) {
                        closeAndCleanup();
                    }
                });
                // A handler that has not answered holds on to the request
                // and the context until it calls `done`.
                handlerPending_ = !responseStarted_;
            } catch (...) {
                if (!responseStarted_)
                    sendErrorAndClose(503, "Service Unavailable");
            }
            return;
        }

        answerUnrouted(context_);
        sendResponse();
    }

    // A request no route took: a static file, the answer to a preflight, 405 with Allow, or 404. Fills the
    // response of `context`; the caller sends it.
    void answerUnrouted(HttpContext& context)
    {
        const HttpRequest& request = context.request();
        HttpResponse& response = context.response();
        // Explicit routes take priority; static files (e.g. an SPA mounted
        // at "/") are the fallback so a root-mounted static handler can't
        // shadow API routes registered elsewhere.
        for (auto& staticHandler : server_.staticHandlers_) {
            if (staticHandler.tryHandle(context))
                return;
        }

        // The path is known but this method is not: answer OPTIONS ourselves
        // (a browser preflight must not see a 405) and otherwise 405 + Allow.
        std::vector<HttpMethod> allowed = server_.router_.allowedMethods(request.path);
        if (!allowed.empty()) {
            std::string allow;
            for (HttpMethod m : allowed) {
                if (!allow.empty())
                    allow += ", ";

                allow += methodName(m);
            }
            allow += ", OPTIONS";

            if (request.method == HttpMethod::Options) {
                context.status(204);
                response.setHeader("Allow", allow);
                if (!server_.config().corsAllowOrigin.empty()) {
                    response.setHeader("Access-Control-Allow-Methods", allow);
                    std::string_view requested =
                        request.headers.get("Access-Control-Request-Headers");
                    std::string granted =
                        allowedHeaderNames(requested, server_.config().corsAllowedHeaders);
                    response.setHeader("Access-Control-Allow-Headers",
                                       granted.empty() ? "Content-Type" : std::move(granted));
                    response.setHeader("Access-Control-Max-Age", "86400");
                }
            } else {
                context.status(405).text("Method Not Allowed");
                response.setHeader("Allow", allow);
            }
        } else if (server_.notFound_) {
            context.status(404);
            server_.notFound_(context);
        } else {
            context.status(404).text("Not Found");
        }
    }

    // Corks the response to the current request. Called either from inside
    // processHttp() (a handler that answered before returning) -- then the
    // loop there carries on and flushes -- or later, from a handler's
    // `done`, in which case it flushes and resumes parsing itself.
    void sendResponse()
    {
        if (closing_ || responseStarted_)
            return;

        responseStarted_ = true;
        if (response_.stream) {
            if (response_.stream->failed())
                closeAndCleanup();
            else
                sendStreamedResponse();
            return;
        }
        const bool keepAlive = request_.keepAlive && server_.running_ && !server_.draining_;
        response_.status = wireStatus(response_.status);
        const bool statusAllowsBody =
            response_.status >= 200 && response_.status != 204 && response_.status != 304;
        const bool hasBody = request_.method != HttpMethod::Head && statusAllowsBody;

        serializeHead(response_, keepAlive, statusAllowsBody);
        if (hasBody && !response_.pooledBody.empty()) {
            if (response_.pooledBody.size() <= kMaxCoalescedBodyBytes) {
                writeData_ += response_.pooledBody.view();
                response_.pooledBody = Buffer();
            } else {
                // Written straight from the handler's block, which goes back
                // to the pool once it is on the wire.
                largePooledBody_ = std::move(response_.pooledBody);
                hasLargeBody_ = !largePooledBody_.empty();
                stalled_ = true;
            }
        } else if (hasBody && !response_.body.empty()) {
            if (response_.body.size() <= kMaxCoalescedBodyBytes) {
                writeData_ += response_.body;
            } else {
                // Written straight from the handler's own string, after the
                // corked bytes, rather than copied; parsing waits for it.
                largeBody_.swap(response_.body);
                hasLargeBody_ = true;
                stalled_ = true;
            }
        }
        if (!keepAlive)
            afterFlush_ = AfterFlush::Close;

        // The handler is finished with the request once it has answered;
        // the next one on the connection may be parsed right away.
        resetRequest();
        // Back to idle: the next request starts its own deadline.
        requestStarted_ = false;
        served_ = true;
        requestDeadline_ =
            loop_.now() + std::chrono::seconds(server_.config().requestTimeoutSeconds);
        if (processing_)
            return;

        flush();
        continueProcessing();
    }

    // sendResponse() for a body the handler writes piece by piece (HttpResponse::stream).
    void sendStreamedResponse()
    {
        bool keepAlive = request_.keepAlive && server_.running_ && !server_.draining_;
        response_.status = wireStatus(response_.status);
        const bool hasBody = request_.method != HttpMethod::Head && response_.status >= 200 && response_.status != 204 &&
                             response_.status != 304;
        const std::shared_ptr<ResponseStream> stream = std::move(response_.stream);
        bodyChunked_ = false;
        if (hasBody && response_.headers.get("Content-Length").empty()) {
            if (persistentByDefault()) {
                bodyChunked_ = true;
                response_.setHeader("Transfer-Encoding", "chunked");
            } else {
                keepAlive = false;  // HTTP/1.0: the end of the connection is the end of the body
            }
        }
        serializeHead(response_, keepAlive, false);
        resetRequest();
        requestStarted_ = false;
        served_ = true;
        requestDeadline_ = loop_.now() + std::chrono::seconds(server_.config().requestTimeoutSeconds);
        if (hasBody) {
            bodyStream_ = stream;
            bodyKeepAlive_ = keepAlive;
            bodyWaited_ = false;
            bodyIdleSeconds_ = server_.config().keepAliveTimeoutSeconds;
            const uint64_t generation = connectionGeneration_;
            const ResponseStream* const self = stream.get();
            stream->bind([this, generation, self](ResponseStream::Control what, std::string_view data, int number) {
                return connectionGeneration_ == generation && bodyStream_.get() == self && !closing_
                           ? bodyControl(what, data, number)
                           : size_t(0);
            });
        } else if (!keepAlive) {
            afterFlush_ = AfterFlush::Close;
        }
        if (processing_)
            return;

        flush();
        if (bodyStream_ && !closing_ && readBuffer_.empty())
            readMore();  // to hear of a peer that goes away
        else
            continueProcessing();
    }

    size_t bodyControl(ResponseStream::Control what, std::string_view data, int number)
    {
        using Control = ResponseStream::Control;
        switch (what) {
            case Control::Write:
                if (data.empty())
                    return 1;
                if (bodyChunked_) {
                    char size[20];
                    writeData_.append(size, size_t(std::snprintf(size, sizeof size, "%zx\r\n", data.size())));
                    writeData_.append(data);
                    writeData_ += "\r\n";
                } else {
                    writeData_.append(data);
                }
                if (!processing_)
                    flush();
                return closing_ ? 0 : 1;
            case Control::Buffered: {
                const size_t waiting = writeInFlight_ ? writeData_.size() + pendingWrite_.size() : 0;
                bodyWaited_ = bodyWaited_ || waiting != 0;
                return waiting;
            }
            case Control::End:
                if (bodyChunked_)
                    writeData_ += "0\r\n\r\n";
                releaseBody();
                if (!bodyKeepAlive_)
                    afterFlush_ = AfterFlush::Close;
                if (!processing_) {
                    if (!bodyKeepAlive_ && !writeInFlight_ && writeData_.empty()) {
                        closeAndCleanup();
                        return 1;
                    }
                    flush();
                    continueProcessing();
                }
                return 1;
            case Control::Abort:
                releaseBody();
                closeAndCleanup();
                return 1;
            case Control::IdleTimeout:
                bodyIdleSeconds_ = number;
                resetTimeout();
                return 1;
        }
        return 0;
    }

    // The answer has ended: its writer is let go from a task, as it may be on the stack.
    void releaseBody()
    {
        const std::shared_ptr<ResponseStream> body = std::move(bodyStream_);
        bodyStream_.reset();
        if (!body)
            return;
        const auto release = [body] { body->releaseCallbacks(); };
        if (!loop_.tryPost(release)) {
            try {
                loop_.postControl(release);
            } catch (...) {
                release();
            }
        }
    }

    // Hands everything corked to the socket, unless a write is still in
    // flight -- then it goes with the next flush, from onWriteComplete().
    void flush()
    {
        if (writeInFlight_ || closing_)
            return;

        if (writeData_.empty()) {
            if (!outFrames_.empty()) {
                writeOutFrames();
                return;
            }
            if (hasLargeBody())
                writeLargeBody();

            return;
        }
        if (hasLargeBody() && largeBodyOffset_ == 0 &&
            t_inlineCompletions < kMaxInlineCompletions) {
            // The head (and whatever is corked before it) and the body go to
            // the socket in one call; only what it does not take is queued.
            const std::string_view body = largeBody();
            const size_t sent = connection_->tryWrite(
                reinterpret_cast<const unsigned char*>(writeData_.data()), writeData_.size(),
                reinterpret_cast<const unsigned char*>(body.data()), body.size());
            if (sent >= writeData_.size()) {
                largeBodyOffset_ = sent - writeData_.size();
                writeData_.clear();
                if (largeBodyOffset_ < body.size()) {
                    writeLargeBody();
                    return;
                }
                finishLargeBody();
                struct Nesting
                {
                    Nesting() { ++t_inlineCompletions; }
                    ~Nesting() { --t_inlineCompletions; }
                } nesting;
                onWriteComplete(IoResult{sent, true, 0});
                return;
            }
            writeData_.erase(0, sent);
        } else if (!hasLargeBody() && t_inlineCompletions < kMaxInlineCompletions) {
            // The usual case: the socket takes all that is corked at once. No buffer changes hands and no
            // callback is made for it. (Over TLS nothing is taken here, and the write below does the work.)
            const size_t sent = plain_ ? plain_->tryWrite(reinterpret_cast<const unsigned char*>(writeData_.data()),
                                                          writeData_.size(), nullptr, 0)
                                       : 0;
            if (sent == writeData_.size()) {
                writeData_.clear();
                webSocketCorkedFrames_ = 0;
                webSocketPartialBytes_ = 0;
                struct Nesting
                {
                    Nesting() { ++t_inlineCompletions; }
                    ~Nesting() { --t_inlineCompletions; }
                } nesting;
                onWriteComplete(IoResult{sent, true, 0});
                return;
            }
            writeData_.erase(0, sent);
        }
        writeInFlight_ = true;
        webSocketInFlightFrames_ = webSocketCorkedFrames_;
        webSocketCorkedFrames_ = 0;
        // The two buffers trade places, so each keeps the capacity it grew.
        pendingWrite_.swap(writeData_);
        writeData_.clear();
        webSocketPartialBytes_ = 0;
        connection_->asyncWrite(reinterpret_cast<const unsigned char*>(pendingWrite_.data()),
                                pendingWrite_.size(),
                                [this](IoResult result) { onWriteComplete(result); });
    }

    // Gives the queued pooled frames to the socket in order, header and payload
    // in place. What the socket takes at once is dropped from the queue; for
    // the rest one asynchronous write at a time is started, and the frame
    // stays at the front (its block alive) until that write completes.
    void writeOutFrames()
    {
        while (!outFrames_.empty()) {
            internal::OutFrame& f = outFrames_.front();
            const size_t headerLeft = f.sent < f.headerSize ? f.headerSize - f.sent : 0;
            const size_t bodyDone = f.sent > f.headerSize ? f.sent - f.headerSize : 0;
            const unsigned char* header = reinterpret_cast<const unsigned char*>(f.header) + (f.headerSize - headerLeft);
            const unsigned char* body = f.payload.data() + bodyDone;
            const size_t bodyLeft = f.payload.size() - bodyDone;
            const size_t sent = connection_->tryWrite(header, headerLeft, body, bodyLeft);
            outFrames_.advance(sent);
            if (sent >= headerLeft + bodyLeft) {
                outFrames_.pop();
                continue;
            }
            // The socket is full: write what is left asynchronously.
            writeInFlight_ = true;
            const size_t headerNow = sent < headerLeft ? headerLeft - sent : 0;
            if (headerNow > 0) {
                pendingWrite_.assign(reinterpret_cast<const char*>(header) + sent, headerNow);
                connection_->asyncWrite(reinterpret_cast<const unsigned char*>(pendingWrite_.data()), headerNow,
                                        [this, headerNow](IoResult result) {
                                            if (!closing_ && result.ok)
                                                outFrames_.advance(headerNow);
                                            onWriteComplete(result);
                                        });
            } else {
                const size_t done = sent > headerLeft ? sent - headerLeft : 0;
                const size_t left = bodyLeft - done;
                connection_->asyncWrite(body + done, left, [this, left](IoResult result) {
                    if (!closing_ && result.ok) {
                        outFrames_.advance(left);
                        outFrames_.pop();
                    }
                    onWriteComplete(result);
                });
            }
            return;
        }
        // Everything is on the socket.
        resetTimeout();
        if (isWebSocket_ && webSocketClosing_ && writeData_.empty() && !writeInFlight_)
            closeAndCleanup();
    }

    bool hasLargeBody() const { return hasLargeBody_; }

    std::string_view largeBody() const
    {
        return largePooledBody_.empty() ? std::string_view(largeBody_) : largePooledBody_.view();
    }

    void finishLargeBody()
    {
        largeBody_.clear();
        if (largePooledBody_.capacity())
            largePooledBody_ = Buffer();

        largeBodyOffset_ = 0;
        hasLargeBody_ = false;
    }

    void writeLargeBody()
    {
        writeInFlight_ = true;
        const std::string_view body = largeBody();
        connection_->asyncWrite(
            reinterpret_cast<const unsigned char*>(body.data()) + largeBodyOffset_,
            body.size() - largeBodyOffset_, [this](IoResult result) {
                finishLargeBody();
                onWriteComplete(result);
            });
    }

    void onWriteComplete(IoResult result)
    {
        writeInFlight_ = false;
        if (closing_)
            return;

        if (!result.ok) {
            closeAndCleanup();
            return;
        }
        if (!webSocketPinged_)
            resetTimeout();
        webSocketInFlightFrames_ = 0;
        if (isH2_) {
            h2Writable();
            return;
        }
        if (!writeData_.empty() || !outFrames_.empty()) {
            flush();
            return;
        }
        if (isRaw_) {
            if (rawCloseAfterFlush_) {
                closeAndCleanup();
                return;
            }
            if (rawInWrite_ || processing_) {
                // Inside the handler's own write() or data callback: it hears once that call has returned.
                if (!rawDrainPosted_) {
                    const uint64_t generation = connectionGeneration_;
                    rawDrainPosted_ = loop_.tryPost([this, generation] {
                        rawDrainPosted_ = false;
                        if (connectionGeneration_ == generation && !closing_ && isRaw_ && !writeInFlight_ &&
                            writeData_.empty() && rawConnection_ && rawConnection_->drainedCallback())
                            rawConnection_->drainedCallback()();
                    });
                }
                return;
            }
            if (rawConnection_ && rawConnection_->drainedCallback())
                rawConnection_->drainedCallback()();
            return;
        }
        if (isWebSocket_) {
            // Our Close frame is on the wire (the peer's, if it sent one
            // first, has been read): the handshake is done.
            if (webSocketClosing_)
                closeAndCleanup();
            else if (webSocketWaited_)
                webSocketDrained();

            return;
        }
        if (hasLargeBody()) {
            writeLargeBody();
            return;
        }
        if (bodyStream_) {
            if (bodyWaited_) {
                bodyWaited_ = false;
                const std::shared_ptr<ResponseStream> body = bodyStream_;
                loop_.tryPost([body] {
                    if (body->drainedCallback())
                        body->drainedCallback()();
                });
            }
            return;
        }
        // Everything corked so far is on the wire.
        switch (afterFlush_) {
            case AfterFlush::None: break;
            case AfterFlush::Close: closeAndCleanup(); return;
            case AfterFlush::Upgrade: afterFlush_ = AfterFlush::None; completeUpgrade(); return;
            case AfterFlush::Stream:
                afterFlush_ = AfterFlush::None;
                isStreaming_ = true;
                readMore();
                return;
        }
        if (stalled_) {
            stalled_ = false;
            continueProcessing();
        }
    }

    void sendErrorAndClose(int status, std::string_view message)
    {
        if (closing_ || responseStarted_) {
            closeAndCleanup();
            return;
        }
        responseStarted_ = true;
        resetResponse();
        response_.status = status;
        response_.setHeader("Content-Type", "text/plain; charset=utf-8");
        response_.setHeader("Connection", "close");
        if (status == 503)
            response_.setHeader("Retry-After", "1");

        response_.body.assign(message.data(), message.size());
        request_.keepAlive = false;
        serializeHead(response_, false, true);
        writeData_ += response_.body;
        afterFlush_ = AfterFlush::Close;
        if (!processing_)
            flush();
    }

    // --- WebSocket path ---

    /// False when the route's accept hook passed the request on (status 0): nothing was sent.
    bool upgradeToWebSocket(const Server::WebSocketRoute& route,
                            std::vector<std::pair<std::string, std::string>> params)
    {
        std::string_view key = request_.headers.get("Sec-WebSocket-Key");
        const auto decodedKey = base64Decode(key);
        if (request_.method != HttpMethod::Get || request_.versionMinor != 1 ||
            !request_.body.empty() || request_.headers.get("Sec-WebSocket-Version") != "13" ||
            decodedKey.size() != 16 ||
            base64Encode(reinterpret_cast<const uint8_t*>(decodedKey.data()), decodedKey.size()) !=
                key) {
            context_.status(400).text("Bad Request: invalid WebSocket handshake");
            sendResponse();
            return true;
        }
        const std::string_view origin = request_.headers.get("Origin");
        if (!server_.config().allowedOrigins.empty() && !origin.empty() &&
            !listedIgnoreCase(server_.config().allowedOrigins, origin)) {
            context_.status(403).text("Forbidden: origin not allowed");
            sendResponse();
            return true;
        }
        if (server_.config().allowedOrigins.empty() && server_.config().webSocketSameOrigin && !origin.empty()) {
            const size_t scheme = origin.find("://");
            const std::string_view originHost =
                hostWithoutPort(scheme == std::string_view::npos ? origin : origin.substr(scheme + 3));
            if (!equalsIgnoreCase(originHost, hostWithoutPort(request_.headers.get("Host")))) {
                context_.status(403).text("Forbidden: cross-site WebSocket");
                sendResponse();
                return true;
            }
        }
        // Sub-protocol: the first of the client's offers the route lists.
        std::string chosen;
        if (!route.options.subprotocols.empty()) {
            std::string_view offers = request_.headers.get("Sec-WebSocket-Protocol");
            while (!offers.empty() && chosen.empty()) {
                const size_t comma = offers.find(',');
                std::string_view token = offers.substr(0, comma);
                while (!token.empty() && (token.front() == ' ' || token.front() == '\t'))
                    token.remove_prefix(1);
                while (!token.empty() && (token.back() == ' ' || token.back() == '\t'))
                    token.remove_suffix(1);
                for (const std::string& listed : route.options.subprotocols)
                    if (chosen.empty() && listed == token)
                        chosen = listed;
                offers = comma == std::string_view::npos ? std::string_view() : offers.substr(comma + 1);
            }
            if (chosen.empty()) {
                context_.status(400).text("Bad Request: unsupported WebSocket sub-protocol");
                sendResponse();
                return true;
            }
        }
        std::shared_ptr<void> userData;
        if (route.options.accept) {
            WebSocketAccept decision;
            try {
                decision = route.options.accept(
                    WebSocketHandshakeRequest{request_, context_.remoteAddress(), params});
            } catch (...) {
                decision.status = 500;
            }
            if (decision.status == 0)
                return false;
            if (decision.status != 101) {
                context_.status(decision.status).text(reasonPhrase(decision.status));
                sendResponse();
                return true;
            }
            userData = std::move(decision.userData);
            // RFC 6455: the server may only pick a protocol the client offered.
            if (!decision.subprotocol.empty() &&
                offersToken(request_.headers.get("Sec-WebSocket-Protocol"), decision.subprotocol))
                chosen = decision.subprotocol;
        }
        webSocketMaxMessageBytes_ = route.options.maxMessageBytes
                                        ? std::min<size_t>(route.options.maxMessageBytes, 16u * 1024 * 1024)
                                        : server_.config().maxWebSocketMessageBytes;
        webSocketUnqueuedFits_ = server_.config().maxWebSocketQueuedFrames >= 1 &&
                                 server_.config().maxWebSocketQueuedBytes >= webSocketMaxMessageBytes_ + 10;
        webSocketIdleSeconds_ = route.options.idleTimeoutSeconds > 0
                                    ? route.options.idleTimeoutSeconds
                                    : server_.config().keepAliveTimeoutSeconds;
        webSocketPings_ = route.options.sendPings;
        std::string accept = computeWebSocketAccept(key);

        writeData_ += "HTTP/1.1 101 Switching Protocols\r\n";
        writeData_ += "Upgrade: websocket\r\n";
        writeData_ += "Connection: Upgrade\r\n";
        writeData_ += "Sec-WebSocket-Accept: ";
        writeData_ += accept;
        if (!chosen.empty()) {
            writeData_ += "\r\nSec-WebSocket-Protocol: ";
            writeData_ += chosen;
        }
        writeData_ += "\r\n\r\n";

        webSocketConnection_ = std::make_shared<WebSocketConnection>();
        webSocketConnection_->setRouteParams(std::move(params));
        webSocketConnection_->setRemoteAddress(context_.remoteAddress());
        webSocketConnection_->setHandshake(std::move(chosen), std::move(userData));
        // The handle a handler keeps may outlive this connection; a call
        // through it after that -- or after this Session moved on to another
        // connection -- must do nothing.
        const uint64_t generation = connectionGeneration_;
        webSocketConnection_->bindSendFunction([this, generation](std::string_view data, bool binary) {
            if (connectionGeneration_ == generation && !closing_)
                sendWebSocketFrame(data, binary);
        });
        webSocketConnection_->bindSendBufferFunction([this, generation](Buffer&& frame, bool binary) {
            if (connectionGeneration_ == generation && !closing_)
                sendWebSocketBuffer(std::move(frame), binary);
        });
        webSocketConnection_->bindCloseFunction([this, generation](uint16_t code, std::string_view reason) {
            if (connectionGeneration_ == generation && !closing_)
                closeWebSocketConnection(code, reason);
        });
        webSocketConnection_->bindControlFunction([this, generation](WebSocketConnection::Control what, std::string_view payload) {
            return connectionGeneration_ == generation && !closing_ ? webSocketControl(what, payload) : size_t(0);
        });
        // Called from any thread, so it reads nothing of the Session: the
        // connection drops it (under its own lock) when it closes, and the
        // loop outlives every connection.
        IoLoop* loop = &loop_;
        webSocketConnection_->bindPostFunction(
            [loop](std::function<void()> task) { return loop->tryPost(std::move(task)); });

        upgradeHandler_ = &route.handler;
        afterFlush_ = AfterFlush::Upgrade;
        if (!processing_)
            flush();
        return true;
    }

    // The 101 (and any responses corked before it) is on the wire.
    void completeUpgrade()
    {
        isWebSocket_ = true;
        const WebSocketHandler* handler = upgradeHandler_;
        upgradeHandler_ = nullptr;
        try {
            (*handler)(webSocketConnection_);
        } catch (...) {
            closeAndCleanup();
            return;
        }
        if (closing_)
            return;

        resetTimeout();
        // Frames the client sent on the heels of its handshake are already
        // waiting in readBuffer_.
        if (!readBuffer_.empty())
            processWebSocketInput(readBuffer_.view());
        else
            readMore();
    }

    // --- streaming (server-push) path ---

    // The handler runs synchronously, right here: it configures the
    // response on `context_` and keeps `streamConnection_` for later
    // writes, exactly like a WebSocket route's handler keeps its
    // connection. Nothing is sent to the client until this call returns,
    // and nothing the handler pushes goes out before the head has.
    void beginStream(const StreamHandler& handler)
    {
        context_.swapRouteParams(routeParams_);
        streamConnection_ = std::make_shared<StreamingConnection>();
        const uint64_t generation = connectionGeneration_;
        streamConnection_->bindWriteFunction([this, generation](const void* data, size_t length) {
            return connectionGeneration_ == generation && !closing_ ? writeStreamChunk(data, length)
                                                                     : false;
        });
        streamConnection_->bindWriteStringFunction([this, generation](std::string& data) {
            return connectionGeneration_ == generation && !closing_ ? writeStreamString(data)
                                                                    : false;
        });
        streamConnection_->bindCloseFunction([this, generation]() {
            if (connectionGeneration_ == generation && !closing_)
                closeAndCleanup();
        });
        // As for a WebSocket: callable from any thread, so it reads nothing
        // of the Session.
        IoLoop* loop = &loop_;
        streamConnection_->bindPostFunction(
            [loop](std::function<void()> task) { return loop->tryPost(std::move(task)); });

        try {
            handler(context_, streamConnection_);
        } catch (...) {
            closeAndCleanup();
            return;
        }
        if (closing_)
            return;

        // No Content-Length and never chunked: the body is simply
        // everything written until the connection closes (RFC 7230
        // §3.3.3 #7), which is what a multipart/x-mixed-replace viewer
        // expects. Never kept alive for a further request on the same
        // connection -- there is no defined end to hand back to the
        // ordinary request/response loop.
        response_.setHeader("Connection", "close");
        serializeHead(response_, false, false);
        afterFlush_ = AfterFlush::Stream;
        if (!processing_)
            flush();
    }

    // A previous write still in flight loses the new frame rather than
    // queuing it, matching /ws/alpr's own "a live frame that waits is
    // worse than one that never ran": a stale frame behind a slow
    // reader is not worth delivering once a fresher one exists.
    bool writeStreamChunk(const void* data, size_t length)
    {
        if (closing_ || !isStreaming_ || streamWriteInFlight_)
            return false;

        streamWriteBuffer_.assign(reinterpret_cast<const char*>(data), length);
        startStreamWrite();
        return true;
    }

    // The chunk changes places with the buffer of the previous one, which
    // the caller gets back empty to fill again.
    bool writeStreamString(std::string& data)
    {
        if (closing_ || !isStreaming_ || streamWriteInFlight_)
            return false;

        streamWriteBuffer_.swap(data);
        data.clear();
        startStreamWrite();
        return true;
    }

    void startStreamWrite()
    {
        streamWriteInFlight_ = true;
        connection_->asyncWrite(reinterpret_cast<const unsigned char*>(streamWriteBuffer_.data()),
                                streamWriteBuffer_.size(), [this](IoResult r) {
                                    streamWriteInFlight_ = false;
                                    if (!r.ok) {
                                        closeAndCleanup();
                                        return;
                                    }
                                    resetTimeout();
                                });
    }

    // Works through every complete frame in `input` -- either readBuffer_'s
    // own contents or a fresh read -- unmasking each in place and handing
    // its payload to the handler as a view into that buffer (valid for the
    // duration of the call). Frames the handler sends meanwhile are corked
    // and go out in one write at the end. On return readBuffer_ holds
    // exactly the bytes of a frame still incomplete.
    void processWebSocketInput(std::string_view input)
    {
        processing_ = true;
        size_t offset = 0;
        bool readOn = true;
        // readBuffer_ is the Session's own and the loop's receive buffer is
        // ours until this returns; unmasking rewrites either in place.
        char* base = const_cast<char*>(input.data());
        for (;;) {
            if (closing_) {
                processing_ = false;
                return;
            }
            if (webSocketPaused_) {
                readOn = false;
                break;
            }
            const std::string_view rest = input.substr(offset);
            WsFrameHeader hdr;
            try {
                if (!tryParseFrameHeader(rest, hdr))
                    break;
            } catch (const std::invalid_argument&) {
                closeWebSocketConnection();
                readOn = false;
                break;
            }
            if (!hdr.masked || hdr.payloadLen > webSocketMaxMessageBytes_) {
                closeWebSocketConnection(hdr.masked ? 1009 : 1002);
                readOn = false;
                break;
            }
            const size_t payloadLen = static_cast<size_t>(hdr.payloadLen);
            const size_t totalNeeded = hdr.headerSize + payloadLen;
            if (rest.size() < totalNeeded) {
                // The rest of this frame is read straight into readBuffer_
                // behind what is here (see readMore).
                webSocketFrameBytesNeeded_ = totalNeeded;
                break;
            }

            char* payloadData = base + offset + hdr.headerSize;
            applyMask(payloadData, payloadLen, hdr.maskKey);
            offset += totalNeeded;
            if (!handleWebSocketFrame(hdr, std::string_view(payloadData, payloadLen))) {
                readOn = false;
                break;
            }
        }
        if (!closing_) {
            keepUnconsumed(input, offset);
            // (Without a block, no frame was ever kept in part, and there is nothing to reset.)
            if (readBuffer_.empty() && readBuffer_.capacity()) {
                webSocketFrameBytesNeeded_ = 0;
                // A block grown for one big frame goes back to the pool
                // rather than staying leased to this connection.
                if (readBuffer_.capacity() > server_.config().maxRetainedSessionBytes)
                    readBuffer_ = Buffer(server_.buffers_);
            }
            resetTimeout();
        }
        processing_ = false;
        flush();
        if (!closing_ && readOn && !webSocketClosing_)
            readMore();
    }

    // One unmasked frame. Returns false once no further frame should be
    // taken from the input: the connection is closing, or in the closing
    // handshake.
    bool handleWebSocketFrame(const WsFrameHeader& hdr, std::string_view payload)
    {
        switch (hdr.opcode) {
            case WsOpcode::Text:
            case WsOpcode::Binary:
                if (webSocketHasPendingMessage_) {
                    closeWebSocketConnection();
                    return false;
                }
                if (hdr.opcode == WsOpcode::Text && hdr.fin && !isValidUtf8(payload)) {
                    closeAndCleanup();
                    return false;
                }
                if (!hdr.fin) {
                    webSocketHasPendingMessage_ = true;
                    webSocketPendingOpcode_ = hdr.opcode;
                    webSocketPendingMessage_.assign(payload.data(), payload.size());
                } else if (webSocketConnection_->messageCallback()) {
                    webSocketConnection_->messageCallback()(payload, hdr.opcode == WsOpcode::Binary);
                }
                break;
            case WsOpcode::Continuation:
                if (!webSocketHasPendingMessage_) {
                    closeWebSocketConnection();
                    return false;
                }
                if (payload.size() > webSocketMaxMessageBytes_ - webSocketPendingMessage_.size()) {
                    closeWebSocketConnection(1009);
                    return false;
                }
                webSocketPendingMessage_.append(payload.data(), payload.size());
                if (hdr.fin) {
                    webSocketHasPendingMessage_ = false;
                    if (webSocketPendingOpcode_ == WsOpcode::Text &&
                        !isValidUtf8(webSocketPendingMessage_)) {
                        closeAndCleanup();
                        return false;
                    }
                    if (webSocketConnection_->messageCallback()) {
                        webSocketConnection_->messageCallback()(
                            webSocketPendingMessage_, webSocketPendingOpcode_ == WsOpcode::Binary);
                    }
                    webSocketPendingMessage_.clear();
                }
                break;
            case WsOpcode::Ping:
            case WsOpcode::Pong:
                if (hdr.opcode == WsOpcode::Ping)
                    sendWebSocketFrameRaw(payload, WsOpcode::Pong);
                if (webSocketConnection_ && webSocketConnection_->controlCallback())
                    webSocketConnection_->controlCallback()(payload, hdr.opcode == WsOpcode::Pong);
                break;
            case WsOpcode::Close:
                if (payload.size() == 1 ||
                    (payload.size() >= 2 && !isValidUtf8(payload.substr(2)))) {
                    closeAndCleanup();
                    return false;
                }
                if (payload.size() >= 2) {
                    const unsigned code = static_cast<unsigned char>(payload[0]) * 256u +
                                          static_cast<unsigned char>(payload[1]);
                    if (code < 1000 || code >= 5000 || code == 1004 || code == 1005 ||
                        code == 1006 || code == 1015 || (code >= 1016 && code < 3000)) {
                        closeAndCleanup();
                        return false;
                    }
                }
                if (webSocketConnection_ && !webSocketClosing_) {
                    if (payload.size() >= 2)
                        webSocketConnection_->setClose(
                            uint16_t(static_cast<unsigned char>(payload[0]) * 256u + static_cast<unsigned char>(payload[1])),
                            payload.substr(2));
                    else
                        webSocketConnection_->setClose(1005, {});
                }
                if (webSocketClosing_) {
                    closeAndCleanup();
                } else {
                    webSocketClosing_ = true;
                    sendWebSocketFrameRaw(payload, WsOpcode::Close);
                }
                return false;
            default: closeWebSocketConnection(); return false;
        }
        return !closing_;
    }

    void sendWebSocketFrame(std::string_view data, bool binary)
    {
        if (webSocketClosing_)
            return;

        if (!binary && server_.config().validateOutgoingWebSocketText && !isValidUtf8(data)) {
            closeAndCleanup();
            return;
        }
        sendWebSocketFrameRaw(data, binary ? WsOpcode::Binary : WsOpcode::Text);
    }

    size_t queuedWebSocketBytes() const
    {
        return writeData_.size() + (writeInFlight_ ? pendingWrite_.size() : 0) + outFrames_.pendingBytes();
    }

    // WebSocketConnection's pauseReading(), ping() and the others of its kind.
    size_t webSocketControl(WebSocketConnection::Control what, std::string_view payload)
    {
        using Control = WebSocketConnection::Control;
        switch (what) {
            case Control::Pause: webSocketPaused_ = true; return 1;
            case Control::Resume:
                if (webSocketPaused_) {
                    webSocketPaused_ = false;
                    resetTimeout();
                    // From the loop: the messages kept meanwhile must not run the handler inside its own call.
                    const uint64_t generation = connectionGeneration_;
                    loop_.post([this, generation] {
                        if (connectionGeneration_ != generation || closing_ || webSocketPaused_ || webSocketClosing_ ||
                            reading_ || processing_)
                            return;
                        if (!readBuffer_.empty())
                            processWebSocketInput(readBuffer_.view());
                        else
                            readMore();
                    });
                }
                return 1;
            case Control::Ping:
            case Control::Pong:
                if (webSocketClosing_)
                    return 0;
                sendWebSocketFrameRaw(payload.substr(0, 125), what == Control::Ping ? WsOpcode::Ping : WsOpcode::Pong);
                return closing_ ? 0 : 1;
            case Control::Terminate:
                if (webSocketConnection_)
                    webSocketConnection_->setClose(1006, {});
                closeAndCleanup();
                return 1;
            case Control::Buffered: break;
        }
        // (Frames corked while messages are handled wait for nothing but the end of that.)
        const size_t waiting = writeInFlight_ || webSocketPartialBytes_ || !outFrames_.empty() ? queuedWebSocketBytes() : 0;
        webSocketWaited_ = webSocketWaited_ || waiting != 0;
        return waiting;
    }

    // All that waited for the peer is written: the handler hears of it from the loop.
    void webSocketDrained()
    {
        webSocketWaited_ = false;
        const uint64_t generation = connectionGeneration_;
        loop_.post([this, generation] {
            if (connectionGeneration_ == generation && !closing_ && webSocketConnection_ && webSocketConnection_->drainedCallback())
                webSocketConnection_->drainedCallback()();
        });
    }

    // Whether a frame of `payloadSize` bytes would pass the connection's queue
    // limits (frames and bytes, over every queue).
    bool overQueueLimit(size_t payloadSize) const
    {
        const size_t queuedBytes = queuedWebSocketBytes();
        return webSocketCorkedFrames_ + webSocketInFlightFrames_ + outFrames_.size() >=
                   server_.config().maxWebSocketQueuedFrames ||
               payloadSize + 10 > server_.config().maxWebSocketQueuedBytes - queuedBytes;
    }

    // send(Buffer&&): small frames are copied like any other; a big one waits
    // in its own block and is written in place.
    void sendWebSocketBuffer(Buffer&& frame, bool binary)
    {
        if (webSocketClosing_)
            return;

        const std::string_view payload = frame.view();
        if (!binary && server_.config().validateOutgoingWebSocketText && !isValidUtf8(payload)) {
            closeAndCleanup();
            return;
        }
        if (payload.size() < kDirectFrameBytes) {
            sendWebSocketFrameRaw(payload, binary ? WsOpcode::Binary : WsOpcode::Text);
            return;
        }
        if (payload.size() > webSocketMaxMessageBytes_ || overQueueLimit(payload.size())) {
            closeAndCleanup();
            return;
        }
        internal::OutFrame out;
        out.headerSize = static_cast<uint8_t>(
            encodeFrameHeader(binary ? WsOpcode::Binary : WsOpcode::Text, payload.size(), true, out.header));
        out.payload = std::move(frame);
        if (outFrames_.empty() && !writeInFlight_ && writeData_.empty()) {
            const size_t sent = connection_->tryWrite(reinterpret_cast<const unsigned char*>(out.header),
                                                      out.headerSize, out.payload.data(), out.payload.size());
            if (sent >= out.total()) {
                resetTimeout();
                return;
            }
            out.sent = sent;
        }
        if (!outFrames_.makeRoom(server_.config().maxWebSocketQueuedFrames)) {
            closeAndCleanup();
            return;
        }
        outFrames_.push(std::move(out));
        if (!processing_)
            flush();
    }

    // Corks the frame; it goes out with the next flush -- at once, unless
    // frames are being handled (then together with whatever those send) or
    // a write is already in flight (then right behind it).
    void sendWebSocketFrameRaw(std::string_view payload, WsOpcode opcode)
    {
        if (closing_)
            return;

        if (payload.size() > webSocketMaxMessageBytes_) {
            closeAndCleanup();
            return;
        }
        const auto overLimit = [this, &payload] { return overQueueLimit(payload.size()); };
        // With nothing queued, the answer is known without the server's limits (see webSocketUnqueuedFits_).
        const bool nothingQueued = writeData_.empty() && !writeInFlight_ && outFrames_.empty();
        if (!(webSocketUnqueuedFits_ && nothingQueued) && overLimit()) {
            bool fits = false;
            while (!fits && server_.config().dropOldestWebSocketFrames && dropOldestFrame())
                fits = !overLimit();
            if (!fits) {
                closeAndCleanup();
                return;
            }
        }
        if (!outFrames_.empty()) {
            // Frames sent as pooled blocks are still waiting: this one goes
            // behind them, as a copy in a block of its own.
            if (!outFrames_.makeRoom(server_.config().maxWebSocketQueuedFrames)) {
                closeAndCleanup();
                return;
            }
            internal::OutFrame out;
            out.payload = Buffer(server_.buffers_, payload.size() + 10);
            const size_t headerSize = encodeFrameHeader(opcode, payload.size(), true,
                                                        reinterpret_cast<char*>(out.payload.data()));
            std::memcpy(out.payload.data() + headerSize, payload.data(), payload.size());
            out.payload.setSize(headerSize + payload.size());
            outFrames_.push(std::move(out));
            if (!processing_)
                flush();
            return;
        }
        if (payload.size() >= kDirectFrameBytes && !writeInFlight_ && writeData_.empty()) {
            // Big enough that copying it is worth a syscall to avoid: header
            // and payload go to the socket now, and only what it did not take
            // is copied and queued. The payload may live in the receive
            // buffer, which the next read overwrites -- hence now or never.
            char header[10];
            const size_t headerSize = encodeFrameHeader(opcode, payload.size(), true, header);
            const size_t sent = connection_->tryWrite(
                reinterpret_cast<const unsigned char*>(header), headerSize,
                reinterpret_cast<const unsigned char*>(payload.data()), payload.size());
            if (sent >= headerSize + payload.size()) {
                resetTimeout();
                return;
            }
            if (sent < headerSize)
                writeData_.append(header + sent, headerSize - sent);

            writeData_.append(payload.data() + (sent > headerSize ? sent - headerSize : 0),
                              payload.size() - (sent > headerSize ? sent - headerSize : 0));
            // The socket has the start of this frame: what is left of it is
            // never dropped (see dropOldestFrame).
            if (sent)
                webSocketPartialBytes_ = writeData_.size();
        } else {
            appendFrame(opcode, payload, true, writeData_);
        }
        ++webSocketCorkedFrames_;
        if (!processing_)
            flush();
    }

    // Removes the oldest Text or Binary frame from the corked output, if
    // there is one the socket has not started to take.
    bool dropOldestFrame()
    {
        size_t at = webSocketPartialBytes_;
        while (at < writeData_.size()) {
            WsOpcode opcode;
            const size_t length = frameLength(std::string_view(writeData_).substr(at), opcode);
            if (opcode == WsOpcode::Text || opcode == WsOpcode::Binary) {
                writeData_.erase(at, length);
                --webSocketCorkedFrames_;
                return true;
            }
            at += length;
        }
        return false;
    }

    void closeWebSocketConnection(uint16_t code = 1000, std::string_view reason = {})
    {
        if (closing_ || webSocketClosing_)
            return;

        webSocketClosing_ = true;
        if (webSocketConnection_)
            webSocketConnection_->setClose(code, reason.substr(0, std::min<size_t>(reason.size(), 123)));
        char payload[125];
        payload[0] = static_cast<char>(code >> 8);
        payload[1] = static_cast<char>(code & 0xff);
        const size_t reasonSize = std::min<size_t>(reason.size(), 123);
        if (reasonSize)
            std::memcpy(payload + 2, reason.data(), reasonSize);
        sendWebSocketFrameRaw(std::string_view(payload, 2 + reasonSize), WsOpcode::Close);
        if (!closing_ && timeoutTimerId_) {
            loop_.refreshTimer(timeoutTimerId_, std::chrono::seconds(5));
            timerDue_ = std::chrono::steady_clock::now() + std::chrono::seconds(5);
            deadline_ = timerDue_;
        }
    }

    // --- HTTP/2 path ---

    // The connection began with the HTTP/2 preface: from here on its bytes are frames (see h2_server.hpp).
    void startHttp2(std::string_view input)
    {
        isH2_ = true;
        headerPhase_ = false;
        requestStarted_ = false;
        if (!h2_)
            h2_ = std::make_unique<internal::H2ServerConnection>(static_cast<internal::H2ServerHost&>(*this),
                                                                 server_.config(), server_.buffers_);
        h2_->start(writeData_, peerAddress_, &loop_);
        resetTimeout();
        h2Input(input);
    }

    // Frames in `input` -- readBuffer_'s own contents or a fresh read -- then the output to the socket. On return
    // readBuffer_ holds exactly the incomplete frame, or what was held back while the peer was not reading.
    void h2Input(std::string_view input)
    {
        size_t consumed = 0;
        processing_ = true;
        h2Dispatched_ = 0;
        const bool open = h2_->receive(input, consumed);
        processing_ = false;
        if (h2Dispatched_ > 1)
            connection_->preferEdgeTriggered();  // several requests in one read: multiplexed (see TcpConnection)
        keepUnconsumed(input, consumed);
        if (closing_)
            return;
        if (!open || h2_->finished())
            afterFlush_ = AfterFlush::Close;
        flush();
        if (closing_ || afterFlush_ == AfterFlush::Close)
            return;
        if (!h2Backlogged())
            readMore();
    }

    // More output waits for the socket than a connection may hold: read nothing until it has gone, so a peer that
    // sends without reading cannot make it grow.
    bool h2Backlogged() const
    {
        return writeInFlight_ && writeData_.size() + pendingWrite_.size() > kH2BacklogBytes;
    }

    void h2Writable()
    {
        h2_->onWritable();
        if (!writeData_.empty()) {
            flush();
            return;  // its completion comes back here
        }
        if (afterFlush_ == AfterFlush::Close || h2_->finished()) {
            closeAndCleanup();
            return;
        }
        if (processing_)
            return;
        if (!readBuffer_.empty())
            h2Input(readBuffer_.view());  // frames held back while backlogged, or an incomplete one
        else
            readMore();
    }

    void h2Flush() override
    {
        if (processing_ || closing_)
            return;
        if (h2_->finished())
            afterFlush_ = AfterFlush::Close;
        flush();
    }

    void h2HandlerReleased() override
    {
        if (zombie_ && !handlerPending_ && h2_->pendingHandlers() == 0)
            retire();
    }

    // A complete request on an HTTP/2 stream: routed as dispatchRequest() routes one of HTTP/1.1, minus the
    // upgrades, which HTTP/2 does not have.
    void h2Dispatch(internal::H2Stream& stream) override
    {
        ++h2Dispatched_;
        HttpContext& context = stream.context;
        HttpRequest& request = stream.request;
        if (!server_.config().allowedHosts.empty() &&
            !listedIgnoreCase(server_.config().allowedHosts, hostWithoutPort(request.headers.get("host")))) {
            context.status(421).text("Misdirected Request");
            h2_->respond(stream);
            return;
        }
        std::vector<std::pair<std::string, std::string>>& params = stream.routeParams;
        params.clear();
        if (request.method == HttpMethod::Get) {
            if (const StreamHandler* handler = server_.streamRoutes_.match(HttpMethod::Get, request.path, params)) {
                h2BeginStream(stream, *handler);
                return;
            }
        }
        const Handler* handler = server_.router_.match(request.method, request.path, params);
        if (!handler && server_.fallback_)
            handler = &server_.fallback_;
        if (handler) {
            context.swapRouteParams(params);
            h2_->callHandler(stream, *handler);
            return;
        }
        answerUnrouted(context);
        h2_->respond(stream);
    }

    void h2BeginStream(internal::H2Stream& stream, const StreamHandler& handler)
    {
        stream.context.swapRouteParams(stream.routeParams);
        auto connection = std::make_shared<StreamingConnection>();
        internal::H2Stream* const target = &stream;
        const uint64_t generation = stream.generation;
        connection->bindWriteFunction([target, generation](const void* data, size_t length) {
            return target->generation == generation &&
                   target->connection.streamWrite(*target,
                                                  std::string_view(static_cast<const char*>(data), length));
        });
        connection->bindWriteStringFunction([target, generation](std::string& data) {
            return target->generation == generation && target->connection.streamWriteString(*target, data);
        });
        connection->bindCloseFunction([target, generation]() {
            if (target->generation == generation)
                target->connection.streamClose(*target);
        });
        IoLoop* loop = &loop_;
        connection->bindPostFunction([loop](std::function<void()> task) { return loop->tryPost(std::move(task)); });
        stream.streaming = connection;
        try {
            handler(stream.context, connection);
        } catch (...) {
            if (stream.generation == generation)
                h2_->streamClose(stream);
            return;
        }
        if (stream.generation == generation)
            h2_->beginStreaming(stream);
    }

    // --- shared ---

    void resetRequest()
    {
        request_.method = HttpMethod::Unknown;
        request_.path = {};
        request_.rawTarget = {};
        request_.queryString = {};
        request_.head.clear();
        request_.decodedPath.clear();
        request_.versionMajor = 1;
        request_.versionMinor = 1;
        request_.headers.clear();
        if (request_.body.capacity() > server_.config().maxRetainedSessionBytes)
            request_.body = Buffer(server_.buffers_);
        else
            request_.body.clear();

        request_.keepAlive = true;
        request_.isUpgrade = false;
        request_.upgradeTo = {};
    }

    void resetResponse()
    {
        response_.status = 200;
        response_.headers.clear();
        response_.body.clear();
        if (response_.pooledBody.capacity())
            response_.pooledBody = Buffer();
        response_.stream.reset();
    }

    // Status line and headers, appended to writeData_. The headers the
    // server adds itself -- Content-Length (when `withContentLength` and the
    // handler set none), Connection, Server, CORS -- are written straight
    // into the head rather than first inserted into `response.headers` and
    // looked up again, all in one pass over the handler's own headers.
    // An HTTP/1.1 connection stays open without "Connection: keep-alive" (RFC 9112, 9.3); HTTP/1.0 needs it.
    bool persistentByDefault() const { return request_.versionMajor == 1 && request_.versionMinor >= 1; }

    void serializeHead(const HttpResponse& response, bool keepAlive, bool withContentLength)
    {
        const int status = wireStatus(response.status);
        {
            // The ordinary case: none of the fields added here is among the handler's. The head is sized first and
            // copied in one piece per part, with the fixed tail assembled once per server.
            const std::string_view line = statusLine(status);
            size_t size = line.size();
            bool hasContentLength = false;
            bool ordinary = true;
            for (auto& h : response.headers.items()) {
                switch (h.first.size()) {
                    case 6: ordinary = ordinary && !equalsIgnoreCase(h.first, "Server"); break;
                    case 10: ordinary = ordinary && !equalsIgnoreCase(h.first, "Connection"); break;
                    case 14:
                        hasContentLength = hasContentLength || equalsIgnoreCase(h.first, "Content-Length");
                        break;
                    case 27: ordinary = ordinary && !equalsIgnoreCase(h.first, "Access-Control-Allow-Origin"); break;
                    default: break;
                }
                size += h.first.size() + h.second.size() + 4;
            }
            if (ordinary) {
                char digits[20];
                size_t count = 0;
                const bool addLength = withContentLength && !hasContentLength;
                if (addLength) {
                    size_t value = bodySize(response);
                    do {
                        digits[count++] = static_cast<char>('0' + value % 10);
                        value /= 10;
                    } while (value);
                    size += sizeof("Content-Length: ") - 1 + count + 2;
                }
                const std::string& tail = !keepAlive         ? server_.headTailClose_
                                          : persistentByDefault() ? server_.headTailPersistent_
                                                                  : server_.headTailKeepAlive_;
                size += tail.size();
                const size_t at = writeData_.size();
                writeData_.resize(at + size);
                char* out = &writeData_[at];
                const auto put = [&out](const char* data, size_t length) {
                    std::memcpy(out, data, length);
                    out += length;
                };
                put(line.data(), line.size());
                for (auto& h : response.headers.items()) {
                    put(h.first.data(), h.first.size());
                    put(": ", 2);
                    put(h.second.data(), h.second.size());
                    put("\r\n", 2);
                }
                if (addLength) {
                    put("Content-Length: ", sizeof("Content-Length: ") - 1);
                    while (count)
                        *out++ = digits[--count];
                    put("\r\n", 2);
                }
                put(tail.data(), tail.size());
                return;
            }
        }
        HeadWriter head(writeData_);
        head.put(statusLine(status));

        bool hasContentLength = false;
        bool hasConnection = false;
        bool hasServer = false;
        bool hasAllowOrigin = false;
        for (auto& h : response.headers.items()) {
            switch (h.first.size()) {
                case 6: hasServer = hasServer || equalsIgnoreCase(h.first, "Server"); break;
                case 10: hasConnection = hasConnection || equalsIgnoreCase(h.first, "Connection"); break;
                case 14:
                    hasContentLength = hasContentLength || equalsIgnoreCase(h.first, "Content-Length");
                    break;
                case 27:
                    hasAllowOrigin =
                        hasAllowOrigin || equalsIgnoreCase(h.first, "Access-Control-Allow-Origin");
                    break;
                default: break;
            }
            head.put(h.first);
            head.put(": ");
            head.put(h.second);
            head.put("\r\n");
        }
        if (withContentLength && !hasContentLength) {
            head.put("Content-Length: ");
            head.putDecimal(bodySize(response));
            head.put("\r\n");
        }
        if (!hasConnection && !(keepAlive && persistentByDefault()))
            head.put(keepAlive ? "Connection: keep-alive\r\n" : "Connection: close\r\n");

        if (!hasServer) {
            head.put("Server: ");
            head.put(server_.config().serverHeader);
            head.put("\r\n");
        }
        const std::string& corsOrigin = server_.config().corsAllowOrigin;
        if (!corsOrigin.empty() && !hasAllowOrigin) {
            head.put("Access-Control-Allow-Origin: ");
            head.put(corsOrigin);
            head.put("\r\n");
            // A named origin makes the response origin-dependent; "*" does not.
            if (corsOrigin != "*")
                head.put("Vary: Origin\r\n");
        }
        head.put("\r\n");
    }

    void resetTimeout()
    {
        if (webSocketTimeoutFresh_)
            return;

        active_ = true;
        trimmed_ = false;
        // The round's cached clock is plenty: the timer has a second of slack.
        const auto now = loop_.now();
        auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::seconds((isWebSocket_ || isRaw_) && webSocketIdleSeconds_ > 0
                                     ? webSocketIdleSeconds_ - webSocketPingMargin()
                                     : bodyStream_ ? (bodyIdleSeconds_ > 0 ? bodyIdleSeconds_ : 365 * 24 * 3600)
                                                   : server_.config().keepAliveTimeoutSeconds));
        webSocketPinged_ = false;
        // HTTP/2: a handler still at work has the request timeout, as on HTTP/1.1.
        if (isH2_ && h2_->pendingHandlers())
            delay = std::max(delay, std::chrono::duration_cast<std::chrono::milliseconds>(
                                        std::chrono::seconds(server_.config().requestTimeoutSeconds)));
        if (!isWebSocket_ && !isStreaming_ && !isRaw_ && !isH2_ && !bodyStream_ && (requestStarted_ || !served_)) {
            delay = std::min(delay, std::chrono::duration_cast<std::chrono::milliseconds>(
                                        requestDeadline_ - now));
            if (headerPhase_ && server_.config().headerReadTimeoutSeconds > 0)
                delay = std::min(delay, std::chrono::duration_cast<std::chrono::milliseconds>(
                                            headerDeadline_ - now));

            delay = std::max(delay, std::chrono::milliseconds(0));
        }

        const auto due = now + delay;
        deadline_ = due;
        if (timeoutTimerId_ != 0) {
            // Called on every read and write. A later deadline stays here: the timer fires
            // early and sets itself again (timeoutFired). Only an earlier one moves it.
            if (due >= timerDue_)
                return;

            if (loop_.refreshTimer(timeoutTimerId_, delay)) {
                timerDue_ = due;
                return;
            }
        }
        timeoutTimerId_ = loop_.addTimer(delay, [this]() { timeoutFired(); });
        timerDue_ = due;
    }

    // How long before the end of its idle timeout a quiet WebSocket client is sent a ping (WebSocketRouteOptions::sendPings).
    int webSocketPingMargin() const
    {
        return isWebSocket_ && webSocketPings_ && !webSocketClosing_ ? std::min(webSocketIdleSeconds_ / 2, 16) : 0;
    }

    // The timer is due: the connection times out, unless traffic since has put the deadline later.
    void timeoutFired()
    {
        timeoutTimerId_ = 0;
        const auto now = std::chrono::steady_clock::now();
        if (isWebSocket_ && webSocketPaused_ && !webSocketClosing_)
            deadline_ = now + std::chrono::seconds(webSocketIdleSeconds_);  // nothing is read: the silence is not the peer's
        else if (deadline_ <= now && !webSocketPinged_ && webSocketPingMargin() > 0) {
            // (Set first: the write of the ping must not count as a sign of the peer.)
            webSocketPinged_ = true;
            sendWebSocketFrameRaw({}, WsOpcode::Ping);
            if (closing_)
                return;
            deadline_ = now + std::chrono::seconds(webSocketPingMargin());
        }
        if (deadline_ > now) {
            const auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(deadline_ - now) +
                               std::chrono::milliseconds(1);
            try {
                timeoutTimerId_ = loop_.addTimer(delay, [this]() { timeoutFired(); });
                timerDue_ = deadline_;
                return;
            } catch (const std::exception&) {
                // No timer is free: the connection closes now rather than never.
            }
        }
        closeAndCleanup();
    }

    void closeAndCleanup()
    {
        if (closing_)
            return;

        closing_ = true;
        if (timeoutTimerId_ != 0) {
            loop_.cancelTimer(timeoutTimerId_);
            timeoutTimerId_ = 0;
        }
        // Fires for a clean Close-frame handshake as well as an abnormal
        // drop (timeout, TCP reset) -- either way the handler needs to
        // know the connection is gone exactly once.
        if (webSocketConnection_ && webSocketConnection_->closeCallback()) {
            try {
                webSocketConnection_->closeCallback()();
            } catch (...) {}
        }
        if (streamConnection_ && streamConnection_->closeCallback()) {
            try {
                streamConnection_->closeCallback()();
            } catch (...) {}
        }
        if (rawConnection_ && rawConnection_->closeCallback()) {
            try {
                rawConnection_->closeCallback()();
            } catch (...) {}
        }
        if (handlerPending_ && context_.disconnected_) {
            try {
                std::exchange(context_.disconnected_, nullptr)();
            } catch (...) {}
        }
        if (bodyStream_) {
            if (bodyStream_->closeCallback()) {
                try {
                    bodyStream_->closeCallback()();
                } catch (...) {}
            }
            releaseBody();
        }
        // The callbacks may be on the stack: a handler that sends from inside onMessage can close this
        // connection (a full queue), and dropping the std::function that is running would free the
        // handler's own captures under it. Release them from a task of the loop, once the handler returned.
        {
            auto raw = std::move(rawConnection_);
            auto socket = std::move(webSocketConnection_);
            auto stream = std::move(streamConnection_);
            if (raw || socket || stream) {
                auto release = [raw, socket, stream] {
                    if (raw)
                        raw->releaseCallbacks();
                    if (socket)
                        socket->releaseCallbacks();
                    if (stream)
                        stream->releaseCallbacks();
                };
                // tryPost also fails when the bounded task queue is merely full, which is when a handler
                // is most likely still on the stack. The reserved control lane survives a full queue and
                // throws only once the loop is stopped; only then can no handler be running.
                if (!loop_.tryPost(release)) {
                    try {
                        loop_.postControl(release);
                    } catch (...) {
                        release();
                    }
                }
            }
        }

        if (isH2_)
            h2_->shutdown();  // streaming responses hear onClose; handlers still at work keep their streams
        if (!connection_)
            return;

        connection_->close();
        connection_.reset();
        plain_ = nullptr;
        server_.connectionClosed(loopIndex_, peerIp_);
        webSocketConnection_.reset();
        streamConnection_.reset();
        rawConnection_.reset();
        if (handlerPending_ || (isH2_ && h2_->pendingHandlers())) {
            // A handler still holds the request, its body and the context:
            // the Session stays out of the pool until it calls `done`, however
            // long that takes -- handing the Session to another connection
            // under a handler still using it is what must never happen. A
            // handler that is very late is only reported.
            zombie_ = true;
            try {
                const auto grace = std::max(60, 2 * server_.config().requestTimeoutSeconds);
                zombieTimerId_ = loop_.addTimer(std::chrono::seconds(grace), [this, grace]() {
                    zombieTimerId_ = 0;
                    HTTP_LOG_WARN(
                        "a handler has not called done %d s after its connection "
                        "closed; its Session stays out of the pool until it does",
                        grace);
                });
            } catch (...) {}
            return;
        }
        retire();
    }

    // The connection is gone and nothing refers to the request any more.
    void retire()
    {
        zombie_ = false;
        if (zombieTimerId_ != 0) {
            loop_.cancelTimer(zombieTimerId_);
            zombieTimerId_ = 0;
        }
        // A `done` still kept somewhere is a no-op from here on.
        ++requestGeneration_;
        context_.reset();
        const size_t kept = trimRetained();
        server_.releaseSession(loopIndex_, *this, retainedBytes_, kept);
        retainedBytes_ = kept;
    }

    // Frees every buffer that grew past server_.config().maxRetainedSessionBytes while it served
    // the connection, so that what a pooled Session keeps does not depend on
    // the largest message it ever carried. Returns the capacity kept.
    size_t trimRetained()
    {
        size_t kept = 0;
        const size_t limit = server_.config().maxRetainedSessionBytes;
        const auto trim = [&kept, limit](std::string& text, size_t reserve = 0) {
            if (text.capacity() > limit) {
                std::string().swap(text);
                text.reserve(reserve);
            }
            kept += text.capacity();
        };
        trim(response_.body);
        trim(largeBody_);
        trim(writeData_, 1024);
        trim(pendingWrite_, 1024);
        trim(streamWriteBuffer_);
        trim(webSocketPendingMessage_);
        trim(request_.head);
        trim(request_.decodedPath);
        trim(peerAddress_);
        if (readBuffer_.capacity() > server_.config().maxRetainedSessionBytes)
            readBuffer_ = Buffer(server_.buffers_);

        if (request_.body.capacity() > server_.config().maxRetainedSessionBytes)
            request_.body = Buffer(server_.buffers_);

        if (response_.pooledBody.capacity())
            response_.pooledBody = Buffer();

        if (largePooledBody_.capacity())
            largePooledBody_ = Buffer();

        kept += readBuffer_.capacity() + request_.body.capacity();
        kept += response_.headers.trimSpare(server_.config().maxRetainedSessionBytes);
        kept += context_.trimSpare(server_.config().maxRetainedSessionBytes);
        if (h2_)
            kept += h2_->trim(limit);
        return kept;
    }

    // What every read and write of a connection uses comes first and together, in the Session's first four cache
    // lines (the class is aligned to one). With many connections a Session is cold when its next message arrives,
    // and each further line it touches is a cache miss -- for the kernel too, whose data the Session's lines push
    // out.
    Server& server_;
    IoLoop& loop_;
    TcpConnection* plain_ = nullptr;  ///< connection_'s own connection when no TLS runs on it (TlsStream::plain)
    std::string writeData_;     // corked output, not yet handed to the socket

    uint64_t timeoutTimerId_ = 0;
    std::chrono::steady_clock::time_point timerDue_{};  ///< where the timer is set
    std::chrono::steady_clock::time_point deadline_{};  ///< when the connection times out: timerDue_ or later
    int webSocketIdleSeconds_ = 0;        // this connection's route idle timeout
    bool writeInFlight_ = false;
    bool reading_ = false;
    bool processing_ = false;   // inside processHttp()'s loop
    bool stalled_ = false;      // parsing suspended until the socket catches up
    AfterFlush afterFlush_ = AfterFlush::None;
    bool hasLargeBody_ = false;    // largeBody_ or largePooledBody_ holds a body
    bool requestStarted_ = false;  // bytes of a request have arrived and it is not yet answered
    bool served_ = false;          // a response has been corked on this connection
    bool headerPhase_ = false;     // the request line and headers are not complete yet
    bool closing_ = true;
    bool responseStarted_ = false;
    bool handlerPending_ = false;  // a handler returned without answering and has not called done
    bool zombie_ = false;          // connection closed, Session kept for the pending handler
    bool active_ = false;   // traffic since the last idle sweep (resetTimeout)
    bool trimmed_ = false;  // trimIfIdle() has run and nothing has happened since
    bool isWebSocket_ = false;
    std::shared_ptr<ResponseStream> bodyStream_;  // an answer whose handler is still writing its body
    int bodyIdleSeconds_ = 0;
    bool bodyChunked_ = false;
    bool bodyKeepAlive_ = false;
    bool bodyWaited_ = false;  // its writer was told that bytes wait: it hears when they are written
    bool webSocketPings_ = false;
    bool webSocketPinged_ = false;  // the peer was sent a ping at the end of its idle time, and nothing has come since
    bool webSocketClosing_ = false;
    bool webSocketPaused_ = false;
    bool webSocketWaited_ = false;  // a sender was told that bytes wait (bufferedBytes): it hears when they are written
    bool webSocketHasPendingMessage_ = false;
    bool webSocketTimeoutFresh_ = false;  // inside onReadComplete of a WebSocket, after its resetTimeout
    bool webSocketUnqueuedFits_ = false;  // a frame within the message limit is within the queue limits when nothing waits
    WsOpcode webSocketPendingOpcode_ = WsOpcode::Text;
    bool requestFresh_ = true;  // nothing of the next request is parsed yet: a raw route may still claim it
    bool isRaw_ = false;
    bool rawPaused_ = false;
    bool rawEof_ = false;
    bool rawCloseAfterFlush_ = false;
    bool rawInWrite_ = false;
    bool rawDrainPosted_ = false;
    bool isH2_ = false;
    bool isStreaming_ = false;
    bool streamWriteInFlight_ = false;

    std::shared_ptr<WebSocketConnection> webSocketConnection_;
    size_t webSocketMaxMessageBytes_ = 0; // this connection's route limit
    size_t webSocketCorkedFrames_ = 0;    // frames in writeData_
    // Bumped per attach(): tells a stale WebSocket/stream handle from a live one.
    uint64_t connectionGeneration_ = 0;
    internal::OutFrameQueue outFrames_;   // pooled frames behind writeData_ (send(Buffer&&))
    Buffer readBuffer_;

    const size_t loopIndex_;
    std::shared_ptr<internal::TlsStream> connection_;
    std::string pendingWrite_;  // the batch the socket is taking right now
    size_t webSocketInFlightFrames_ = 0;  // frames in pendingWrite_
    size_t webSocketFrameBytesNeeded_ = 0;  // full size of the frame readBuffer_ holds the start of
    size_t webSocketPartialBytes_ = 0;    // writeData_'s start: the rest of a frame already begun
    std::chrono::steady_clock::time_point requestDeadline_;
    std::chrono::steady_clock::time_point headerDeadline_;
    uint64_t requestGeneration_ = 0;

    // HTTP/1.1 requests use these too; the rest is for one kind of connection, or rare.
    HttpParser parser_;
    HttpRequest request_;
    HttpResponse response_;
    HttpContext context_;
    std::vector<std::pair<std::string, std::string>> routeParams_;
    std::string peerAddress_;   // "host:port", what context_.remoteAddress() reads
    std::string largeBody_;     // a body written after pendingWrite_ without being copied
    Buffer largePooledBody_;    // the same for a body in a pooled block (HttpResponse::pooledBody)
    size_t largeBodyOffset_ = 0;  // bytes of the large body already written
    size_t retainedBytes_ = 0;    // what trimRetained() kept when this Session was last released
    const WebSocketHandler* upgradeHandler_ = nullptr;
    std::string peerIp_;           // key in SessionPool::perIp, empty when not counted
    uint64_t zombieTimerId_ = 0;
    std::string webSocketPendingMessage_;
    std::shared_ptr<RawConnection> rawConnection_;
    // Made at the Session's first HTTP/2 connection and kept with it, streams and all.
    std::unique_ptr<internal::H2ServerConnection> h2_;
    size_t h2Dispatched_ = 0;  ///< requests the current h2Input handed out
    std::shared_ptr<StreamingConnection> streamConnection_;
    std::string streamWriteBuffer_;
};

// Sessions of one loop. `idle` is FIFO with the loop round each entry was
// released in, so an accept in the same round takes a different one (see
// the Session comment).
struct internal::SessionPool
{
    std::vector<std::unique_ptr<Session>> all;
    std::deque<std::pair<Session*, uint64_t>> idle;
    size_t capacity = 0;
    std::unordered_map<std::string, size_t> perIp;
};

// ---------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------

Server::Server(ServerConfig config) : config_(std::move(config))
{
    // libnet reports through a hook; route it into this library's logger.
    net::setLogHook([](net::LogLevel level, const char* message) {
        if (level == net::LogLevel::Error)
            HTTP_LOG_ERROR("%s", message);
        else
            HTTP_LOG_WARN("%s", message);
    });
    if ((!config_.httpEnabled && !config_.tls) ||
        (config_.tls && config_.httpEnabled && config_.port == config_.tls->port))
        throw std::invalid_argument(
            "HTTP and HTTPS require distinct ports and at least one enabled listener");

    if (config_.tls) {
        tls_ = std::make_unique<internal::ServerTls>();
        tls_->challenge = internal::makeAcmeChallenge();
        tls_->context = internal::ServerTls::make(config_, tls_->challenge);
    }
    const auto require = [](bool fine, const char* message) {
        if (!fine)
            throw std::invalid_argument(message);
    };
    require(config_.maxConnectionsPerLoop && config_.maxConnectionsPerLoop <= 0xFFFFFFu,
            "ServerConfig::maxConnectionsPerLoop has to be from 1 to 16777215");
    require(config_.workerQueueCapacity, "ServerConfig::workerQueueCapacity has to be more than 0");
    require(config_.reactorTaskCapacity, "ServerConfig::reactorTaskCapacity has to be more than 0");
    require(config_.reactorTimerCapacity >= config_.maxConnectionsPerLoop,
            "ServerConfig::reactorTimerCapacity has to be at least maxConnectionsPerLoop: each connection has a timer");
    require(config_.maxBodyBytes <= BufferPool::kSizeClasses[BufferPool::kNumClasses - 1],
            "ServerConfig::maxBodyBytes is more than the largest buffer of the pool");
    require(config_.maxWebSocketMessageBytes <= 16 * 1024 * 1024, "ServerConfig::maxWebSocketMessageBytes is more than 16 MiB");
    require(config_.maxWebSocketQueuedBytes >= 10, "ServerConfig::maxWebSocketQueuedBytes has to be at least 10");
    require(config_.headerReadTimeoutSeconds >= 0, "ServerConfig::headerReadTimeoutSeconds is negative");
    require(config_.http2MaxConcurrentStreams != 0, "ServerConfig::http2MaxConcurrentStreams has to be more than 0");
    require(isHeaderValue(config_.serverHeader), "ServerConfig::serverHeader has characters that no header can");
    require(isHeaderValue(config_.corsAllowOrigin), "ServerConfig::corsAllowOrigin has characters that no header can");
    if (config_.ioThreads == 0) {
        unsigned hw = std::thread::hardware_concurrency();
        config_.ioThreads = hw > 0 ? hw : 4;
    }
    buffers_.configure(config_.buffers);

    std::string tail = "Server: " + config_.serverHeader + "\r\n";
    if (!config_.corsAllowOrigin.empty()) {
        tail += "Access-Control-Allow-Origin: " + config_.corsAllowOrigin + "\r\n";
        // A named origin makes the response origin-dependent; "*" does not.
        if (config_.corsAllowOrigin != "*")
            tail += "Vary: Origin\r\n";
    }
    tail += "\r\n";
    headTailPersistent_ = tail;
    headTailKeepAlive_ = "Connection: keep-alive\r\n" + tail;
    headTailClose_ = "Connection: close\r\n" + tail;
}

namespace {
/// What makes the TLS context, with another certificate.
ServerConfig withCertificate(const ServerConfig& old, const std::string& certificatePem, const std::string& privateKeyPem)
{
    ServerConfig config;
    config.http2 = old.http2;
    config.tls = old.tls;
    TlsConfig& tls = *config.tls;
    tls.certificateFile.clear();
    tls.privateKeyFile.clear();
    if (tls.settings) {
        tls.settings->certificate = certificatePem;
        tls.settings->privateKey = privateKeyPem;
    } else {
        tls.certificatePem = certificatePem;
        tls.privateKeyPem = privateKeyPem;
    }
    return config;
}
}  // namespace

void Server::setCertificate(const std::string& certificatePem, const std::string& privateKeyPem)
{
    if (!tls_)
        throw std::runtime_error("the server has no TLS listener");
    std::atomic_store(&tls_->context,
                      internal::ServerTls::make(withCertificate(config_, certificatePem, privateKeyPem), tls_->challenge));
}

void Server::setCertificate(const std::string& name, const std::string& certificatePem, const std::string& privateKeyPem)
{
    if (!tls_ || !tls_->challenge)
        throw std::runtime_error("the server cannot have certificates by name");
    internal::TlsContext context;
    if (!certificatePem.empty()) {
        ServerConfig config = withCertificate(config_, certificatePem, privateKeyPem);
        config.tls->names.clear();
        context = internal::ServerTls::make(config, nullptr);
    }
    internal::setNamedCertificate(*tls_->challenge, name, std::move(context));
}

void Server::setAcmeChallenge(const std::string& certificatePem, const std::string& privateKeyPem)
{
    if (!tls_ || !tls_->challenge)
        throw std::runtime_error("the server cannot answer ACME challenges over TLS");
    internal::setAcmeChallenge(*tls_->challenge, certificatePem, privateKeyPem);
}

Server::~Server()
{
    if (attached_)
        detach();
    else
        stop();
}

Server& Server::onStaticFiles(std::string urlPrefix, std::string rootDir)
{
    return onStaticFiles(std::move(urlPrefix), std::move(rootDir), StaticFileHandler::Options{});
}

Server& Server::onStaticFiles(std::string urlPrefix, std::string rootDir,
                              StaticFileHandler::Options options)
{
    staticHandlers_.emplace_back(std::move(urlPrefix), std::move(rootDir), std::move(options));
    return *this;
}

Server& Server::onWebSocket(std::string pattern, WebSocketHandler handler)
{
    return onWebSocket(std::move(pattern), std::move(handler), WebSocketRouteOptions{});
}

Server& Server::onWebSocket(std::string pattern, WebSocketHandler handler, WebSocketRouteOptions options)
{
    webSocketRoutes_.add(HttpMethod::Get, std::move(pattern),
                         WebSocketRoute{std::move(handler), std::move(options)});
    return *this;
}

Server& Server::onWebSocketFallback(WebSocketHandler handler, WebSocketRouteOptions options)
{
    webSocketFallback_ = WebSocketRoute{std::move(handler), std::move(options)};
    return *this;
}

Server& Server::onRaw(RawMatch match, RawHandler handler, RawRouteOptions options)
{
    rawRoutes_.push_back({std::move(match), std::move(handler), options});
    return *this;
}

std::string_view rawHeader(std::string_view head, std::string_view name)
{
    size_t line = head.find("\r\n");
    while (line != std::string_view::npos && line + 2 < head.size()) {
        const size_t start = line + 2;
        const size_t end = head.find("\r\n", start);
        if (end == std::string_view::npos || end == start)
            break;
        const std::string_view field = head.substr(start, end - start);
        const size_t colon = field.find(':');
        if (colon == name.size()) {
            bool same = true;
            for (size_t i = 0; i < colon && same; ++i)
                same = std::tolower(static_cast<unsigned char>(field[i])) ==
                       std::tolower(static_cast<unsigned char>(name[i]));
            if (same) {
                std::string_view value = field.substr(colon + 1);
                while (!value.empty() && (value.front() == ' ' || value.front() == '\t'))
                    value.remove_prefix(1);
                while (!value.empty() && (value.back() == ' ' || value.back() == '\t'))
                    value.remove_suffix(1);
                return value;
            }
        }
        line = end;
    }
    return {};
}

Server& Server::onStream(std::string pattern, StreamHandler handler)
{
    streamRoutes_.add(HttpMethod::Get, std::move(pattern), std::move(handler));
    return *this;
}

ThreadPool& Server::pool()
{
    std::lock_guard<std::mutex> lock(poolMutex_);
    if (!pool_) {
        unsigned n = config_.workerThreads > 0 ? config_.workerThreads : 2;
        pool_ = std::make_unique<ThreadPool>(n, config_.workerQueueCapacity);
    }
    return *pool_;
}

void Server::releaseSession(size_t index, Session& session, size_t retainedBefore,
                            size_t retainedAfter)
{
    sessionPools_[index]->idle.emplace_back(&session, loops_[index]->iteration());
    if (retainedAfter >= retainedBefore)
        retainedBytes_.fetch_add(retainedAfter - retainedBefore, std::memory_order_relaxed);
    else
        retainedBytes_.fetch_sub(retainedBefore - retainedAfter, std::memory_order_relaxed);
    connectionEnded();
}

void Server::connectionEnded()
{
    if (openConnections_.fetch_sub(1) == 1 && draining_ && running_)
        loops_[0]->post([this] {
            if (running_ && openConnections_ == 0 && drained_)
                std::exchange(drained_, nullptr)();
        });
}

void Server::drain(std::function<void()> done)
{
    if (!attached_ || !running_ || draining_)
        return;
    drained_ = std::move(done);
    ++openConnections_;  // held until every loop was asked
    draining_ = true;
    listeners_[0].reset();
    tlsListeners_[0].reset();
    for (size_t index = 1; index < loops_.size(); ++index) {
        if (!loops_[index])
            continue;
        ++openConnections_;
        loops_[index]->postControl([this, index] {
            for (auto& session : sessionPools_[index]->all)
                session->drain();
            connectionEnded();
        });
    }
    // (A session that ends may change the pool's idle list, not the list walked here.)
    for (auto& session : sessionPools_[0]->all)
        session->drain();
    connectionEnded();
}

void Server::connectionClosed(size_t index, const std::string& peerIp)
{
    if (peerIp.empty())
        return;

    auto& perIp = sessionPools_[index]->perIp;
    const auto found = perIp.find(peerIp);
    if (found != perIp.end() && --found->second == 0)
        perIp.erase(found);
}

namespace {
// Tells a connection that is being turned away why, without waiting: one
// non-blocking send into an empty socket buffer, which a fresh connection
// always has room for. TLS connections are just dropped (no handshake done).
void rejectBusy(socket_t fd, bool tls)
{
#if defined(_WIN32) || defined(MSG_NOSIGNAL)
    if (tls)
        return;

    static const char reply[] =
        "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 1\r\n"
        "Content-Length: 0\r\n\r\n";
#if defined(_WIN32)
    // Winsock has neither flag, nor SIGPIPE; the empty buffer takes the reply at once.
    (void)::send(fd, reply, static_cast<int>(sizeof(reply) - 1), 0);
#else
    (void)::send(fd, reply, sizeof(reply) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
#endif
#else
    (void)fd;
    (void)tls;
#endif
}
}  // namespace

void Server::handleAccept(size_t index, socket_t fd, bool tls)
{
    if (!running_) {
        closeSocket(fd);
        return;
    }
    internal::SessionPool& pool = *sessionPools_[index];
    Session* session = nullptr;
    if (!pool.idle.empty() && pool.idle.front().second < loops_[index]->iteration()) {
        session = pool.idle.front().first;
        pool.idle.pop_front();
    } else if (pool.all.size() < pool.capacity) {
        try {
            pool.all.push_back(std::make_unique<Session>(*this, *loops_[index], index));
        } catch (...) {
            closeSocket(fd);
            return;
        }
        session = pool.all.back().get();
    } else {
        rejectBusy(fd, tls);
        closeSocket(fd);
        return;
    }

    std::shared_ptr<internal::TlsStream> stream;
    std::string peerIp;
    bool owned = false;  // the TcpConnection has the descriptor (and closes it)
    try {
        auto tcp = std::make_shared<TcpConnection>(*loops_[index], fd);
        owned = true;
        if (config_.maxConnectionsPerIp) {
            // "host:port": the host is everything before the last colon.
            const std::string& peer = tcp->peerAddress();
            peerIp = peer.substr(0, peer.rfind(':'));
            if (config_.ipv6NetworkIsOneIp)
                peerIp = internal::ipv6Network(std::move(peerIp));
            size_t& count = pool.perIp[peerIp];
            if (count >= config_.maxConnectionsPerIp) {
                peerIp.clear();
                rejectBusy(tcp->nativeHandle(), tls);
                tcp->close();
                pool.idle.emplace_back(session, loops_[index]->iteration());
                return;
            }
            ++count;
        }
        stream = std::make_shared<internal::TlsStream>(std::move(tcp),
                                                       tls ? std::atomic_load(&tls_->context) : internal::TlsContext{});
    } catch (...) {
        // TcpConnection owns (and closed) the descriptor once constructed;
        // before that it is still ours.
        if (!owned)
            closeSocket(fd);

        connectionClosed(index, peerIp);
        pool.idle.emplace_back(session, loops_[index]->iteration());
        return;
    }
    ++openConnections_;
    try {
        session->attach(std::move(stream), std::move(peerIp));
    } catch (...) {
        session->shutdown();
    }
}

void Server::dealAccept(socket_t fd, bool tls)
{
    const size_t target = nextAcceptLoop_++ % loops_.size();
    if (target == 0) {
        handleAccept(0, fd, tls);
        return;
    }
    // The socket belongs to no loop yet: the connection made on the target loop registers it there. A loop whose
    // task queue is full is skipped rather than the connection dropped.
    if (!loops_[target]->tryPost([this, target, fd, tls] { handleAccept(target, fd, tls); }))
        handleAccept(0, fd, tls);
}

void Server::scheduleIdleSweep(size_t index)
{
    if (config_.idleTrimSeconds <= 0)
        return;
    try {
        const uint64_t id = loops_[index]->addTimer(std::chrono::seconds(config_.idleTrimSeconds), [this, index] {
            for (const auto& session : sessionPools_[index]->all)
                session->trimIfIdle();
            scheduleIdleSweep(index);
        });
        if (sweepTimers_.size() <= index)
            sweepTimers_.resize(index + 1);
        sweepTimers_[index] = id;
    } catch (const std::exception&) {
        // Cannot happen once running: a timer's slot is free again before its
        // callback runs, and this re-arms from there.
        HTTP_LOG_WARN("idle sweep not scheduled: no timer slot");
    }
}

void Server::runLoop(size_t index)
{
    loops_[index]->run();
}

void Server::run(std::function<bool()> shouldStop, std::function<void()> onListening)
{
    if (!loops_.empty())
        throw std::logic_error("Server::run may only be called once");

    pool();
    running_.store(true, std::memory_order_relaxed);
    loops_.resize(config_.ioThreads);
    listeners_.resize(config_.ioThreads);
    tlsListeners_.resize(config_.ioThreads);
    sessionPools_.resize(config_.ioThreads);
    // Every loop listens for itself where the kernel deals the connections of a shared port to its listeners
    // (SO_REUSEPORT). Elsewhere -- Windows has no such thing: sockets sharing a port there do not share its
    // connections -- loop 0 has the one listener, and deals what it accepts to the loops in turn.
#ifdef _WIN32
    const bool perLoopListeners = config_.ioThreads == 1;
    const bool sharePort = false;  // an exclusive bind: a port that is taken is an error, not a silent second owner
#else
    const bool perLoopListeners = config_.reusePort || config_.ioThreads == 1;
    const bool sharePort = perLoopListeners && config_.reusePort;
#endif
    try {
        for (size_t i = 0; i < config_.ioThreads; ++i) {
            ownedLoops_.push_back(
                std::make_unique<IoLoop>(config_.reactorTaskCapacity, config_.reactorTimerCapacity));
            loops_[i] = ownedLoops_.back().get();
            sessionPools_[i] = std::make_unique<internal::SessionPool>();
            sessionPools_[i]->capacity = config_.maxConnectionsPerLoop;
            scheduleIdleSweep(i);
            if (!perLoopListeners && i != 0)
                continue;
            if (config_.httpEnabled) {
                listeners_[i] =
                    std::make_unique<TcpListener>(*loops_[i], config_.host, config_.port, sharePort);
                if (perLoopListeners)
                    listeners_[i]->asyncAccept([this, i](socket_t fd) { handleAccept(i, fd); });
                else
                    listeners_[i]->asyncAccept([this](socket_t fd) { dealAccept(fd, false); });
            }
            if (config_.tls) {
                tlsListeners_[i] =
                    std::make_unique<TcpListener>(*loops_[i], config_.host, config_.tls->port, sharePort);
                if (perLoopListeners)
                    tlsListeners_[i]->asyncAccept([this, i](socket_t fd) { handleAccept(i, fd, true); });
                else
                    tlsListeners_[i]->asyncAccept([this](socket_t fd) { dealAccept(fd, true); });
            }
        }
    } catch (...) {
        running_ = false;
        listeners_.clear();
        tlsListeners_.clear();
        throw;
    }

    loopsReady_.store(true, std::memory_order_release);
    if (onListening)
        onListening();
    const size_t workers = config_.workerThreads ? config_.workerThreads : 2;
    if (config_.reactorTaskCapacity < config_.workerQueueCapacity + workers)
        HTTP_LOG_WARN(
            "reactorTaskCapacity (%zu) is below workerQueueCapacity + workers (%zu): completions "
            "posted back to a loop can be refused",
            config_.reactorTaskCapacity, config_.workerQueueCapacity + workers);

    if (config_.httpEnabled)
        HTTP_LOG_INFO("HTTP listening on %s:%u with %u I/O thread(s)", config_.host.c_str(),
                      config_.port, config_.ioThreads);

    if (config_.tls)
        HTTP_LOG_INFO("HTTPS listening on %s:%u with %u I/O thread(s)", config_.host.c_str(),
                      config_.tls->port, config_.ioThreads);

    try {
        for (size_t index = 0; index < config_.ioThreads; ++index)
            threads_.emplace_back([this, index] { runLoop(index); });
    } catch (...) {
        for (size_t index = 0; index < threads_.size(); ++index)
            loops_[index]->postControl([this, index] { loops_[index]->stop(); });
        for (auto& thread : threads_)
            thread.join();

        running_ = false;
        throw;
    }
    std::exception_ptr controlFailure;
    {
        std::unique_lock<std::mutex> lock(stopMutex_);
        while (running_) {
            // Poll only when a shouldStop callback has to be asked; otherwise sleep until stop().
            if (shouldStop)
                stopCv_.wait_for(lock, std::chrono::milliseconds(100));
            else
                stopCv_.wait(lock);
            try {
                if (shouldStop && shouldStop())
                    running_ = false;
            } catch (...) {
                controlFailure = std::current_exception();
                running_ = false;
            }
        }
    }
    for (size_t index = 0; index < loops_.size(); ++index) {
        loops_[index]->postControl([this, index] {
            if (listeners_[index])
                listeners_[index]->close();

            if (tlsListeners_[index])
                tlsListeners_[index]->close();
            {
                std::lock_guard<std::mutex> lock(stopMutex_);
                ++closedListeners_;
            }
            stopCv_.notify_all();
        });
    }
    {
        std::unique_lock<std::mutex> lock(stopMutex_);
        stopCv_.wait(lock, [this] { return closedListeners_ == loops_.size(); });
    }
    pool_->shutdown();
    for (size_t index = 0; index < loops_.size(); ++index) {
        loops_[index]->postControl([this, index] {
            for (auto& session : sessionPools_[index]->all)
                session->shutdown();

            loops_[index]->stop();
        });
    }
    for (auto& t : threads_) {
        if (t.joinable())
            t.join();
    }
    // The pools -- and with them every buffer block a Session still held --
    // go with the loops that owned them; nothing runs on those now.
    sessionPools_.clear();
    if (controlFailure)
        std::rethrow_exception(controlFailure);
}

void Server::attach(IoLoop& loop)
{
    attach(loop, 0, 0);
}

void Server::attach(IoLoop& loop, unsigned helpers, size_t localConnections)
{
    if (!loops_.empty())
        throw std::logic_error("a Server is run or attached once");
    attached_ = true;
    helpers_ = helpers;
    localConnections_ = localConnections;
    running_.store(true, std::memory_order_relaxed);
    // Sized once: a helper's thread reads its own entries while loop 0 fills in the next helper's.
    loops_.assign(1 + helpers, nullptr);
    loops_[0] = &loop;
    sweepTimers_.assign(1 + helpers, 0);
    listeners_.resize(1);
    tlsListeners_.resize(1);
    sessionPools_.resize(1 + helpers);
    sessionPools_[0] = std::make_unique<internal::SessionPool>();
    sessionPools_[0]->capacity = config_.maxConnectionsPerLoop;
    try {
        if (config_.httpEnabled) {
            listeners_[0] = std::make_unique<TcpListener>(loop, config_.host, config_.port, config_.reusePort);
            listeners_[0]->asyncAccept([this](socket_t fd) { attachedAccept(fd, false); });
        }
        if (config_.tls) {
            tlsListeners_[0] = std::make_unique<TcpListener>(loop, config_.host, config_.tls->port, config_.reusePort);
            tlsListeners_[0]->asyncAccept([this](socket_t fd) { attachedAccept(fd, true); });
        }
    } catch (...) {
        running_ = false;
        listeners_.clear();
        tlsListeners_.clear();
        sessionPools_.clear();
        loops_.clear();
        throw;
    }
    scheduleIdleSweep(0);
    loopsReady_.store(true, std::memory_order_release);
}

void Server::attachedAccept(socket_t fd, bool tls)
{
    const internal::SessionPool& local = *sessionPools_[0];
    if (helpers_ == 0 || local.all.size() - local.idle.size() < localConnections_) {
        handleAccept(0, fd, tls);
        return;
    }
    const size_t target = 1 + nextAcceptLoop_++ % helpers_;
    if (!loops_[target]) {
        try {
            startHelper(target);
        } catch (...) {
            handleAccept(0, fd, tls);
            return;
        }
    }
    ++openConnections_;
    if (!loops_[target]->tryPost([this, target, fd, tls] {
            handleAccept(target, fd, tls);
            connectionEnded();
        })) {
        handleAccept(0, fd, tls);
        connectionEnded();
    }
}

void Server::startHelper(size_t index)
{
    auto loop = std::make_unique<IoLoop>(config_.reactorTaskCapacity, config_.reactorTimerCapacity);
    sessionPools_[index] = std::make_unique<internal::SessionPool>();
    sessionPools_[index]->capacity = config_.maxConnectionsPerLoop;
    loops_[index] = loop.get();
    ownedLoops_.push_back(std::move(loop));
    scheduleIdleSweep(index);
    try {
        threads_.emplace_back([this, index] { runLoop(index); });
    } catch (...) {
        ownedLoops_.pop_back();
        loops_[index] = nullptr;
        sessionPools_[index].reset();
        throw;
    }
}

void Server::detach()
{
    if (!attached_ || !running_)
        return;
    running_ = false;
    if (!sweepTimers_.empty() && sweepTimers_[0])
        loops_[0]->cancelTimer(sweepTimers_[0]);
    // Destroyed, not only closed: the caller's loop may be gone before this Server is.
    listeners_[0].reset();
    tlsListeners_[0].reset();
    for (auto& session : sessionPools_[0]->all)
        session->shutdown();
    // The helpers close their connections on their own threads, and stop.
    for (size_t index = 1; index < loops_.size(); ++index) {
        if (!loops_[index])
            continue;
        loops_[index]->postControl([this, index] {
            if (sweepTimers_[index])
                loops_[index]->cancelTimer(sweepTimers_[index]);
            for (auto& session : sessionPools_[index]->all)
                session->shutdown();
            loops_[index]->stop();
        });
    }
    for (auto& t : threads_)
        if (t.joinable())
            t.join();
    threads_.clear();
    for (size_t index = 1; index < sessionPools_.size(); ++index)
        sessionPools_[index].reset();
    if (pool_)
        pool_->shutdown();
}

uint16_t Server::boundPort() const
{
    for (const auto& l : listeners_)
        if (l)
            return l->localPort();
    return 0;
}

uint16_t Server::boundTlsPort() const
{
    for (const auto& l : tlsListeners_)
        if (l)
            return l->localPort();
    return 0;
}

Server::Stats Server::stats() const
{
    Stats result;
    result.retainedBytes = retainedBytes_.load(std::memory_order_relaxed);
    if (loopsReady_.load(std::memory_order_acquire)) {
        for (const auto& loop : loops_) {
            if (!loop)
                continue;  // a helper of attach() not started
            result.reactorTasksFailed += loop->failedTasks();
            result.reactorTasksRejected += loop->rejectedTasks();
            result.reactorQueueDepth += loop->pendingTasks();
        }
    }
    std::lock_guard<std::mutex> lock(poolMutex_);
    if (pool_) {
        result.workerTasksFailed = pool_->failedTasks();
        result.workerTasksRejected = pool_->rejectedTasks();
        result.workerQueueDepth = pool_->pendingTasks();
    }
    return result;
}

void Server::stop()
{
    {
        // Under the lock: run() may sit in an untimed wait, and must not miss this.
        std::lock_guard<std::mutex> lock(stopMutex_);
        if (!running_.exchange(false))
            return;
    }
    stopCv_.notify_all();
}

}  // namespace http
