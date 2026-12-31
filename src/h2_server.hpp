// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The server's side of one HTTP/2 connection (RFC 9113): frames in, frames out, the streams, flow control and
// HPACK. It knows no socket: bytes come in through receive(), go out by being appended to a string the host
// flushes, and a complete request goes to the host to be routed. The Session in server.cpp is the host for a real
// connection; the fuzz target is another.
//
// Each stream has its own HttpRequest, HttpResponse and HttpContext, so a handler sees what it sees on HTTP/1.1.
// Streams are pooled with the connection, which is pooled with its Session: a warm connection allocates nothing
// per request.
#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include "http/http_context.hpp"
#include "http/internal/h2_frame.hpp"
#include "http/internal/hpack.hpp"
#include "http/server.hpp"
#include "http/streaming_connection.hpp"

namespace http::internal {

class H2ServerConnection;

struct H2Stream
{
    explicit H2Stream(H2ServerConnection& owner, BufferPool& pool);

    H2ServerConnection& connection;
    uint32_t id = 0;
    /// Bumped each time the stream is used again: tells a late `done` from a current one.
    uint64_t generation = 0;
    bool active = false;          ///< in the connection's table (open or half closed)
    bool remoteClosed = false;    ///< the peer's END_STREAM has arrived
    bool dispatched = false;      ///< handed to the host
    bool handlerPending = false;  ///< a handler holds the context and has not called done
    bool detached = false;        ///< no longer part of the connection; waits for done
    bool headersSent = false;     ///< the response head is out
    bool localClosed = false;     ///< our END_STREAM is out (or queued in the output)
    bool queued = false;          ///< in the send queue
    int64_t sendWindow = 0;
    int64_t receiveWindow = 0;
    uint32_t unacknowledged = 0;  ///< received since our last WINDOW_UPDATE for this stream
    int64_t expectedLength = -1;  ///< the request's content-length, -1 when it has none
    uint64_t receivedLength = 0;
    size_t bodyOffset = 0;  ///< bytes of the response body already framed

    HttpRequest request;
    HttpResponse response;
    HttpContext context;
    std::vector<std::pair<std::string, std::string>> routeParams;

    // A streaming response (Server::onStream): the chunk being framed, and whether close() asked for the end.
    std::shared_ptr<StreamingConnection> streaming;
    std::string chunk;
    bool streamEnding = false;
    // The same for a handler's HttpResponse::stream, whose writes add to the chunk while it is being framed.
    std::shared_ptr<ResponseStream> body;
    bool bodyWaited = false;  ///< its writer was told that bytes wait: it hears when they are framed
    bool streamed() const { return streaming || body; }
};

class H2ServerHost
{
public:
    /// A complete request on `stream`: route it. The host answers through respond() or beginStreaming(), now or
    /// later.
    virtual void h2Dispatch(H2Stream& stream) = 0;
    /// Output was appended outside receive(): hand it to the socket.
    virtual void h2Flush() = 0;
    /// A handler of a stream that had left the connection called done.
    virtual void h2HandlerReleased() = 0;

protected:
    ~H2ServerHost() = default;
};

class H2ServerConnection
{
public:
    H2ServerConnection(H2ServerHost& host, const ServerConfig& config, BufferPool& pool);
    ~H2ServerConnection();

    /// Begins a connection: our SETTINGS go to `out`. `peerAddress` and `loop` are what each stream's context reports.
    void start(std::string& out, const std::string& peerAddress, IoLoop* loop);

    /// Works through `input` (from the client's preface on). `consumed` is what was used; the rest is an
    /// incomplete frame to be given again with more. False once the connection must close: a GOAWAY is in the
    /// output, and nothing more is read.
    bool receive(std::string_view input, size_t& consumed);

    /// Runs a route's handler for `stream`, with a `done` that answers.
    void callHandler(H2Stream& stream, const Handler& handler);
    /// The handler of `stream` answered: its response goes out.
    void respond(H2Stream& stream);
    /// A done for `stream`: answers, or recycles a detached stream.
    void handlerDone(H2Stream& stream, uint64_t generation);
    /// The head of a streaming response: what the handler set on the context, with no length and no end.
    void beginStreaming(H2Stream& stream);
    bool streamWrite(H2Stream& stream, std::string_view data);
    bool streamWriteString(H2Stream& stream, std::string& data);
    /// What a handler's ResponseStream asks for.
    size_t bodyControl(H2Stream& stream, ResponseStream::Control what, std::string_view data);
    void streamClose(H2Stream& stream);

    /// The socket took the output: more DATA may follow.
    void onWritable();
    /// Asks the peer to open no more streams (GOAWAY, NO_ERROR); finished() once the open ones are done.
    void goAway();
    /// The connection is gone. Streams whose handler has not called done leave it and stay out of the pool until
    /// it does (h2HandlerReleased); streaming responses hear onClose.
    void shutdown();
    /// Frees what grew past `maxBytes` while serving; returns what is kept.
    size_t trim(size_t maxBytes);

    size_t pendingHandlers() const { return pendingHandlers_; }
    size_t activeStreams() const { return active_.size(); }
    /// No stream is open and no header block is half read: trim(0) loses nothing.
    bool idle() const { return active_.empty() && !continuationStream_; }
    /// The output is large: stop reading until the socket has taken it.
    bool backlogged() const { return out_ && out_->size() > kReadPauseBytes; }
    /// The GOAWAY is out and no stream is left.
    bool finished() const { return goingAway_ && active_.empty(); }
    bool closing() const { return failed_; }

private:
    static constexpr size_t kOutputHighWater = 256 * 1024;
    static constexpr size_t kReadPauseBytes = 1024 * 1024;

    bool handleFrame(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onData(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onHeaders(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onContinuation(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onSettings(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onWindowUpdate(const h2::FrameHeader& frame, const unsigned char* payload);
    bool onRstStream(const h2::FrameHeader& frame, const unsigned char* payload);
    bool headerBlockDone(uint32_t streamId, const unsigned char* block, size_t length, bool endStream,
                         bool selfDependent);
    /// Checks the decoded request and fills the stream's HttpRequest: 0, or -1 for a malformed request, or the
    /// status to answer with.
    int buildRequest(H2Stream& stream);
    void requestComplete(H2Stream& stream);

    bool connectionError(h2::Error error, std::string_view why = {});
    void streamError(H2Stream& stream, h2::Error error);
    void streamErrorId(uint32_t id, h2::Error error);
    /// Answers `stream` itself, with no handler (400, 413, 431, 503).
    void answer(H2Stream& stream, int status);
    H2Stream* find(uint32_t id) const;
    H2Stream* acquire(uint32_t id);
    void closeStream(H2Stream& stream);
    void recycle(H2Stream& stream);
    void writeHeaders(H2Stream& stream, bool endStream, bool withContentLength);
    /// Our END_STREAM is out: the stream closes, with RST_STREAM(NO_ERROR) if the request is not finished.
    void finishLocal(H2Stream& stream);
    void beginBody(H2Stream& stream, bool hasBody);
    void bodyDrained(H2Stream& stream);
    void enqueue(H2Stream& stream);
    void pump();
    void flushIfOutside();
    /// Counts a frame of a kind a flood is made of; false (GOAWAY) past the budget for a second.
    bool spend(uint32_t& counter, uint32_t budget);

    H2ServerHost& host_;
    const ServerConfig& config_;
    BufferPool& pool_;
    std::string* out_ = nullptr;
    const std::string* peerAddress_ = nullptr;
    IoLoop* loop_ = nullptr;

    hpack::Decoder decoder_;
    hpack::Encoder encoder_;
    std::vector<hpack::Field> fields_;
    std::string headerBlock_;  ///< a header block that spans CONTINUATION frames
    size_t headerBlockFrames_ = 0;  ///< bytes of the frames it came in, headers included
    bool continuationSelfDependent_ = false;
    std::string scratch_;  ///< headers decoded only to keep the table in step (refused streams, trailers)
    std::string headOut_;  ///< a response's header block, before it is framed

    std::vector<std::unique_ptr<H2Stream>> streams_;  ///< every stream object this connection made
    std::vector<H2Stream*> free_;
    std::vector<H2Stream*> active_;
    std::vector<H2Stream*> sendQueue_;
    size_t pendingHandlers_ = 0;
    size_t detachedStreams_ = 0;

    bool prefaceDone_ = false;
    bool settingsSeen_ = false;
    bool failed_ = false;
    bool goingAway_ = false;
    bool inReceive_ = false;
    uint32_t lastPeerStream_ = 0;
    uint32_t continuationStream_ = 0;  ///< a header block is open on this stream
    bool continuationEndStream_ = false;

    // The peer's settings.
    uint32_t peerInitialWindow_ = h2::kDefaultWindow;
    uint32_t peerMaxFrameSize_ = h2::kDefaultMaxFrameSize;
    int64_t sendWindow_ = h2::kDefaultWindow;
    // Ours.
    uint32_t initialWindow_;
    int64_t receiveWindow_ = h2::kDefaultWindow;
    uint64_t connectionUnacknowledged_ = 0;
    uint32_t connectionWindow_;

    // Flood budgets, per second.
    std::chrono::steady_clock::time_point budgetStart_{};
    uint32_t resets_ = 0;    ///< streams the peer reset, or we refused
    uint32_t control_ = 0;   ///< SETTINGS and PING, which we must answer
    uint32_t empty_ = 0;     ///< frames that carry nothing: empty DATA, CONTINUATION, unknown types
};

}  // namespace http::internal
