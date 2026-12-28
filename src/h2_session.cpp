// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/h2_session.hpp"

#include <algorithm>
#include <charconv>

#include "h2_server.hpp"

namespace http
{

// ---- the server's side --------------------------------------------------------------------------------------------

struct H2ServerSession::Impl final : internal::H2ServerHost, std::enable_shared_from_this<Impl>
{
    Impl(const ServerConfig& config, BufferPool& pool, const Router& routes, std::string address, Write writeFunction)
        : router(routes), peerAddress(std::move(address)), write(std::move(writeFunction)), connection(*this, config, pool)
    {
    }

    void h2Dispatch(internal::H2Stream& stream) override
    {
        auto& params = stream.routeParams;
        params.clear();
        if (const Handler* handler = router.match(stream.request.method, stream.request.path, params)) {
            stream.context.setRouteParams(std::move(params));
            params.clear();
            connection.callHandler(stream, *handler);
            return;
        }
        stream.context.status(404).text("Not Found");
        connection.respond(stream);
    }
    void h2Flush() override
    {
        if (!receiving)
            flush();
    }
    void h2HandlerReleased() override
    {
        if (!write && connection.pendingHandlers() == 0)
            self.reset();  // may destroy this
    }
    void flush()
    {
        if (out.empty() || !write)
            return;
        // The write function may come back here through a response: it finds an empty buffer.
        std::string sending;
        sending.swap(out);
        write(sending);
        if (out.empty()) {
            sending.clear();
            out.swap(sending);  // keep the storage
        }
    }

    const Router& router;
    std::string peerAddress;
    Write write;  ///< null once the session is gone
    std::string in, out;
    bool receiving = false;
    internal::H2ServerConnection connection;
    std::shared_ptr<Impl> self;  ///< holds this while handlers are out after the session is gone
};

H2ServerSession::H2ServerSession(const ServerConfig& config, BufferPool& pool, const Router& router, IoLoop& loop,
                                 std::string peerAddress, Write write)
    : impl_(std::make_shared<Impl>(config, pool, router, std::move(peerAddress), std::move(write)))
{
    impl_->connection.start(impl_->out, impl_->peerAddress, &loop);
    impl_->flush();
}

H2ServerSession::~H2ServerSession()
{
    const auto impl = std::move(impl_);
    impl->write = nullptr;
    impl->connection.shutdown();
    if (impl->connection.pendingHandlers() != 0)
        impl->self = impl;
}

bool H2ServerSession::receive(std::string_view data)
{
    const auto impl = impl_;  // a handler may end the session
    Impl& s = *impl;
    std::string_view input = data;
    if (!s.in.empty()) {
        s.in.append(data);
        input = s.in;
    }
    std::size_t consumed = 0;
    s.receiving = true;
    const bool open = s.connection.receive(input, consumed);
    s.receiving = false;
    if (s.in.empty())
        s.in.assign(input.substr(consumed));
    else
        s.in.erase(0, consumed);
    s.flush();
    return open && !s.connection.finished();
}

void H2ServerSession::writable()
{
    const auto impl = impl_;
    impl->connection.onWritable();
    impl->flush();
}

// ---- the client's side --------------------------------------------------------------------------------------------

namespace
{

constexpr std::uint32_t kStreamWindow = 4u << 20;
constexpr std::uint32_t kConnectionWindow = 16u << 20;
constexpr std::size_t kMaxHeaderBlock = 256 * 1024;

}  // namespace

H2ClientSession::H2ClientSession(Write write) : write_(std::move(write))
{
    out_ = h2::kPreface;
    h2::putFrameHeader(out_, 2 * 6, h2::FrameType::Settings, 0, 0);
    h2::putSetting(out_, h2::Setting::EnablePush, 0);
    h2::putSetting(out_, h2::Setting::InitialWindowSize, kStreamWindow);
    h2::putFrameHeader(out_, 4, h2::FrameType::WindowUpdate, 0, 0);
    h2::put32(out_, kConnectionWindow - h2::kDefaultWindow);
}

void H2ClientSession::flush()
{
    if (receiving_ || out_.empty())
        return;
    std::string sending;
    sending.swap(out_);
    write_(sending);
    if (out_.empty()) {
        sending.clear();
        out_.swap(sending);
    }
}

std::uint32_t H2ClientSession::request(Request request, Handlers handlers)
{
    if (goingAway_ || !error_.empty() || next_ > h2::kMaxWindow)
        return 0;
    const std::uint32_t id = next_;
    next_ += 2;
    std::string block;
    encoder_.begin(block);
    encoder_.header(block, ":method", request.method);
    encoder_.header(block, ":scheme", request.scheme);
    encoder_.header(block, ":authority", request.authority);
    encoder_.header(block, ":path", request.path);
    for (const auto& [name, value] : request.headers)
        encoder_.header(block, name, value);
    if (!request.body.empty())
        encoder_.header(block, "content-length", std::to_string(request.body.size()));
    const bool ends = request.body.empty();
    for (std::size_t at = 0; at == 0 || at < block.size();) {
        const std::size_t size = std::min<std::size_t>(block.size() - at, maxFrame_);
        const bool last = at + size == block.size();
        h2::putFrameHeader(out_, static_cast<std::uint32_t>(size),
                           at ? h2::FrameType::Continuation : h2::FrameType::Headers,
                           static_cast<std::uint8_t>((last ? h2::kEndHeaders : 0) | (!at && ends ? h2::kEndStream : 0)), id);
        out_.append(block, at, size);
        at += size;
    }
    Stream& stream = streams_[id];
    stream.handlers = std::move(handlers);
    stream.sendWindow = initialWindow_;
    stream.unsent = std::move(request.body);
    if (!ends)
        pump(id, stream);
    flush();
    return id;
}

void H2ClientSession::pump(std::uint32_t id, Stream& stream)
{
    std::size_t at = 0;
    while (at < stream.unsent.size() && stream.sendWindow > 0 && sendWindow_ > 0) {
        const std::size_t size = std::min({stream.unsent.size() - at, std::size_t(maxFrame_),
                                           std::size_t(stream.sendWindow), std::size_t(sendWindow_)});
        const bool last = at + size == stream.unsent.size();
        h2::putFrameHeader(out_, static_cast<std::uint32_t>(size), h2::FrameType::Data,
                           last ? static_cast<std::uint8_t>(h2::kEndStream) : std::uint8_t(0), id);
        out_.append(stream.unsent, at, size);
        at += size;
        stream.sendWindow -= std::int64_t(size);
        sendWindow_ -= std::int64_t(size);
    }
    stream.unsent.erase(0, at);
    if (stream.unsent.empty())
        stream.unsent.shrink_to_fit();
}

void H2ClientSession::cancel(std::uint32_t id)
{
    if (streams_.erase(id) && error_.empty()) {
        h2::putRstStream(out_, id, h2::Error::Cancel);
        flush();
    }
}

void H2ClientSession::finish(std::uint32_t id, std::string_view error)
{
    const auto it = streams_.find(id);
    if (it == streams_.end())
        return;
    const auto onEnd = std::move(it->second.handlers.onEnd);
    streams_.erase(it);
    if (onEnd)
        onEnd(error);
}

void H2ClientSession::lost(std::string_view error)
{
    if (error_.empty())
        error_ = error.empty() ? "the connection was lost" : std::string(error);
    while (!streams_.empty())
        finish(streams_.begin()->first, error_);
}

bool H2ClientSession::fail(h2::Error code, std::string text)
{
    h2::putFrameHeader(out_, 8, h2::FrameType::Goaway, 0, 0);
    h2::put32(out_, 0);
    h2::put32(out_, static_cast<std::uint32_t>(code));
    lost("HTTP/2: " + text);
    return false;
}

bool H2ClientSession::receive(std::string_view data)
{
    if (!error_.empty())
        return false;
    std::string_view input = data;
    if (!in_.empty()) {
        in_.append(data);
        input = in_;
    }
    receiving_ = true;
    bool open = true;
    std::size_t at = 0;
    while (open && input.size() - at >= h2::kFrameHeaderSize) {
        const h2::FrameHeader header = h2::parseFrameHeader(reinterpret_cast<const unsigned char*>(input.data()) + at);
        if (header.length > h2::kDefaultMaxFrameSize) {
            open = fail(h2::Error::FrameSizeError, "a frame larger than allowed");
            break;
        }
        if (input.size() - at < h2::kFrameHeaderSize + header.length)
            break;
        open = frame(header, input.substr(at + h2::kFrameHeaderSize, header.length));
        at += h2::kFrameHeaderSize + header.length;
    }
    if (in_.empty())
        in_.assign(input.substr(at));
    else
        in_.erase(0, at);
    receiving_ = false;
    flush();
    return open;
}

bool H2ClientSession::frame(const h2::FrameHeader& header, std::string_view payload)
{
    const auto* p = reinterpret_cast<const unsigned char*>(payload.data());
    if (blockStream_ && (header.type != h2::FrameType::Continuation || header.stream != blockStream_))
        return fail(h2::Error::ProtocolError, "a header block was interrupted");
    // Padding, of DATA and HEADERS.
    if ((header.type == h2::FrameType::Data || header.type == h2::FrameType::Headers) && (header.flags & h2::kPadded)) {
        if (payload.empty() || std::size_t(p[0]) + 1 > payload.size())
            return fail(h2::Error::ProtocolError, "bad padding");
        payload = payload.substr(1, payload.size() - 1 - p[0]);
        p = reinterpret_cast<const unsigned char*>(payload.data());
    }
    const auto it = streams_.find(header.stream);
    switch (header.type) {
    case h2::FrameType::Data: {
        unacknowledged_ += header.length;
        if (unacknowledged_ >= kConnectionWindow / 2) {
            h2::putFrameHeader(out_, 4, h2::FrameType::WindowUpdate, 0, 0);
            h2::put32(out_, unacknowledged_);
            unacknowledged_ = 0;
        }
        if (it == streams_.end())
            return true;  // cancelled
        if (!it->second.headSeen)
            return fail(h2::Error::ProtocolError, "a body before its head");
        it->second.unacknowledged += header.length;
        if (it->second.unacknowledged >= kStreamWindow / 2 && !(header.flags & h2::kEndStream)) {
            h2::putFrameHeader(out_, 4, h2::FrameType::WindowUpdate, 0, header.stream);
            h2::put32(out_, it->second.unacknowledged);
            it->second.unacknowledged = 0;
        }
        if (!payload.empty() && it->second.handlers.onBody) {
            const auto onBody = it->second.handlers.onBody;  // the handler may cancel its own request
            onBody(payload);
        }
        if (header.flags & h2::kEndStream)
            finish(header.stream, {});
        return true;
    }
    case h2::FrameType::Headers:
        if (header.flags & h2::kPriority) {
            if (payload.size() < 5)
                return fail(h2::Error::FrameSizeError, "a short HEADERS frame");
            payload.remove_prefix(5);
        }
        block_.assign(payload);
        blockStream_ = header.stream;
        blockEnds_ = (header.flags & h2::kEndStream) != 0;
        break;
    case h2::FrameType::Continuation:
        if (!blockStream_ || block_.size() + payload.size() > kMaxHeaderBlock)
            return fail(h2::Error::ProtocolError, "an unexpected CONTINUATION frame");
        block_.append(payload);
        break;
    case h2::FrameType::RstStream:
        if (payload.size() != 4)
            return fail(h2::Error::FrameSizeError, "a bad RST_STREAM frame");
        finish(header.stream, "the server reset the stream (" + std::to_string(h2::read32(p)) + ")");
        return true;
    case h2::FrameType::Settings:
        if (header.flags & h2::kAck)
            return true;
        if (payload.size() % 6)
            return fail(h2::Error::FrameSizeError, "a bad SETTINGS frame");
        for (std::size_t i = 0; i < payload.size(); i += 6) {
            const std::uint32_t value = h2::read32(p + i + 2);
            switch (static_cast<h2::Setting>(p[i] << 8 | p[i + 1])) {
            case h2::Setting::HeaderTableSize: encoder_.setPeerTableSize(value); break;
            case h2::Setting::InitialWindowSize:
                if (value > h2::kMaxWindow)
                    return fail(h2::Error::FlowControlError, "a window too large");
                for (auto& [id, stream] : streams_) {
                    stream.sendWindow += std::int64_t(value) - initialWindow_;
                    (void)id;
                }
                initialWindow_ = value;
                break;
            case h2::Setting::MaxFrameSize:
                maxFrame_ = std::clamp(value, h2::kDefaultMaxFrameSize, h2::kMaxMaxFrameSize);
                break;
            default: break;
            }
        }
        h2::putFrameHeader(out_, 0, h2::FrameType::Settings, h2::kAck, 0);
        for (auto& [id, stream] : streams_)
            pump(id, stream);
        return true;
    case h2::FrameType::Ping:
        if (payload.size() != 8)
            return fail(h2::Error::FrameSizeError, "a bad PING frame");
        if (!(header.flags & h2::kAck)) {
            h2::putFrameHeader(out_, 8, h2::FrameType::Ping, h2::kAck, 0);
            out_.append(payload);
        }
        return true;
    case h2::FrameType::Goaway: {
        if (payload.size() < 8)
            return fail(h2::Error::FrameSizeError, "a bad GOAWAY frame");
        goingAway_ = true;
        const std::uint32_t last = h2::read32(p) & h2::kMaxWindow;
        for (auto s = streams_.upper_bound(last); s != streams_.end(); s = streams_.upper_bound(last))
            finish(s->first, "the server is going away");
        return true;
    }
    case h2::FrameType::WindowUpdate: {
        if (payload.size() != 4)
            return fail(h2::Error::FrameSizeError, "a bad WINDOW_UPDATE frame");
        const std::uint32_t more = h2::read32(p) & h2::kMaxWindow;
        if (header.stream == 0) {
            sendWindow_ += more;
            for (auto& [id, stream] : streams_)
                pump(id, stream);
        } else if (it != streams_.end()) {
            it->second.sendWindow += more;
            pump(header.stream, it->second);
        }
        return true;
    }
    case h2::FrameType::PushPromise: return fail(h2::Error::ProtocolError, "a push that was refused");
    default: return true;
    }
    if (!(header.flags & h2::kEndHeaders))
        return true;
    const std::uint32_t id = blockStream_;
    blockStream_ = 0;
    return headers(id, blockEnds_);
}

bool H2ClientSession::headers(std::uint32_t id, bool end)
{
    text_.clear();
    // Decoded also for a cancelled request: the table must stay in step.
    if (decoder_.decode(reinterpret_cast<const std::uint8_t*>(block_.data()), block_.size(), text_, fields_,
                        kMaxHeaderBlock) == hpack::Decoder::Result::Error)
        return fail(h2::Error::CompressionError, "a bad header block");
    const auto it = streams_.find(id);
    if (it == streams_.end())
        return true;
    if (!it->second.headSeen) {
        int status = 0;
        Headers list;
        for (const hpack::Field& f : fields_) {
            const std::string_view name(text_.data() + f.nameOffset, f.nameLength),
                value(text_.data() + f.valueOffset, f.valueLength);
            if (name == ":status")
                std::from_chars(value.data(), value.data() + value.size(), status);
            else
                list.emplace_back(name, value);
        }
        if (status < 100)
            return fail(h2::Error::ProtocolError, "a response without a status");
        if (status < 200)
            return true;  // an interim response
        it->second.headSeen = true;
        if (it->second.handlers.onHead) {
            const auto onHead = it->second.handlers.onHead;
            onHead(status, list);
        }
    }
    if (end)
        finish(id, {});
    return true;
}

}  // namespace http
