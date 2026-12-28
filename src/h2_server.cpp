// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "h2_server.hpp"

#include <algorithm>
#include <cstring>

#include "http/http_parser.hpp"

namespace http::internal {

namespace {

// A header block, as received, may be this much larger than the header list limit before the connection is
// refused: HPACK makes a block smaller than its list, so a block past it only carries a list that is larger still.
constexpr size_t kHeaderBlockSlack = 16 * 1024;
// The connection's receive window: what the peer may send ahead, over all its streams.
constexpr uint32_t kConnectionWindow = 16 * 1024 * 1024;

int wireStatus(int status)
{
    return status >= 200 && status <= 999 ? status : 500;
}

std::string_view responseBody(const HttpResponse& response)
{
    return response.pooledBody.empty() ? std::string_view(response.body) : response.pooledBody.view();
}

bool isLowerToken(std::string_view name)
{
    if (!isHeaderName(name))
        return false;
    for (const char c : name)
        if (c >= 'A' && c <= 'Z')
            return false;
    return true;
}

// RFC 9113 §8.2.1: no NUL, CR or LF, and no leading or trailing space or tab.
bool isFieldValue(std::string_view value)
{
    for (const char c : value)
        if (c == '\0' || c == '\r' || c == '\n')
            return false;
    if (!value.empty()) {
        const char first = value.front();
        const char last = value.back();
        if (first == ' ' || first == '\t' || last == ' ' || last == '\t')
            return false;
    }
    return true;
}

bool parseLength(std::string_view text, int64_t& value)
{
    if (text.empty() || text.size() > 18)
        return false;
    int64_t result = 0;
    for (const char c : text) {
        if (c < '0' || c > '9')
            return false;
        result = result * 10 + (c - '0');
    }
    value = result;
    return true;
}

int hexValue(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// The same rule as the HTTP/1.1 parser's for a request target: no controls or space, and every '%' a well-formed
// escape other than %00.
bool isTarget(std::string_view target)
{
    for (size_t i = 0; i < target.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(target[i]);
        if (c <= 0x20 || c == 0x7f)
            return false;
        if (c == '%') {
            if (target.size() - i < 3)
                return false;
            const int high = hexValue(target[i + 1]);
            const int low = hexValue(target[i + 2]);
            if (high < 0 || low < 0 || (high == 0 && low == 0))
                return false;
            i += 2;
        }
    }
    return true;
}

}  // namespace

H2Stream::H2Stream(H2ServerConnection& owner, BufferPool& pool)
    : connection(owner), context(request, response)
{
    request.body = Buffer(pool);
}

H2ServerConnection::H2ServerConnection(H2ServerHost& host, const ServerConfig& config, BufferPool& pool)
    : host_(host),
      config_(config),
      pool_(pool),
      initialWindow_(std::min<uint32_t>(std::max<uint32_t>(config.http2InitialWindowSize, h2::kDefaultWindow),
                                        h2::kMaxWindow)),
      connectionWindow_(std::max(kConnectionWindow, initialWindow_))
{}

H2ServerConnection::~H2ServerConnection() = default;

void H2ServerConnection::start(std::string& out, const std::string& peerAddress, IoLoop* loop)
{
    out_ = &out;
    peerAddress_ = &peerAddress;
    loop_ = loop;
    decoder_.reset();
    encoder_.reset();
    headerBlock_.clear();
    headerBlockFrames_ = 0;
    continuationSelfDependent_ = false;
    sendQueue_.clear();
    prefaceDone_ = false;
    settingsSeen_ = false;
    failed_ = false;
    goingAway_ = false;
    inReceive_ = false;
    lastPeerStream_ = 0;
    continuationStream_ = 0;
    continuationEndStream_ = false;
    peerInitialWindow_ = h2::kDefaultWindow;
    peerMaxFrameSize_ = h2::kDefaultMaxFrameSize;
    sendWindow_ = h2::kDefaultWindow;
    receiveWindow_ = connectionWindow_;
    connectionUnacknowledged_ = 0;
    budgetStart_ = {};
    resets_ = control_ = empty_ = 0;

    h2::putFrameHeader(out, 4 * 6, h2::FrameType::Settings, 0, 0);
    h2::putSetting(out, h2::Setting::EnablePush, 0);
    h2::putSetting(out, h2::Setting::MaxConcurrentStreams, config_.http2MaxConcurrentStreams);
    h2::putSetting(out, h2::Setting::InitialWindowSize, initialWindow_);
    h2::putSetting(out, h2::Setting::MaxHeaderListSize, static_cast<uint32_t>(config_.maxHeaderBytes));
    h2::putWindowUpdate(out, 0, connectionWindow_ - h2::kDefaultWindow);
}

bool H2ServerConnection::receive(std::string_view input, size_t& consumed)
{
    consumed = 0;
    if (failed_) {
        consumed = input.size();
        return false;
    }
    inReceive_ = true;
    const auto* bytes = reinterpret_cast<const unsigned char*>(input.data());
    for (;;) {
        if (!prefaceDone_) {
            const size_t n = std::min(input.size(), h2::kPreface.size());
            if (input.substr(0, n) != h2::kPreface.substr(0, n)) {
                connectionError(h2::Error::ProtocolError, "bad preface");
                break;
            }
            if (n < h2::kPreface.size())
                break;
            consumed = n;
            prefaceDone_ = true;
        }
        const size_t left = input.size() - consumed;
        if (left < h2::kFrameHeaderSize)
            break;
        const h2::FrameHeader frame = h2::parseFrameHeader(bytes + consumed);
        if (frame.length > h2::kDefaultMaxFrameSize) {
            connectionError(h2::Error::FrameSizeError, "frame too large");
            break;
        }
        if (left < h2::kFrameHeaderSize + frame.length)
            break;
        const bool ok = handleFrame(frame, bytes + consumed + h2::kFrameHeaderSize);
        consumed += h2::kFrameHeaderSize + frame.length;
        if (!ok || failed_)
            break;
        // The peer is not reading what we send: read no more until it has (a flood of PINGs or SETTINGS cannot
        // make the output grow without end).
        if (backlogged())
            break;
    }
    inReceive_ = false;
    if (failed_) {
        consumed = input.size();
        return false;
    }
    pump();
    return true;
}

bool H2ServerConnection::handleFrame(const h2::FrameHeader& frame, const unsigned char* payload)
{
    using h2::FrameType;
    if (!settingsSeen_ && (frame.type != FrameType::Settings || (frame.flags & h2::kAck)))
        return connectionError(h2::Error::ProtocolError, "SETTINGS expected");
    if (continuationStream_ && (frame.type != FrameType::Continuation || frame.stream != continuationStream_))
        return connectionError(h2::Error::ProtocolError, "CONTINUATION expected");

    switch (frame.type) {
        case FrameType::Data: return onData(frame, payload);
        case FrameType::Headers: return onHeaders(frame, payload);
        case FrameType::Continuation: return onContinuation(frame, payload);
        case FrameType::Settings: return onSettings(frame, payload);
        case FrameType::WindowUpdate: return onWindowUpdate(frame, payload);
        case FrameType::RstStream: return onRstStream(frame, payload);
        case FrameType::Priority: {
            if (frame.stream == 0)
                return connectionError(h2::Error::ProtocolError, "PRIORITY on stream 0");
            if (frame.length != 5) {
                streamErrorId(frame.stream, h2::Error::FrameSizeError);
                return true;
            }
            // Priorities are advice (RFC 9113 §5.3.2), and not taken; only a stream that depends on itself is wrong.
            if ((h2::read32(payload) & 0x7fffffff) == frame.stream)
                streamErrorId(frame.stream, h2::Error::ProtocolError);
            return spend(empty_, 1000);
        }
        case FrameType::Ping: {
            if (frame.stream != 0)
                return connectionError(h2::Error::ProtocolError, "PING on a stream");
            if (frame.length != 8)
                return connectionError(h2::Error::FrameSizeError, "PING size");
            if (frame.flags & h2::kAck)
                return true;
            if (!spend(control_, 1000))
                return false;
            h2::putFrameHeader(*out_, 8, FrameType::Ping, h2::kAck, 0);
            out_->append(reinterpret_cast<const char*>(payload), 8);
            return true;
        }
        case FrameType::Goaway:
            if (frame.stream != 0)
                return connectionError(h2::Error::ProtocolError, "GOAWAY on a stream");
            // We push nothing, so there is nothing of ours the peer could refuse: the streams it has open finish.
            return true;
        case FrameType::PushPromise: return connectionError(h2::Error::ProtocolError, "PUSH_PROMISE from a client");
        default:
            // An extension frame (RFC 9113 §5.5): ignored, but not without bound.
            return spend(empty_, 100);
    }
}

bool H2ServerConnection::onData(const h2::FrameHeader& frame, const unsigned char* payload)
{
    if (frame.stream == 0)
        return connectionError(h2::Error::ProtocolError, "DATA on stream 0");
    const unsigned char* data = payload;
    size_t length = frame.length;
    if (frame.flags & h2::kPadded) {
        if (length < 1 || payload[0] >= length)
            return connectionError(h2::Error::ProtocolError, "DATA padding");
        data = payload + 1;
        length = frame.length - 1 - payload[0];
    }
    // Flow control counts the whole payload, padding too, whatever becomes of the stream.
    receiveWindow_ -= frame.length;
    if (receiveWindow_ < 0)
        return connectionError(h2::Error::FlowControlError, "connection window exceeded");
    connectionUnacknowledged_ += frame.length;
    if (connectionUnacknowledged_ >= connectionWindow_ / 2) {
        h2::putWindowUpdate(*out_, 0, static_cast<uint32_t>(connectionUnacknowledged_));
        receiveWindow_ += static_cast<int64_t>(connectionUnacknowledged_);
        connectionUnacknowledged_ = 0;
    }

    H2Stream* stream = find(frame.stream);
    if (!stream) {
        if (frame.stream > lastPeerStream_)
            return connectionError(h2::Error::ProtocolError, "DATA on an idle stream");
        streamErrorId(frame.stream, h2::Error::StreamClosed);
        return true;
    }
    if (stream->remoteClosed) {
        streamError(*stream, h2::Error::StreamClosed);
        return true;
    }
    stream->receiveWindow -= frame.length;
    if (stream->receiveWindow < 0) {
        streamError(*stream, h2::Error::FlowControlError);
        return true;
    }
    const bool end = (frame.flags & h2::kEndStream) != 0;
    if (frame.length == 0 && !end && !spend(empty_, 100))
        return false;
    stream->receivedLength += length;
    if (stream->expectedLength >= 0 && stream->receivedLength > uint64_t(stream->expectedLength)) {
        streamError(*stream, h2::Error::ProtocolError);
        return true;
    }
    if (!stream->dispatched && length) {
        if (stream->request.body.size() + length > config_.maxBodyBytes) {
            answer(*stream, 413);
        } else {
            try {
                // The whole body at once when its length is known, as HTTP/1.1 does: no copy as it grows.
                if (stream->request.body.empty() && stream->expectedLength > 0)
                    stream->request.body.reserve(static_cast<size_t>(stream->expectedLength));
                stream->request.body.append(data, length);
            } catch (const std::bad_alloc&) {
                answer(*stream, 503);
            }
        }
        if (!stream->active)
            return true;
    }
    if (end) {
        stream->remoteClosed = true;
        if (stream->expectedLength >= 0 && stream->receivedLength != uint64_t(stream->expectedLength)) {
            streamError(*stream, h2::Error::ProtocolError);
            return true;
        }
        requestComplete(*stream);
        return true;
    }
    stream->unacknowledged += frame.length;
    if (stream->unacknowledged >= initialWindow_ / 2) {
        h2::putWindowUpdate(*out_, stream->id, stream->unacknowledged);
        stream->receiveWindow += stream->unacknowledged;
        stream->unacknowledged = 0;
    }
    return true;
}

bool H2ServerConnection::onHeaders(const h2::FrameHeader& frame, const unsigned char* payload)
{
    if (frame.stream == 0)
        return connectionError(h2::Error::ProtocolError, "HEADERS on stream 0");
    if (frame.stream % 2 == 0)
        return connectionError(h2::Error::ProtocolError, "even stream from a client");
    size_t offset = 0;
    size_t padding = 0;
    if (frame.flags & h2::kPadded) {
        if (frame.length < 1)
            return connectionError(h2::Error::ProtocolError, "HEADERS padding");
        padding = payload[0];
        offset = 1;
    }
    bool selfDependent = false;
    if (frame.flags & h2::kPriority) {
        if (offset + 5 > frame.length)
            return connectionError(h2::Error::FrameSizeError, "HEADERS priority");
        selfDependent = (h2::read32(payload + offset) & 0x7fffffff) == frame.stream;
        offset += 5;
    }
    if (offset + padding > frame.length)
        return connectionError(h2::Error::ProtocolError, "HEADERS padding");
    const unsigned char* fragment = payload + offset;
    const size_t length = frame.length - offset - padding;
    const bool endStream = (frame.flags & h2::kEndStream) != 0;

    if (!find(frame.stream)) {
        if (frame.stream <= lastPeerStream_)
            return connectionError(h2::Error::StreamClosed, "HEADERS on a closed stream");
        lastPeerStream_ = frame.stream;
    }
    if (frame.flags & h2::kEndHeaders)
        return headerBlockDone(frame.stream, fragment, length, endStream, selfDependent);
    if (length == 0 && !spend(empty_, 100))
        return false;
    headerBlock_.assign(reinterpret_cast<const char*>(fragment), length);
    headerBlockFrames_ = h2::kFrameHeaderSize + frame.length;
    continuationStream_ = frame.stream;
    continuationEndStream_ = endStream;
    continuationSelfDependent_ = selfDependent;
    return true;
}

bool H2ServerConnection::onContinuation(const h2::FrameHeader& frame, const unsigned char* payload)
{
    if (frame.stream == 0 || continuationStream_ == 0)
        return connectionError(h2::Error::ProtocolError, "CONTINUATION without a header block");
    if (frame.length == 0 && !(frame.flags & h2::kEndHeaders) && !spend(empty_, 100))
        return false;
    headerBlockFrames_ += h2::kFrameHeaderSize + frame.length;
    // Counted with the frame headers, so that a flood of empty CONTINUATION frames meets the same bound.
    if (headerBlockFrames_ > config_.maxHeaderBytes + kHeaderBlockSlack)
        return connectionError(h2::Error::EnhanceYourCalm, "header block too large");
    headerBlock_.append(reinterpret_cast<const char*>(payload), frame.length);
    if (!(frame.flags & h2::kEndHeaders))
        return true;
    const uint32_t id = continuationStream_;
    continuationStream_ = 0;
    return headerBlockDone(id, reinterpret_cast<const unsigned char*>(headerBlock_.data()), headerBlock_.size(),
                           continuationEndStream_, continuationSelfDependent_);
}

bool H2ServerConnection::headerBlockDone(uint32_t streamId, const unsigned char* block, size_t length,
                                         bool endStream, bool selfDependent)
{
    using Result = hpack::Decoder::Result;
    H2Stream* stream = find(streamId);
    if (stream) {
        // A second block on an open stream: its trailers. Decoded to keep the table in step, then dropped:
        // HttpRequest has no place for them.
        scratch_.clear();
        if (decoder_.decode(block, length, scratch_, fields_, config_.maxHeaderBytes) == Result::Error)
            return connectionError(h2::Error::CompressionError);
        if (stream->remoteClosed) {
            streamError(*stream, h2::Error::StreamClosed);
            return true;
        }
        if (!endStream || selfDependent) {
            streamError(*stream, h2::Error::ProtocolError);
            return true;
        }
        for (const hpack::Field& field : fields_) {
            if (field.nameLength && scratch_[field.nameOffset] == ':') {
                streamError(*stream, h2::Error::ProtocolError);
                return true;
            }
        }
        stream->remoteClosed = true;
        if (stream->expectedLength >= 0 && stream->receivedLength != uint64_t(stream->expectedLength)) {
            streamError(*stream, h2::Error::ProtocolError);
            return true;
        }
        requestComplete(*stream);
        return true;
    }

    const size_t limit = config_.http2MaxConcurrentStreams;
    if (goingAway_ || active_.size() >= limit || active_.size() + detachedStreams_ >= 2 * limit) {
        scratch_.clear();
        if (decoder_.decode(block, length, scratch_, fields_, config_.maxHeaderBytes) == Result::Error)
            return connectionError(h2::Error::CompressionError);
        streamErrorId(streamId, h2::Error::RefusedStream);
        return spend(resets_, 200 + 2 * static_cast<uint32_t>(limit));
    }
    stream = acquire(streamId);
    if (!stream)
        return connectionError(h2::Error::InternalError);
    const Result result =
        decoder_.decode(block, length, stream->request.head, fields_, config_.maxHeaderBytes);
    if (result == Result::Error)
        return connectionError(h2::Error::CompressionError);
    stream->remoteClosed = endStream;
    if (selfDependent) {
        streamError(*stream, h2::Error::ProtocolError);
        return true;
    }
    if (result == Result::TooLarge) {
        answer(*stream, 431);
        return true;
    }
    const int status = buildRequest(*stream);
    if (status < 0) {
        streamError(*stream, h2::Error::ProtocolError);
        return true;
    }
    if (status > 0) {
        answer(*stream, status);
        return true;
    }
    if (stream->expectedLength > 0 && uint64_t(stream->expectedLength) > config_.maxBodyBytes) {
        answer(*stream, 413);
        return true;
    }
    if (endStream) {
        if (stream->expectedLength > 0) {
            streamError(*stream, h2::Error::ProtocolError);
            return true;
        }
        requestComplete(*stream);
        return true;
    }
    // RFC 9110 §10.1.1: a client holding its body back for a 100 gets one.
    if (equalsIgnoreCase(stream->request.headers.get("expect"), "100-continue")) {
        headOut_.clear();
        encoder_.begin(headOut_);
        encoder_.status(headOut_, 100);
        h2::putFrameHeader(*out_, static_cast<uint32_t>(headOut_.size()), h2::FrameType::Headers, h2::kEndHeaders,
                           stream->id);
        out_->append(headOut_);
    }
    return true;
}

int H2ServerConnection::buildRequest(H2Stream& stream)
{
    HttpRequest& request = stream.request;
    std::string& head = request.head;
    std::string_view method, scheme, path, authority;
    bool haveMethod = false, haveScheme = false, havePath = false, haveAuthority = false;
    bool regular = false;
    bool hasHost = false;
    size_t cookies = 0;
    for (const hpack::Field& field : fields_) {
        const std::string_view name(head.data() + field.nameOffset, field.nameLength);
        const std::string_view value(head.data() + field.valueOffset, field.valueLength);
        if (!name.empty() && name.front() == ':') {
            if (regular)
                return -1;
            std::string_view* slot = nullptr;
            bool* have = nullptr;
            if (name == ":method") {
                slot = &method;
                have = &haveMethod;
            } else if (name == ":scheme") {
                slot = &scheme;
                have = &haveScheme;
            } else if (name == ":path") {
                slot = &path;
                have = &havePath;
            } else if (name == ":authority") {
                slot = &authority;
                have = &haveAuthority;
            } else {
                return -1;  // a pseudo-header of responses, or none at all
            }
            if (*have)
                return -1;
            *have = true;
            *slot = value;
            continue;
        }
        regular = true;
        if (!isLowerToken(name) || !isFieldValue(value) || h2::isConnectionSpecific(name))
            return -1;
        if (name == "te" && value != "trailers")
            return -1;
        if (name == "content-length") {
            int64_t length = 0;
            if (!parseLength(value, length) || (stream.expectedLength >= 0 && stream.expectedLength != length))
                return -1;
            stream.expectedLength = length;
        } else if (name == "cookie") {
            ++cookies;
        } else if (name == "host") {
            hasHost = true;
        }
    }
    if (!haveMethod)
        return -1;
    if (method == "CONNECT")
        return haveScheme || havePath || !haveAuthority ? -1 : 501;
    if (!haveScheme || !havePath || path.empty())
        return -1;
    if (path.front() != '/' && !(path == "*" && method == "OPTIONS"))
        return -1;
    if (!isTarget(path) || !isFieldValue(authority) || !isHeaderName(method))
        return -1;

    // What views will point at, appended now that every field is checked: the cookies as one header (RFC 9113
    // §8.2.3), as HTTP/1.1 carries them, and Host from :authority when the request has none.
    const size_t methodOffset = static_cast<size_t>(method.data() - head.data());
    const size_t pathOffset = static_cast<size_t>(path.data() - head.data());
    const size_t authorityOffset = haveAuthority ? static_cast<size_t>(authority.data() - head.data()) : 0;
    const size_t methodLength = method.size();
    const size_t pathLength = path.size();
    const size_t authorityLength = authority.size();
    size_t cookieOffset = 0;
    size_t cookieLength = 0;
    if (cookies > 1) {
        cookieOffset = head.size();
        for (const hpack::Field& field : fields_) {
            if (std::string_view(head.data() + field.nameOffset, field.nameLength) != "cookie")
                continue;
            if (head.size() != cookieOffset)
                head.append("; ");
            head.append(head, field.valueOffset, field.valueLength);
        }
        cookieLength = head.size() - cookieOffset;
    }
    const auto view = [&head](size_t offset, size_t length) { return std::string_view(head.data() + offset, length); };

    request.method = parseMethod(view(methodOffset, methodLength));
    request.versionMajor = 2;
    request.versionMinor = 0;
    request.keepAlive = true;
    request.rawTarget = view(pathOffset, pathLength);
    const size_t query = request.rawTarget.find('?');
    const std::string_view rawPath = request.rawTarget.substr(0, query);
    request.queryString = query == std::string_view::npos ? std::string_view() : request.rawTarget.substr(query + 1);
    if (rawPath.find('%') != std::string_view::npos) {
        urlDecode(rawPath, false, request.decodedPath);
        request.path = request.decodedPath;
    } else {
        request.path = rawPath;
    }
    request.headers.clear();
    bool cookieAdded = false;
    for (const hpack::Field& field : fields_) {
        const std::string_view name = view(field.nameOffset, field.nameLength);
        if (name.front() == ':')
            continue;
        if (cookies > 1 && name == "cookie") {
            if (!cookieAdded)
                request.headers.add(name, view(cookieOffset, cookieLength));
            cookieAdded = true;
            continue;
        }
        request.headers.add(name, view(field.valueOffset, field.valueLength));
    }
    if (!hasHost && haveAuthority)
        request.headers.add("host", view(authorityOffset, authorityLength));
    return 0;
}

void H2ServerConnection::requestComplete(H2Stream& stream)
{
    if (stream.dispatched || stream.headersSent)
        return;
    stream.dispatched = true;
    host_.h2Dispatch(stream);
}

bool H2ServerConnection::onSettings(const h2::FrameHeader& frame, const unsigned char* payload)
{
    if (frame.stream != 0)
        return connectionError(h2::Error::ProtocolError, "SETTINGS on a stream");
    if (frame.flags & h2::kAck) {
        if (frame.length != 0)
            return connectionError(h2::Error::FrameSizeError, "SETTINGS ACK with a payload");
        return true;
    }
    if (frame.length % 6 != 0)
        return connectionError(h2::Error::FrameSizeError, "SETTINGS size");
    if (settingsSeen_ && !spend(control_, 1000))
        return false;
    settingsSeen_ = true;
    for (size_t at = 0; at < frame.length; at += 6) {
        const auto id = static_cast<h2::Setting>(uint16_t(payload[at]) << 8 | payload[at + 1]);
        const uint32_t value = h2::read32(payload + at + 2);
        switch (id) {
            case h2::Setting::HeaderTableSize: encoder_.setPeerTableSize(value); break;
            case h2::Setting::EnablePush:
                if (value > 1)
                    return connectionError(h2::Error::ProtocolError, "ENABLE_PUSH");
                break;
            case h2::Setting::InitialWindowSize: {
                if (value > h2::kMaxWindow)
                    return connectionError(h2::Error::FlowControlError, "INITIAL_WINDOW_SIZE");
                const int64_t delta = int64_t(value) - int64_t(peerInitialWindow_);
                for (H2Stream* stream : active_) {
                    stream->sendWindow += delta;
                    if (stream->sendWindow > h2::kMaxWindow)
                        return connectionError(h2::Error::FlowControlError, "window overflow");
                }
                peerInitialWindow_ = value;
                break;
            }
            case h2::Setting::MaxFrameSize:
                if (value < h2::kDefaultMaxFrameSize || value > h2::kMaxMaxFrameSize)
                    return connectionError(h2::Error::ProtocolError, "MAX_FRAME_SIZE");
                peerMaxFrameSize_ = value;
                break;
            default: break;  // MAX_CONCURRENT_STREAMS limits pushes, which we never make; others are unknown
        }
    }
    h2::putFrameHeader(*out_, 0, h2::FrameType::Settings, h2::kAck, 0);
    return true;
}

bool H2ServerConnection::onWindowUpdate(const h2::FrameHeader& frame, const unsigned char* payload)
{
    if (frame.length != 4)
        return connectionError(h2::Error::FrameSizeError, "WINDOW_UPDATE size");
    const uint32_t increment = h2::read32(payload) & 0x7fffffff;
    if (frame.stream == 0) {
        if (increment == 0)
            return connectionError(h2::Error::ProtocolError, "WINDOW_UPDATE of 0");
        sendWindow_ += increment;
        if (sendWindow_ > h2::kMaxWindow)
            return connectionError(h2::Error::FlowControlError, "connection window overflow");
        return true;
    }
    H2Stream* stream = find(frame.stream);
    if (!stream) {
        if (frame.stream > lastPeerStream_)
            return connectionError(h2::Error::ProtocolError, "WINDOW_UPDATE on an idle stream");
        return true;
    }
    if (increment == 0) {
        streamError(*stream, h2::Error::ProtocolError);
        return true;
    }
    stream->sendWindow += increment;
    if (stream->sendWindow > h2::kMaxWindow)
        streamError(*stream, h2::Error::FlowControlError);
    return true;
}

bool H2ServerConnection::onRstStream(const h2::FrameHeader& frame, const unsigned char* payload)
{
    (void)payload;
    if (frame.length != 4)
        return connectionError(h2::Error::FrameSizeError, "RST_STREAM size");
    if (frame.stream == 0)
        return connectionError(h2::Error::ProtocolError, "RST_STREAM on stream 0");
    H2Stream* stream = find(frame.stream);
    if (!stream) {
        if (frame.stream > lastPeerStream_)
            return connectionError(h2::Error::ProtocolError, "RST_STREAM on an idle stream");
        return true;
    }
    closeStream(*stream);
    // Opening streams and resetting them at once costs the peer nothing and us a handler each (CVE-2023-44487).
    return spend(resets_, 200 + 2 * static_cast<uint32_t>(config_.http2MaxConcurrentStreams));
}

// --- answering ---

void H2ServerConnection::callHandler(H2Stream& stream, const Handler& handler)
{
    const uint64_t generation = stream.generation;
    H2Stream* const target = &stream;
    // Counted before the call: the handler itself may end the connection, and call done later.
    stream.handlerPending = true;
    ++pendingHandlers_;
    // The handler has answered, or will not: false when the stream was only kept for it, and is gone now.
    const auto release = [this, &stream, generation] {
        if (stream.generation != generation)
            return false;
        if (!stream.handlerPending)
            return stream.active;
        stream.handlerPending = false;
        --pendingHandlers_;
        if (stream.detached) {
            recycle(stream);
            host_.h2HandlerReleased();
            return false;
        }
        return stream.active;
    };
    try {
        // The capture is a pointer and a counter: small enough for std::function to hold without a heap block.
        handler(stream.context, [target, generation]() {
            try {
                target->connection.handlerDone(*target, generation);
            } catch (...) {
            }
        });
        if (stream.generation == generation && stream.headersSent)
            release();
    } catch (...) {
        if (release() && !stream.headersSent)
            answer(stream, 503);
    }
}

void H2ServerConnection::handlerDone(H2Stream& stream, uint64_t generation)
{
    if (stream.generation != generation)
        return;
    if (stream.handlerPending) {
        stream.handlerPending = false;
        --pendingHandlers_;
        if (stream.detached) {
            recycle(stream);
            host_.h2HandlerReleased();
            return;
        }
    }
    respond(stream);
}

void H2ServerConnection::answer(H2Stream& stream, int status)
{
    stream.dispatched = true;
    stream.response.status = status;
    stream.response.headers.clear();
    stream.response.pooledBody = Buffer();
    const char* reason = reasonPhrase(status);
    stream.response.body.assign(reason);
    stream.response.headers.set("Content-Type", "text/plain; charset=utf-8");
    if (status == 503)
        stream.response.headers.set("Retry-After", "1");
    respond(stream);
}

void H2ServerConnection::respond(H2Stream& stream)
{
    if (!stream.active || stream.headersSent || failed_)
        return;
    HttpResponse& response = stream.response;
    response.status = wireStatus(response.status);
    const bool statusAllowsBody = response.status != 204 && response.status != 304;
    if (response.stream && response.stream->failed()) {
        streamError(stream, h2::Error::InternalError);
        flushIfOutside();
        return;
    }
    if (response.stream) {
        beginBody(stream, stream.request.method != HttpMethod::Head && statusAllowsBody);
        return;
    }
    const bool hasBody =
        stream.request.method != HttpMethod::Head && statusAllowsBody && !responseBody(response).empty();
    writeHeaders(stream, !hasBody, statusAllowsBody);
    if (hasBody) {
        stream.bodyOffset = 0;
        enqueue(stream);
        pump();
    } else {
        finishLocal(stream);
    }
    flushIfOutside();
}

void H2ServerConnection::writeHeaders(H2Stream& stream, bool endStream, bool withContentLength)
{
    const HttpResponse& response = stream.response;
    std::string& block = headOut_;
    block.clear();
    encoder_.begin(block);
    encoder_.status(block, response.status);
    bool hasLength = false, hasServer = false, hasAllowOrigin = false;
    for (const auto& h : response.headers.items()) {
        const std::string& name = h.first;
        switch (name.size()) {
            case 2:
            case 7:
            case 10:
            case 16:
            case 17:
                if (equalsIgnoreCase(name, "connection") || equalsIgnoreCase(name, "keep-alive") ||
                    equalsIgnoreCase(name, "upgrade") || equalsIgnoreCase(name, "transfer-encoding") ||
                    equalsIgnoreCase(name, "proxy-connection"))
                    continue;  // meaningless in HTTP/2, and refused by a conforming client
                break;
            default: break;
        }
        hasLength = hasLength || (name.size() == 14 && equalsIgnoreCase(name, "content-length"));
        hasServer = hasServer || (name.size() == 6 && equalsIgnoreCase(name, "server"));
        hasAllowOrigin = hasAllowOrigin || (name.size() == 27 && equalsIgnoreCase(name, "access-control-allow-origin"));
        encoder_.header(block, name, h.second);
    }
    if (withContentLength && !hasLength) {
        char text[20];
        size_t at = sizeof text;
        uint64_t value = responseBody(response).size();
        do {
            text[--at] = static_cast<char>('0' + value % 10);
            value /= 10;
        } while (value);
        encoder_.header(block, "content-length", std::string_view(text + at, sizeof text - at));
    }
    if (!hasServer && !config_.serverHeader.empty())
        encoder_.header(block, "server", config_.serverHeader);
    if (!config_.corsAllowOrigin.empty() && !hasAllowOrigin) {
        encoder_.header(block, "access-control-allow-origin", config_.corsAllowOrigin);
        if (config_.corsAllowOrigin != "*")
            encoder_.header(block, "vary", "Origin");
    }
    // Into frames no larger than the peer takes: HEADERS, then CONTINUATION.
    size_t offset = 0;
    bool first = true;
    do {
        const size_t length = std::min<size_t>(block.size() - offset, peerMaxFrameSize_);
        const bool last = offset + length == block.size();
        uint8_t flags = last ? h2::kEndHeaders : 0;
        if (first && endStream)
            flags |= h2::kEndStream;
        h2::putFrameHeader(*out_, static_cast<uint32_t>(length),
                           first ? h2::FrameType::Headers : h2::FrameType::Continuation, flags, stream.id);
        out_->append(block, offset, length);
        offset += length;
        first = false;
    } while (offset < block.size());
    stream.headersSent = true;
}

void H2ServerConnection::finishLocal(H2Stream& stream)
{
    stream.localClosed = true;
    if (!stream.remoteClosed)
        h2::putRstStream(*out_, stream.id, h2::Error::NoError);  // RFC 9113 §8.1: the rest of the request is not needed
    closeStream(stream);
}

void H2ServerConnection::enqueue(H2Stream& stream)
{
    if (stream.queued)
        return;
    stream.queued = true;
    sendQueue_.push_back(&stream);
}

void H2ServerConnection::pump()
{
    if (failed_ || !out_)
        return;
    bool progress = true;
    while (progress && !sendQueue_.empty() && out_->size() < kOutputHighWater && sendWindow_ > 0) {
        progress = false;
        for (size_t i = 0; i < sendQueue_.size() && out_->size() < kOutputHighWater && sendWindow_ > 0;) {
            H2Stream& stream = *sendQueue_[i];
            const std::string_view body = stream.streamed() ? std::string_view(stream.chunk) : responseBody(stream.response);
            const size_t remaining = body.size() - stream.bodyOffset;
            // A window may be negative after the peer lowered SETTINGS_INITIAL_WINDOW_SIZE (RFC 9113 §6.9.2).
            const int64_t window = std::max<int64_t>(0, std::min(stream.sendWindow, sendWindow_));
            const size_t length = static_cast<size_t>(
                std::min<int64_t>(std::min<int64_t>(int64_t(remaining), window), peerMaxFrameSize_));
            if (length == 0 && remaining > 0) {
                ++i;  // waits for a WINDOW_UPDATE
                continue;
            }
            if (remaining > peerMaxFrameSize_) {
                // Room for all of it that goes now, at once: not a new and larger buffer every few frames.
                const size_t part =
                    static_cast<size_t>(std::min<int64_t>(int64_t(remaining), window));
                const size_t whole =
                    out_->size() + part + (part / peerMaxFrameSize_ + 1) * h2::kFrameHeaderSize;
                const size_t most = kOutputHighWater + peerMaxFrameSize_ + h2::kFrameHeaderSize;
                if (const size_t wanted = std::min(whole, most); out_->capacity() < wanted)
                    out_->reserve(wanted);
            }
            const bool all = length == remaining;
            const bool end = all && (!stream.streamed() || stream.streamEnding);
            h2::putFrameHeader(*out_, static_cast<uint32_t>(length), h2::FrameType::Data, end ? h2::kEndStream : 0,
                               stream.id);
            out_->append(body.data() + stream.bodyOffset, length);
            stream.bodyOffset += length;
            stream.sendWindow -= static_cast<int64_t>(length);
            sendWindow_ -= static_cast<int64_t>(length);
            progress = true;
            if (!all) {
                ++i;
                continue;
            }
            stream.queued = false;
            sendQueue_.erase(sendQueue_.begin() + static_cast<std::ptrdiff_t>(i));
            if (stream.streamed()) {
                stream.chunk.clear();
                stream.bodyOffset = 0;
            }
            if (!end && stream.bodyWaited)
                bodyDrained(stream);
            if (end)
                finishLocal(stream);
        }
    }
}

// --- streaming responses ---

void H2ServerConnection::beginStreaming(H2Stream& stream)
{
    if (!stream.active || stream.headersSent || failed_)
        return;
    stream.response.status = wireStatus(stream.response.status);
    writeHeaders(stream, false, false);
    flushIfOutside();
}

bool H2ServerConnection::streamWrite(H2Stream& stream, std::string_view data)
{
    if (!stream.active || !stream.headersSent || stream.streamEnding || !stream.chunk.empty() || failed_)
        return false;
    if (data.empty())
        return true;
    stream.chunk.assign(data.data(), data.size());
    stream.bodyOffset = 0;
    enqueue(stream);
    pump();
    flushIfOutside();
    return true;
}

bool H2ServerConnection::streamWriteString(H2Stream& stream, std::string& data)
{
    if (!stream.active || !stream.headersSent || stream.streamEnding || !stream.chunk.empty() || failed_)
        return false;
    if (data.empty())
        return true;
    stream.chunk.swap(data);
    data.clear();
    stream.bodyOffset = 0;
    enqueue(stream);
    pump();
    flushIfOutside();
    return true;
}

void H2ServerConnection::streamClose(H2Stream& stream)
{
    if (!stream.active || failed_)
        return;
    if (!stream.headersSent) {
        streamError(stream, h2::Error::Cancel);
        flushIfOutside();
        return;
    }
    if (!stream.chunk.empty()) {
        stream.streamEnding = true;  // the END_STREAM goes with the chunk's last frame
        return;
    }
    h2::putFrameHeader(*out_, 0, h2::FrameType::Data, h2::kEndStream, stream.id);
    finishLocal(stream);
    flushIfOutside();
}

// --- a handler's ResponseStream ---

void H2ServerConnection::beginBody(H2Stream& stream, bool hasBody)
{
    stream.body = std::move(stream.response.stream);
    if (hasBody) {
        H2Stream* const target = &stream;
        const uint64_t generation = stream.generation;
        stream.body->bind([target, generation](ResponseStream::Control what, std::string_view data, int) {
            return target->generation == generation && target->active ? target->connection.bodyControl(*target, what, data)
                                                                      : size_t(0);
        });
    }
    writeHeaders(stream, !hasBody, false);
    if (!hasBody)
        finishLocal(stream);
    flushIfOutside();
}

size_t H2ServerConnection::bodyControl(H2Stream& stream, ResponseStream::Control what, std::string_view data)
{
    using Control = ResponseStream::Control;
    if (failed_ || stream.streamEnding)
        return 0;
    switch (what) {
        case Control::Write:
            if (data.empty())
                return 1;
            if (stream.chunk.size() > 65536 && stream.bodyOffset > stream.chunk.size() / 2) {
                stream.chunk.erase(0, stream.bodyOffset);
                stream.bodyOffset = 0;
            }
            stream.chunk.append(data);
            enqueue(stream);
            pump();
            flushIfOutside();
            return 1;
        case Control::Buffered: {
            const size_t waiting = stream.chunk.size() - stream.bodyOffset;
            stream.bodyWaited = stream.bodyWaited || waiting != 0;
            return waiting;
        }
        case Control::End:
            stream.streamEnding = true;
            if (stream.chunk.empty()) {
                h2::putFrameHeader(*out_, 0, h2::FrameType::Data, h2::kEndStream, stream.id);
                finishLocal(stream);
                flushIfOutside();
            }
            return 1;
        case Control::Abort:
            stream.streamEnding = true;
            streamError(stream, h2::Error::InternalError);
            flushIfOutside();
            return 1;
        case Control::IdleTimeout: break;
    }
    return 0;
}

void H2ServerConnection::bodyDrained(H2Stream& stream)
{
    stream.bodyWaited = false;
    if (!loop_)
        return;
    H2Stream* const target = &stream;
    const uint64_t generation = stream.generation;
    const std::shared_ptr<ResponseStream> body = stream.body;
    // From the loop, not inside the writer's own call. (The body is checked first: it is unbound when the stream ends.)
    loop_->tryPost([body, target, generation] {
        // (A detached one: the stream may be freed, with its session.)
        if (body->open() && body->drainedCallback() && target->generation == generation)
            body->drainedCallback()();
    });
}

// --- streams ---

H2Stream* H2ServerConnection::find(uint32_t id) const
{
    for (H2Stream* stream : active_)
        if (stream->id == id)
            return stream;
    return nullptr;
}

H2Stream* H2ServerConnection::acquire(uint32_t id)
{
    H2Stream* stream = nullptr;
    if (!free_.empty()) {
        stream = free_.back();
        free_.pop_back();
    } else {
        streams_.push_back(std::make_unique<H2Stream>(*this, pool_));
        stream = streams_.back().get();
    }
    stream->id = id;
    stream->active = true;
    stream->sendWindow = peerInitialWindow_;
    stream->receiveWindow = initialWindow_;
    stream->context.setLoop(loop_);
    stream->context.referRemoteAddress(*peerAddress_);
    active_.push_back(stream);
    return stream;
}

void H2ServerConnection::closeStream(H2Stream& stream)
{
    if (!stream.active)
        return;
    stream.active = false;
    active_.erase(std::find(active_.begin(), active_.end(), &stream));
    if (stream.queued) {
        stream.queued = false;
        sendQueue_.erase(std::find(sendQueue_.begin(), sendQueue_.end(), &stream));
    }
    if (stream.streaming) {
        auto streaming = std::move(stream.streaming);
        if (streaming->closeCallback()) {
            try {
                streaming->closeCallback()();
            } catch (...) {
            }
        }
        // The handler's callbacks may be on the stack (a write from inside its own onClose): released from a task.
        auto release = [streaming] { streaming->releaseCallbacks(); };
        if (!loop_ || !loop_->tryPost(release)) {
            try {
                if (loop_)
                    loop_->postControl(release);
                else
                    release();
            } catch (...) {
                release();
            }
        }
    }
    if (stream.body) {
        auto body = std::move(stream.body);
        body->detach(); // at once: the stream can be freed before the task below runs
        if (!stream.streamEnding && body->closeCallback()) {
            try {
                body->closeCallback()();
            } catch (...) {
            }
        }
        auto release = [body] { body->releaseCallbacks(); };
        if (!loop_ || !loop_->tryPost(release)) {
            try {
                if (loop_)
                    loop_->postControl(release);
                else
                    release();
            } catch (...) {
                release();
            }
        }
    }
    if (stream.handlerPending) {
        if (stream.context.disconnected_)
            std::exchange(stream.context.disconnected_, nullptr)();
        // The handler holds the request and the context: the stream stays out of the pool until done.
        stream.detached = true;
        ++detachedStreams_;
        return;
    }
    recycle(stream);
}

void H2ServerConnection::recycle(H2Stream& stream)
{
    if (stream.detached) {
        stream.detached = false;
        --detachedStreams_;
    }
    ++stream.generation;
    stream.id = 0;
    stream.remoteClosed = stream.dispatched = stream.handlerPending = false;
    stream.headersSent = stream.localClosed = stream.queued = false;
    stream.unacknowledged = 0;
    stream.expectedLength = -1;
    stream.receivedLength = 0;
    stream.bodyOffset = 0;
    HttpRequest& request = stream.request;
    request.method = HttpMethod::Unknown;
    request.path = request.rawTarget = request.queryString = {};
    request.head.clear();
    request.decodedPath.clear();
    request.headers.clear();
    if (request.body.capacity() > config_.maxRetainedSessionBytes)
        request.body = Buffer(pool_);
    else
        request.body.clear();
    stream.response.status = 200;
    stream.response.headers.clear();
    stream.response.body.clear();
    if (stream.response.pooledBody.capacity())
        stream.response.pooledBody = Buffer();
    stream.context.reset();
    stream.routeParams.clear();
    stream.response.stream.reset();
    stream.streaming.reset();
    stream.body.reset();
    stream.chunk.clear();
    stream.streamEnding = stream.bodyWaited = false;
    free_.push_back(&stream);
}

// --- errors and housekeeping ---

bool H2ServerConnection::connectionError(h2::Error error, std::string_view why)
{
    if (!failed_) {
        failed_ = true;
        h2::putGoaway(*out_, lastPeerStream_, error, why);
    }
    return false;
}

void H2ServerConnection::streamError(H2Stream& stream, h2::Error error)
{
    h2::putRstStream(*out_, stream.id, error);
    closeStream(stream);
}

void H2ServerConnection::streamErrorId(uint32_t id, h2::Error error)
{
    if (H2Stream* stream = find(id)) {
        streamError(*stream, error);
        return;
    }
    h2::putRstStream(*out_, id, error);
}

bool H2ServerConnection::spend(uint32_t& counter, uint32_t budget)
{
    const auto now = loop_ ? loop_->now() : std::chrono::steady_clock::now();
    if (now - budgetStart_ >= std::chrono::seconds(1)) {
        budgetStart_ = now;
        resets_ = control_ = empty_ = 0;
    }
    if (++counter > budget)
        return connectionError(h2::Error::EnhanceYourCalm, "flood");
    return true;
}

void H2ServerConnection::flushIfOutside()
{
    if (!inReceive_)
        host_.h2Flush();
}

void H2ServerConnection::onWritable()
{
    pump();
}

void H2ServerConnection::goAway()
{
    if (goingAway_ || failed_ || !out_)
        return;
    goingAway_ = true;
    h2::putGoaway(*out_, lastPeerStream_, h2::Error::NoError);
}

void H2ServerConnection::shutdown()
{
    failed_ = true;
    while (!active_.empty())
        closeStream(*active_.back());
    sendQueue_.clear();
    continuationStream_ = 0;
}

size_t H2ServerConnection::trim(size_t maxBytes)
{
    size_t kept = 0;
    const auto trimString = [&kept, maxBytes](std::string& text) {
        if (text.capacity() > maxBytes)
            std::string().swap(text);
        kept += text.capacity();
    };
    trimString(headerBlock_);
    trimString(scratch_);
    trimString(headOut_);
    for (H2Stream* stream : free_) {
        trimString(stream->request.head);
        trimString(stream->request.decodedPath);
        trimString(stream->response.body);
        trimString(stream->chunk);
        if (stream->request.body.capacity() > maxBytes)
            stream->request.body = Buffer(pool_);
        kept += stream->request.body.capacity();
        kept += stream->response.headers.trimSpare(maxBytes);
        kept += stream->context.trimSpare(maxBytes);
    }
    return kept;
}

}  // namespace http::internal
