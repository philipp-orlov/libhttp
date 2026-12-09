// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HTTP/2 framing (RFC 9113 §4, §6): the frame header, the types, flags, settings and error codes, shared by the
// server's and the client's connection.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace http::h2 {

/// What a client sends first (RFC 9113 §3.4).
constexpr std::string_view kPreface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
constexpr size_t kFrameHeaderSize = 9;
constexpr uint32_t kDefaultWindow = 65535;
constexpr uint32_t kMaxWindow = 0x7fffffff;
constexpr uint32_t kDefaultMaxFrameSize = 16384;
constexpr uint32_t kMaxMaxFrameSize = 16777215;

enum class FrameType : uint8_t
{
    Data = 0x0,
    Headers = 0x1,
    Priority = 0x2,
    RstStream = 0x3,
    Settings = 0x4,
    PushPromise = 0x5,
    Ping = 0x6,
    Goaway = 0x7,
    WindowUpdate = 0x8,
    Continuation = 0x9
};

enum : uint8_t
{
    kEndStream = 0x1,
    kAck = 0x1,
    kEndHeaders = 0x4,
    kPadded = 0x8,
    kPriority = 0x20
};

enum class Setting : uint16_t
{
    HeaderTableSize = 0x1,
    EnablePush = 0x2,
    MaxConcurrentStreams = 0x3,
    InitialWindowSize = 0x4,
    MaxFrameSize = 0x5,
    MaxHeaderListSize = 0x6,
    EnableConnectProtocol = 0x8
};

enum class Error : uint32_t
{
    NoError = 0x0,
    ProtocolError = 0x1,
    InternalError = 0x2,
    FlowControlError = 0x3,
    SettingsTimeout = 0x4,
    StreamClosed = 0x5,
    FrameSizeError = 0x6,
    RefusedStream = 0x7,
    Cancel = 0x8,
    CompressionError = 0x9,
    ConnectError = 0xa,
    EnhanceYourCalm = 0xb,
    InadequateSecurity = 0xc,
    Http11Required = 0xd
};

struct FrameHeader
{
    uint32_t length;
    FrameType type;
    uint8_t flags;
    uint32_t stream;  ///< the reserved bit cleared
};

inline uint32_t read32(const unsigned char* p)
{
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}

inline FrameHeader parseFrameHeader(const unsigned char* p)
{
    return FrameHeader{uint32_t(p[0]) << 16 | uint32_t(p[1]) << 8 | p[2], static_cast<FrameType>(p[3]), p[4],
                       read32(p + 5) & 0x7fffffff};
}

inline void putFrameHeader(std::string& out, uint32_t length, FrameType type, uint8_t flags, uint32_t stream)
{
    const char header[kFrameHeaderSize] = {
        static_cast<char>(length >> 16), static_cast<char>(length >> 8), static_cast<char>(length),
        static_cast<char>(type),         static_cast<char>(flags),       static_cast<char>(stream >> 24 & 0x7f),
        static_cast<char>(stream >> 16), static_cast<char>(stream >> 8), static_cast<char>(stream)};
    out.append(header, sizeof header);
}

inline void put32(std::string& out, uint32_t value)
{
    const char bytes[4] = {static_cast<char>(value >> 24), static_cast<char>(value >> 16),
                           static_cast<char>(value >> 8), static_cast<char>(value)};
    out.append(bytes, 4);
}

inline void putSetting(std::string& out, Setting id, uint32_t value)
{
    const char bytes[2] = {static_cast<char>(static_cast<uint16_t>(id) >> 8),
                           static_cast<char>(static_cast<uint16_t>(id))};
    out.append(bytes, 2);
    put32(out, value);
}

inline void putRstStream(std::string& out, uint32_t stream, Error error)
{
    putFrameHeader(out, 4, FrameType::RstStream, 0, stream);
    put32(out, static_cast<uint32_t>(error));
}

inline void putWindowUpdate(std::string& out, uint32_t stream, uint32_t increment)
{
    putFrameHeader(out, 4, FrameType::WindowUpdate, 0, stream);
    put32(out, increment);
}

inline void putGoaway(std::string& out, uint32_t lastStream, Error error, std::string_view debug = {})
{
    putFrameHeader(out, static_cast<uint32_t>(8 + debug.size()), FrameType::Goaway, 0, 0);
    put32(out, lastStream);
    put32(out, static_cast<uint32_t>(error));
    out.append(debug.data(), debug.size());
}

/// A header the HTTP/2 framing replaces, which a message must not carry (RFC 9113 §8.2.2). `name` is lower case.
inline bool isConnectionSpecific(std::string_view name)
{
    return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
           name == "transfer-encoding" || name == "upgrade";
}

}  // namespace http::h2
