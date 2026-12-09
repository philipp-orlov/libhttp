// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/websocket.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>

#include "base/hash.hpp"
#include "http/base64.hpp"

namespace http {

namespace {
constexpr std::string_view kWsGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

std::array<uint8_t, 20> sha1(std::string_view message)
{
    std::array<uint8_t, 20> digest;
    base::Sha1::digest(message.data(), message.size(), digest.data());
    return digest;
}
}  // namespace

std::string computeWebSocketAccept(std::string_view clientKey)
{
    std::string combined(clientKey);
    combined += kWsGuid;

    std::array<uint8_t, 20> digest = sha1(combined);
    return base64Encode(digest.data(), digest.size());
}

bool tryParseFrameHeader(std::string_view buf, WsFrameHeader& out)
{
    if (buf.size() < 2)
        return false;

    uint8_t b0 = static_cast<uint8_t>(buf[0]);
    uint8_t b1 = static_cast<uint8_t>(buf[1]);
    const uint8_t opcode = b0 & 0x0F;
    if ((b0 & 0x70) || (opcode > 2 && opcode < 8) || opcode > 10 ||
        (opcode >= 8 && (!(b0 & 0x80) || (b1 & 0x7F) > 125))) {
        throw std::invalid_argument("invalid WebSocket frame");
    }

    out.fin = (b0 & 0x80) != 0;
    out.opcode = static_cast<WsOpcode>(b0 & 0x0F);
    out.masked = (b1 & 0x80) != 0;
    uint64_t len = b1 & 0x7F;

    size_t pos = 2;
    if (len == 126) {
        if (buf.size() < pos + 2)
            return false;

        len = (static_cast<uint64_t>(static_cast<uint8_t>(buf[pos])) << 8) |
              static_cast<uint8_t>(buf[pos + 1]);
        pos += 2;
        if (len < 126)
            throw std::invalid_argument("nonminimal WebSocket length");
    } else if (len == 127) {
        if (buf.size() < pos + 8)
            return false;

        len = 0;
        for (int i = 0; i < 8; ++i) {
            len = (len << 8) | static_cast<uint8_t>(buf[pos + i]);
        }
        pos += 8;
        if (len < 65536 || (len >> 63))
            throw std::invalid_argument("invalid WebSocket length");
    }

    if (out.masked) {
        if (buf.size() < pos + 4)
            return false;

        for (int i = 0; i < 4; ++i)
            out.maskKey[i] = static_cast<uint8_t>(buf[pos + i]);

        pos += 4;
    }

    out.payloadLen = len;
    out.headerSize = pos;
    return true;
}

void applyMask(char* data, size_t len, const uint8_t maskKey[4])
{
    // The key repeated to 16 bytes, XORed 16 bytes at a time: a plain byte
    // loop of fixed length, which the compiler turns into one vector XOR.
    // (Words copied through an array went through the stack, 7 times slower.)
    uint8_t key[16];
    for (size_t j = 0; j < 16; j += 4)
        std::memcpy(key + j, maskKey, 4);
    size_t i = 0;
    for (; i + 16 <= len; i += 16)
        for (size_t j = 0; j < 16; ++j)
            data[i + j] = static_cast<char>(static_cast<uint8_t>(data[i + j]) ^ key[j]);
    for (; i < len; ++i)
        data[i] = static_cast<char>(static_cast<uint8_t>(data[i]) ^ maskKey[i & 3]);
}

std::string encodeFrame(WsOpcode opcode, std::string_view payload, bool fin)
{
    std::string out;
    encodeFrame(opcode, payload, fin, out);
    return out;
}

void encodeFrame(WsOpcode opcode, std::string_view payload, bool fin, std::string& out)
{
    out.clear();
    appendFrame(opcode, payload, fin, out);
}

size_t encodeFrameHeader(WsOpcode opcode, size_t len, bool fin, char* header)
{
    size_t headerSize = 2;
    header[0] = static_cast<char>((fin ? 0x80 : 0x00) | (static_cast<uint8_t>(opcode) & 0x0F));
    if (len <= 125) {
        header[1] = static_cast<char>(len);
    } else if (len <= 0xFFFF) {
        header[1] = static_cast<char>(126);
        header[2] = static_cast<char>((len >> 8) & 0xFF);
        header[3] = static_cast<char>(len & 0xFF);
        headerSize = 4;
    } else {
        header[1] = static_cast<char>(127);
        for (int i = 0; i < 8; ++i)
            header[2 + i] = static_cast<char>((static_cast<uint64_t>(len) >> ((7 - i) * 8)) & 0xFF);

        headerSize = 10;
    }
    return headerSize;
}

void appendFrame(WsOpcode opcode, std::string_view payload, bool fin, std::string& out)
{
    char header[10];
    const size_t headerSize = encodeFrameHeader(opcode, payload.size(), fin, header);
    // Only ever to grow: before C++20 (libstdc++ up to GCC 10) reserve() below the capacity reallocates the string to
    // exactly that size, which here would be a copy of the whole corked output for every frame.
    if (out.capacity() - out.size() < headerSize + payload.size())
        out.reserve(std::max(out.size() + headerSize + payload.size(), out.capacity() * 2));
    out.append(header, headerSize);
    out.append(payload.data(), payload.size());
}

}  // namespace http
