// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The server's HTTP/2 connection on arbitrary bytes, given in pieces of arbitrary size, with handlers that answer at
// once, later, or after the connection is gone. Every byte the connection writes must form whole frames.

#include "../src/h2_server.hpp"

#include <cstdint>
#include <cstdlib>
#include <functional>
#include <string>
#include <vector>

#include "http/internal/h2_frame.hpp"
#include "http/internal/hpack.hpp"

namespace {

struct Host final : http::internal::H2ServerHost
{
    http::internal::H2ServerConnection* connection = nullptr;
    std::vector<std::function<void()>> later;

    void h2Dispatch(http::internal::H2Stream& stream) override
    {
        const std::string_view path = stream.request.path;
        if (!path.empty() && path.back() == 'l') {
            // Answers later, perhaps after a reset or the end of the connection.
            connection->callHandler(stream, [this](http::HttpContext& context, std::function<void()> done) {
                later.push_back([&context, done] {
                    context.text(std::string(70000, 'l'));
                    done();
                });
            });
            return;
        }
        connection->callHandler(stream, [](http::HttpContext& context, std::function<void()> done) {
            const size_t size = context.request().path.size() * 997 + context.request().body.size();
            context.status(context.request().path.size() % 2 ? 200 : 404).text(std::string(size, 'b'));
            context.header("X-Echo", context.request().headers.get("x-a"));
            done();
        });
    }
    void h2Flush() override {}
    void h2HandlerReleased() override {}
};

// The output is whole frames, each no larger than the default maximum frame size.
void checkFrames(const std::string& out)
{
    size_t at = 0;
    while (at < out.size()) {
        if (out.size() - at < http::h2::kFrameHeaderSize)
            std::abort();
        const auto frame = http::h2::parseFrameHeader(reinterpret_cast<const unsigned char*>(out.data()) + at);
        if (frame.length > http::h2::kDefaultMaxFrameSize || out.size() - at - http::h2::kFrameHeaderSize < frame.length)
            std::abort();
        at += http::h2::kFrameHeaderSize + frame.length;
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static http::BufferPool pool;
    http::ServerConfig config;
    config.http2MaxConcurrentStreams = 8;
    config.maxBodyBytes = 100000;
    config.maxHeaderBytes = 8192;
    Host host;
    http::internal::H2ServerConnection connection(host, config, pool);
    host.connection = &connection;
    std::string out;
    const std::string peer = "127.0.0.1:1";
    connection.start(out, peer, nullptr);

    // The first byte sets the piece size; the preface comes first, so that the fuzzer's bytes reach the frames.
    const size_t piece = size ? 1 + data[0] % 64 * 37 : 1;
    std::string input(http::h2::kPreface);
    if (size)
        input.append(reinterpret_cast<const char*>(data) + 1, size - 1);
    std::string pending;
    bool open = true;
    for (size_t at = 0; at < input.size() && open; at += piece) {
        pending.append(input, at, piece);
        size_t consumed = 0;
        open = connection.receive(pending, consumed);
        if (consumed > pending.size())
            std::abort();
        pending.erase(0, consumed);
        checkFrames(out);
        out.clear();
        connection.onWritable();
        if (at / piece % 3 == 2 && !host.later.empty()) {
            host.later.back()();
            host.later.pop_back();
        }
        checkFrames(out);
        out.clear();
    }
    // Half the late handlers answer while the connection lives, the rest after it is gone.
    const size_t half = host.later.size() / 2;
    for (size_t i = 0; i < half; ++i)
        host.later[i]();
    checkFrames(out);
    out.clear();
    connection.shutdown();
    for (size_t i = half; i < host.later.size(); ++i)
        host.later[i]();
    if (connection.pendingHandlers() != 0)
        std::abort();
    return 0;
}

std::vector<std::string> fuzzSeeds()
{
    using namespace http::h2;
    std::vector<std::string> seeds;
    http::hpack::Encoder encoder;
    const auto request = [&encoder](uint32_t stream, const std::string& method, const std::string& path, bool end) {
        std::string block;
        encoder.header(block, ":method", method);
        encoder.header(block, ":scheme", "http");
        encoder.header(block, ":path", path);
        encoder.header(block, ":authority", "x");
        encoder.header(block, "x-a", "b");
        std::string out;
        putFrameHeader(out, static_cast<uint32_t>(block.size()), FrameType::Headers,
                       kEndHeaders | (end ? kEndStream : 0), stream);
        return out + block;
    };
    std::string settings;
    putFrameHeader(settings, 6, FrameType::Settings, 0, 0);
    putSetting(settings, Setting::InitialWindowSize, 100);
    std::string base = std::string(1, '\x05') + settings;
    seeds.push_back(base + request(1, "GET", "/a", true) + request(3, "GET", "/slow-l", true));
    std::string post = base + request(1, "POST", "/upload", false);
    putFrameHeader(post, 5, FrameType::Data, kEndStream, 1);
    post += "hello";
    seeds.push_back(post);
    std::string reset = base + request(1, "GET", "/l", true);
    putRstStream(reset, 1, Error::Cancel);
    putWindowUpdate(reset, 0, 1000);
    seeds.push_back(reset);
    std::string continued = base;
    std::string block;
    encoder.header(block, ":method", "GET");
    encoder.header(block, ":path", "/c");
    encoder.header(block, ":scheme", "https");
    putFrameHeader(continued, 2, FrameType::Headers, kEndStream, 5);
    continued += block.substr(0, 2);
    putFrameHeader(continued, static_cast<uint32_t>(block.size() - 2), FrameType::Continuation, kEndHeaders, 5);
    continued += block.substr(2);
    putFrameHeader(continued, 8, FrameType::Ping, 0, 0);
    continued += "12345678";
    seeds.push_back(continued);
    return seeds;
}
