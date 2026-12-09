// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The server's HTTP/2 end to end, over h2c (prior knowledge) with a small blocking client built on the library's
// own HPACK and framing: routes, async handlers answering out of order on one connection, bodies larger than the
// flow-control windows both ways, streaming responses, a connection lost under a pending handler, request headers
// as handlers see them, and the limits that stand against floods (rapid reset, CONTINUATION, PING).

#include "http/server.hpp"
#include "http/internal/h2_frame.hpp"
#include "http/internal/hpack.hpp"
#include "test_support.hpp"

#include <atomic>
#include <future>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace h2 = http::h2;
using Headers = std::vector<std::pair<std::string, std::string>>;

int failures = 0;

void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}

struct Frame
{
    h2::FrameHeader header{};
    std::string payload;
};

struct Response
{
    Headers headers;
    std::string body;
    bool ended = false;
    uint32_t reset = UINT32_MAX;  ///< the RST_STREAM error code, if the stream was reset

    std::string header(const std::string& name) const
    {
        for (const auto& h : headers)
            if (h.first == name)
                return h.second;
        return {};
    }
};

class Client
{
public:
    explicit Client(uint16_t port, uint32_t initialWindow = 65535, bool replenish = true)
        : socket_(testsupport::connectTo(port)), replenish_(replenish)
    {
        std::string out(h2::kPreface);
        h2::putFrameHeader(out, 6, h2::FrameType::Settings, 0, 0);
        h2::putSetting(out, h2::Setting::InitialWindowSize, initialWindow);
        send(out);
    }
    ~Client() { close(); }

    void close()
    {
        if (socket_ >= 0)
            ::close(socket_);
        socket_ = -1;
    }

    void send(const std::string& bytes) { testsupport::sendAll(socket_, bytes); }

    std::string headersFrame(uint32_t stream, const Headers& headers, bool endStream)
    {
        std::string block;
        for (const auto& h : headers)
            encoder_.header(block, h.first, h.second);
        std::string out;
        h2::putFrameHeader(out, static_cast<uint32_t>(block.size()), h2::FrameType::Headers,
                           h2::kEndHeaders | (endStream ? h2::kEndStream : 0), stream);
        return out + block;
    }

    void request(uint32_t stream, const std::string& method, const std::string& path, const std::string& body = {},
                 Headers extra = {})
    {
        Headers headers{{":method", method}, {":scheme", "http"}, {":path", path}, {":authority", "localhost"}};
        headers.insert(headers.end(), extra.begin(), extra.end());
        send(headersFrame(stream, headers, body.empty()));
        for (size_t at = 0; at < body.size(); at += 16384) {
            const size_t n = std::min<size_t>(16384, body.size() - at);
            std::string out;
            h2::putFrameHeader(out, static_cast<uint32_t>(n), h2::FrameType::Data,
                               at + n == body.size() ? h2::kEndStream : 0, stream);
            send(out + body.substr(at, n));
        }
    }

    /// The next frame; header.type is 0xff when the connection closed or timed out.
    Frame read()
    {
        Frame frame;
        if (!fill(h2::kFrameHeaderSize)) {
            frame.header.type = static_cast<h2::FrameType>(0xff);
            return frame;
        }
        frame.header = h2::parseFrameHeader(reinterpret_cast<const unsigned char*>(buffer_.data()));
        if (!fill(h2::kFrameHeaderSize + frame.header.length)) {
            frame.header.type = static_cast<h2::FrameType>(0xff);
            return frame;
        }
        frame.payload = buffer_.substr(h2::kFrameHeaderSize, frame.header.length);
        buffer_.erase(0, h2::kFrameHeaderSize + frame.header.length);
        return frame;
    }

    /// Reads until `stream` ends or is reset, keeping what arrives for others; answers SETTINGS, and returns
    /// what DATA took from the windows.
    Response& await(uint32_t stream)
    {
        while (!responses_[stream].ended && responses_[stream].reset == UINT32_MAX) {
            const Frame frame = read();
            if (static_cast<uint8_t>(frame.header.type) == 0xff) {
                lost_ = true;
                break;
            }
            handle(frame);
        }
        return responses_[stream];
    }

    /// Reads frames until a GOAWAY; its error code, or UINT32_MAX when the connection ended without one.
    uint32_t awaitGoaway()
    {
        for (;;) {
            const Frame frame = read();
            if (static_cast<uint8_t>(frame.header.type) == 0xff)
                return UINT32_MAX;
            if (frame.header.type == h2::FrameType::Goaway)
                return h2::read32(reinterpret_cast<const unsigned char*>(frame.payload.data()) + 4);
            handle(frame);
        }
    }

    bool lost() const { return lost_; }
    void windowUpdate(uint32_t stream, uint32_t increment)
    {
        std::string out;
        h2::putWindowUpdate(out, stream, increment);
        send(out);
    }

private:
    bool fill(size_t size)
    {
        char bytes[65536];
        while (buffer_.size() < size) {
            const ssize_t n = ::recv(socket_, bytes, sizeof bytes, 0);
            if (n <= 0)
                return false;
            buffer_.append(bytes, static_cast<size_t>(n));
        }
        return true;
    }

    void handle(const Frame& frame)
    {
        const auto* p = reinterpret_cast<const unsigned char*>(frame.payload.data());
        Response& response = responses_[frame.header.stream];
        switch (frame.header.type) {
            case h2::FrameType::Settings:
                if (!(frame.header.flags & h2::kAck)) {
                    std::string out;
                    h2::putFrameHeader(out, 0, h2::FrameType::Settings, h2::kAck, 0);
                    send(out);
                }
                break;
            case h2::FrameType::Headers: {
                std::string storage;
                std::vector<http::hpack::Field> fields;
                decoder_.decode(p, frame.payload.size(), storage, fields, 1 << 20);
                for (const auto& f : fields)
                    response.headers.emplace_back(storage.substr(f.nameOffset, f.nameLength),
                                                  storage.substr(f.valueOffset, f.valueLength));
                if (frame.header.flags & h2::kEndStream)
                    response.ended = true;
                break;
            }
            case h2::FrameType::Data:
                response.body += frame.payload;
                if (replenish_ && !frame.payload.empty()) {
                    // Both in one write: two small ones would wait on each other (Nagle and delayed ACKs).
                    std::string out;
                    h2::putWindowUpdate(out, 0, static_cast<uint32_t>(frame.payload.size()));
                    if (!(frame.header.flags & h2::kEndStream))
                        h2::putWindowUpdate(out, frame.header.stream, static_cast<uint32_t>(frame.payload.size()));
                    send(out);
                }
                if (frame.header.flags & h2::kEndStream)
                    response.ended = true;
                break;
            case h2::FrameType::RstStream: response.reset = h2::read32(p); break;
            default: break;
        }
    }

    int socket_;
    bool replenish_;
    bool lost_ = false;
    std::string buffer_;
    http::hpack::Encoder encoder_;
    http::hpack::Decoder decoder_;
    std::map<uint32_t, Response> responses_;
};

}  // namespace

int main()
{
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = testsupport::freePort();
    config.ioThreads = 1;
    config.workerThreads = 4;
    config.http2MaxConcurrentStreams = 64;
    http::Server server(config);

    std::atomic<int> lateDone{0};
    std::mutex parkedMutex;
    std::vector<std::function<void()>> parked;
    std::promise<std::shared_ptr<http::StreamingConnection>> streamAttached;
    std::atomic<bool> streamClosed{false};

    server
        .onGet("/hello", [](http::HttpContext& context) { context.text("hello over h2"); })
        .onGet("/echo-headers",
               [](http::HttpContext& context) {
                   const auto& request = context.request();
                   context.text(std::string(request.headers.get("Host")) + "|" + std::string(context.cookie("a")) + "|" +
                                std::string(context.cookie("b")) + "|" + std::string(context.query("q")) + "|" +
                                std::string(request.path) + "|" + std::to_string(request.versionMajor));
               })
        .onGet("/slow/{n}",
               [&server](http::HttpContext& context, std::function<void()> done) {
                   const int n = std::stoi(std::string(context.routeParam("n")));
                   // Later streams answer first: the worker sleeps less for a higher n.
                   server.pool().enqueue([&context, done, n] {
                       std::this_thread::sleep_for(std::chrono::milliseconds(2 * (40 - n % 40)));
                       context.loop().post([&context, done, n] {
                           context.text("slow " + std::to_string(n));
                           done();
                       });
                   });
               })
        .onGet("/big",
               [](http::HttpContext& context) {
                   std::string body(2 * 1024 * 1024 + 17, 'x');
                   for (size_t i = 0; i < body.size(); i += 4096)
                       body[i] = static_cast<char>('a' + (i / 4096) % 26);
                   context.bytes(body.data(), body.size());
               })
        .onPost("/count",
                [](http::HttpContext& context) {
                    const auto body = context.request().body.view();
                    size_t sum = 0;
                    for (const char c : body)
                        sum += static_cast<unsigned char>(c);
                    context.text(std::to_string(body.size()) + ":" + std::to_string(sum));
                })
        .onGet("/park",
               [&](http::HttpContext& context, std::function<void()> done) {
                   // Answered later, on the connection's loop, as the contract asks.
                   std::lock_guard<std::mutex> lock(parkedMutex);
                   http::IoLoop* loop = &context.loop();
                   parked.push_back([loop, done, &lateDone] {
                       loop->post([done, &lateDone] {
                           done();
                           ++lateDone;
                       });
                   });
               })
        .onStream("/events",
                  [&](http::HttpContext& context, std::shared_ptr<http::StreamingConnection> connection) {
                      context.header("Content-Type", "text/event-stream");
                      connection->onClose([&streamClosed] { streamClosed = true; });
                      streamAttached.set_value(connection);
                  });

    auto serving = std::async(std::launch::async, [&] { server.run(); });

    // A plain GET, and HTTP/1.1 still served on the same port.
    {
        Client client(config.port);
        client.request(1, "GET", "/hello");
        Response& r = client.await(1);
        check(r.header(":status") == "200" && r.body == "hello over h2", "GET over h2c");
        check(r.header("content-length") == "13" && r.header("server") == "ws", "server headers");
        client.request(3, "HEAD", "/hello");
        Response& head = client.await(3);
        check(head.ended && head.body.empty(), "HEAD has no body");
        client.request(5, "GET", "/nothing-here");
        check(client.await(5).header(":status") == "404", "404 over h2");
        const std::string reply = testsupport::roundTrip(
            config.port, "GET /hello HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        check(reply.find("HTTP/1.1 200") == 0 && reply.find("hello over h2") != std::string::npos,
              "HTTP/1.1 alongside");
    }
    // What a handler sees: Host from :authority, the cookie fields joined, query and decoded path.
    {
        Client client(config.port);
        client.request(1, "GET", "/echo-headers?q=1%202", {}, {{"cookie", "a=1"}, {"cookie", "b=2"}});
        check(client.await(1).body == "localhost|1|2|1 2|/echo-headers|2", "request as a handler sees it");
    }
    // Forty async handlers on one connection answer out of order; every stream gets its own answer.
    {
        Client client(config.port);
        for (uint32_t i = 0; i < 40; ++i)
            client.request(1 + 2 * i, "GET", "/slow/" + std::to_string(i));
        bool all = true;
        for (uint32_t i = 0; i < 40; ++i)
            all = all && client.await(1 + 2 * i).body == "slow " + std::to_string(i);
        check(all, "multiplexed async handlers");
    }
    // A 3 MiB upload: past the 1 MiB stream window and the 64 KiB a client may send before it.
    {
        Client client(config.port);
        std::string body(3 * 1024 * 1024, '\0');
        size_t sum = 0;
        for (size_t i = 0; i < body.size(); ++i) {
            body[i] = static_cast<char>(i * 7);
            sum += static_cast<unsigned char>(body[i]);
        }
        // The client may send 65535 bytes on the connection before the server's WINDOW_UPDATE; send it from a
        // thread, so the reads that let the windows open go on meanwhile.
        std::thread sender([&client, &body] { client.request(1, "POST", "/count", body); });
        Response& r = client.await(1);
        sender.join();
        check(r.body == std::to_string(body.size()) + ":" + std::to_string(sum), "upload past the windows");
    }
    // A 2 MiB answer to a client whose stream window is 1000 bytes: the server waits for each WINDOW_UPDATE.
    {
        Client client(config.port, 1000);
        client.request(1, "GET", "/big");
        Response& r = client.await(1);
        check(r.body.size() == 2 * 1024 * 1024 + 17 && r.body[4096] == 'b', "answer under a small window");
    }
    // A streaming response: the head, chunks pushed from another thread, and the end.
    {
        Client client(config.port);
        client.request(1, "GET", "/events");
        auto connection = streamAttached.get_future().get();
        std::promise<void> written;
        connection->post([&] {
            connection->write("data: one\n\n", 11);
            connection->close();
            written.set_value();
        });
        written.get_future().get();
        Response& r = client.await(1);
        check(r.header("content-type") == "text/event-stream" && r.body == "data: one\n\n" && r.ended,
              "streaming response");
        check(streamClosed, "streaming onClose");
    }
    // The connection goes while a handler holds its stream; the late done is harmless, and the server serves on.
    {
        {
            Client client(config.port);
            client.request(1, "GET", "/park");
            client.request(3, "GET", "/hello");
            client.await(3);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        std::vector<std::function<void()>> late;
        {
            std::lock_guard<std::mutex> lock(parkedMutex);
            late.swap(parked);
        }
        check(late.size() == 1, "handler parked");
        for (auto& f : late)
            f();
        for (int i = 0; i < 200 && lateDone == 0; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        check(lateDone == 1, "late done ran");
        Client again(config.port);
        again.request(1, "GET", "/hello");
        check(again.await(1).body == "hello over h2", "serves after a late done");
    }
    // Rapid reset (CVE-2023-44487): streams opened and reset at once, past the budget, end the connection.
    {
        Client client(config.port);
        std::string burst;
        for (uint32_t i = 0; i < 2000; ++i) {
            burst += client.headersFrame(1 + 2 * i, {{":method", "GET"}, {":scheme", "http"}, {":path", "/park"}},
                                         true);
            h2::putRstStream(burst, 1 + 2 * i, h2::Error::Cancel);
        }
        client.send(burst);
        check(client.awaitGoaway() == static_cast<uint32_t>(h2::Error::EnhanceYourCalm), "rapid reset refused");
        std::lock_guard<std::mutex> lock(parkedMutex);
        check(parked.size() <= 2u * config.http2MaxConcurrentStreams, "rapid reset bounded the handlers");
    }
    // A header block of endless CONTINUATION frames.
    {
        Client client(config.port);
        std::string flood;
        h2::putFrameHeader(flood, 0, h2::FrameType::Headers, 0, 1);
        const std::string junk(1000, 'a');
        for (int i = 0; i < 200; ++i) {
            h2::putFrameHeader(flood, static_cast<uint32_t>(junk.size()), h2::FrameType::Continuation, 0, 1);
            flood += junk;
        }
        client.send(flood);
        check(client.awaitGoaway() == static_cast<uint32_t>(h2::Error::EnhanceYourCalm), "CONTINUATION flood refused");
    }
    // A PING flood.
    {
        Client client(config.port);
        std::string flood;
        for (int i = 0; i < 3000; ++i) {
            h2::putFrameHeader(flood, 8, h2::FrameType::Ping, 0, 0);
            flood.append(8, 'p');
        }
        client.send(flood);
        check(client.awaitGoaway() == static_cast<uint32_t>(h2::Error::EnhanceYourCalm), "PING flood refused");
    }
    // More open streams than allowed: the extra one is refused, the others are served.
    {
        Client client(config.port);
        for (uint32_t i = 0; i < config.http2MaxConcurrentStreams; ++i)
            client.send(client.headersFrame(1 + 2 * i, {{":method", "POST"}, {":scheme", "http"}, {":path", "/count"}},
                                            false));
        const uint32_t extra = 1 + 2 * config.http2MaxConcurrentStreams;
        client.send(client.headersFrame(extra, {{":method", "GET"}, {":scheme", "http"}, {":path", "/hello"}}, true));
        check(client.await(extra).reset == static_cast<uint32_t>(h2::Error::RefusedStream), "stream limit");
    }

    {
        std::lock_guard<std::mutex> lock(parkedMutex);
        parked.clear();  // their streams' connections are gone; the dones are never called
    }
    server.stop();
    serving.get();
    if (failures)
        return 1;
    std::puts("http2: ok");
    return 0;
}
