// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client against a server on the same loop, and against a raw socket for what the server does not send
// (a chunked body, a body up to the close).
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <string>
#include <thread>

#include "http/client.hpp"
#include "http/server.hpp"
#include "mini_test.hpp"

namespace {

struct Result
{
    int status = 0;
    std::string body;
    std::string contentType;
    int error = 0;
    bool done = false;
};

http::ClientHandlers collect(Result& r)
{
    http::ClientHandlers h;
    h.onHead = [&r](http::ClientResponseHead&& head) {
        r.status = head.status;
        for (auto& [k, v] : head.headers)
            if (k == "Content-Type" || k == "content-type")
                r.contentType = v;
    };
    h.onBody = [&r](std::string_view b) { r.body.append(b); };
    h.onEnd = [&r] { r.done = true; };
    h.onError = [&r](int code, std::string) {
        r.error = code;
        r.done = true;
    };
    return h;
}

/// A listening socket on a free port that answers each connection with `reply`, from a thread.
struct RawServer
{
    int fd = -1;
    std::uint16_t port = 0;
    std::thread thread;
    RawServer(std::string reply, bool closeAfter)
    {
        fd = ::socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof a);
        ::listen(fd, 4);
        socklen_t len = sizeof a;
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&a), &len);
        port = ntohs(a.sin_port);
        thread = std::thread([this, reply, closeAfter] {
            const int c = ::accept(fd, nullptr, nullptr);
            char buf[4096];
            std::string got;
            while (got.find("\r\n\r\n") == std::string::npos) {
                const ssize_t n = ::recv(c, buf, sizeof buf, 0);
                if (n <= 0)
                    break;
                got.append(buf, std::size_t(n));
            }
            // In two writes, so the client sees a body in pieces.
            const std::size_t half = reply.size() / 2;
            ::send(c, reply.data(), half, 0);
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            ::send(c, reply.data() + half, reply.size() - half, 0);
            if (closeAfter)
                ::shutdown(c, SHUT_WR);
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            ::close(c);
        });
    }
    ~RawServer()
    {
        thread.join();
        ::close(fd);
    }
};

void runUntil(net::IoLoop& loop, const std::function<bool()>& done)
{
    loop.runWhile([&] { return !done(); });
}

}  // namespace

TEST(getAndPostAgainstAServerOnTheSameLoopWithKeepAlive)
{
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    server.onGet("/hello", [](http::HttpContext& c) { c.text("hello there"); });
    server.onPost("/echo", [](http::HttpContext& c) {
        c.bytes(c.request().body.data(), c.request().body.size(), "application/octet-stream");
    });
    server.attach(loop);
    http::Client client(loop);
    Result a, b, c;
    http::ClientRequest r;
    r.host = "127.0.0.1";
    r.port = server.boundPort();
    r.target = "/hello";
    client.request(r, collect(a));
    runUntil(loop, [&] { return a.done; });
    CHECK_EQ(a.status, 200);
    CHECK_EQ(a.body, std::string("hello there"));
    r.method = "POST";
    r.target = "/echo";
    r.body = std::string(200000, 'z');
    client.request(r, collect(b));
    runUntil(loop, [&] { return b.done; });
    CHECK_EQ(b.status, 200);
    CHECK_EQ(b.body.size(), std::size_t(200000));
    r.method = "GET";
    r.target = "/missing";
    r.body.clear();
    client.request(r, collect(c));
    runUntil(loop, [&] { return c.done; });
    CHECK_EQ(c.status, 404);
    const auto s = client.stats();
    CHECK_EQ(s.connects, std::uint64_t(1));
    CHECK_EQ(s.reused, std::uint64_t(2));
    server.detach();
}

TEST(chunkedAndUntilCloseBodies)
{
    net::IoLoop loop;
    http::Client client(loop);
    {
        RawServer raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n", false);
        Result r;
        http::ClientRequest q;
        q.host = "127.0.0.1";
        q.port = raw.port;
        client.request(q, collect(r));
        runUntil(loop, [&] { return r.done; });
        CHECK_EQ(r.error, 0);
        CHECK_EQ(r.body, std::string("hello world"));
    }
    {
        RawServer raw("HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nall of it", true);
        Result r;
        http::ClientRequest q;
        q.host = "127.0.0.1";
        q.port = raw.port;
        client.request(q, collect(r));
        runUntil(loop, [&] { return r.done; });
        CHECK_EQ(r.error, 0);
        CHECK_EQ(r.body, std::string("all of it"));
        CHECK_EQ(r.contentType, std::string("text/plain"));
    }
}

TEST(refusedTimedOutAndCanceled)
{
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    server.onRequest([](http::HttpContext&, std::function<void()>) { /* never answers */ });
    server.attach(loop);
    http::Client client(loop);
    Result refused, slow, canceled;
    http::ClientRequest q;
    q.host = "127.0.0.1";
    q.port = 1;  // nothing listens there
    client.request(q, collect(refused));
    q.port = server.boundPort();
    q.timeout = std::chrono::milliseconds(50);
    client.request(q, collect(slow));
    q.timeout = std::chrono::milliseconds(0);
    const auto id = client.request(q, collect(canceled));
    loop.addTimer(std::chrono::milliseconds(20), [&] { client.cancel(id); });
    runUntil(loop, [&] { return refused.done && slow.done && canceled.done; });
    CHECK_EQ(refused.error, ECONNREFUSED);
    CHECK_EQ(slow.error, ETIMEDOUT);
    CHECK_EQ(canceled.error, ECANCELED);
    CHECK_EQ(client.stats().active, std::size_t(0));
    server.detach();
}

int main() { return tst::runAll("client"); }
