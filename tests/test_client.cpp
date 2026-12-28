// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client against a server on the same loop, and against a raw socket for what the server does not send
// (a chunked body, a body up to the close). WebSockets against the server's echo route.
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <string>
#include <thread>

#include "http/client.hpp"
#include "http/server.hpp"
#include "http/websocket_connection.hpp"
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

TEST(oneLookupServesManyConnections)
{
    // Eight requests at once to a name: eight connections, one lookup; later ones use the cached address. ("localhost."
    // goes through the resolver, as "localhost" does not.)
    addrinfo* found = nullptr;
    if (::getaddrinfo("localhost.", nullptr, nullptr, &found) != 0) {
        std::puts("skipped: this machine does not resolve \"localhost.\"");
        return;
    }
    ::freeaddrinfo(found);
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    server.onGet("/hello", [](http::HttpContext& c) { c.text("hello"); });
    server.attach(loop);
    http::Client client(loop);
    std::vector<Result> results(8);
    http::ClientRequest r;
    r.host = "localhost.";
    r.port = server.boundPort();
    r.target = "/hello";
    for (Result& res : results)
        client.request(r, collect(res));
    runUntil(loop, [&] { return std::all_of(results.begin(), results.end(), [](const Result& x) { return x.done; }); });
    for (const Result& res : results)
        CHECK_EQ(res.status, 200);
    CHECK_EQ(client.stats().lookups, std::uint64_t(1));
    client.closeIdle();
    Result again;
    client.request(r, collect(again));
    runUntil(loop, [&] { return again.done; });
    CHECK_EQ(again.status, 200);
    CHECK_EQ(client.stats().lookups, std::uint64_t(1));
    server.detach();
}

TEST(hostAddressesTakeThePlaceOfTheResolver)
{
    // A name of ClientOptions::hostAddresses connects to its address, with no lookup; the Host header keeps the name.
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    server.onGet("/host", [](http::HttpContext& c) { c.text(std::string(c.request().headers.get("host"))); });
    server.attach(loop);
    http::ClientOptions options;
    options.hostAddresses = {{"web-platform.test", "127.0.0.1"}};
    http::Client client(loop, options);
    Result res;
    http::ClientRequest r;
    r.host = "WWW1.web-platform.test";  // (a subdomain: not in the list)
    r.port = server.boundPort();
    r.target = "/host";
    Result other;
    client.request(r, collect(other));
    r.host = "Web-Platform.test";
    client.request(r, collect(res));
    runUntil(loop, [&] { return res.done && other.done; });
    CHECK_EQ(res.status, 200);
    CHECK_EQ(res.body, "Web-Platform.test:" + std::to_string(server.boundPort()));
    CHECK_EQ(other.status, 0);  // (the resolver does not know the name)
    server.detach();
}

TEST(resolveTakesThePlaceOfTheResolver)
{
    // ClientOptions::resolve answers the names (from any thread); a failure fails the request; an answer is used again
    // for dnsTtl; hostAddresses and numeric addresses do not ask it.
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    server.onGet("/host", [](http::HttpContext& c) { c.text(std::string(c.request().headers.get("host"))); });
    server.attach(loop);
    std::vector<std::string> asked;
    http::ClientOptions options;
    options.hostAddresses = {{"fixed.test", "127.0.0.1"}};
    options.resolve = [&asked](const std::string& host, std::function<void(int, std::string)> done) {
        asked.push_back(host);
        if (host == "good.test")
            std::thread([done] { done(0, "127.0.0.1"); }).detach();
        else
            done(EHOSTUNREACH, "no such name");
    };
    http::Client client(loop, options);
    http::ClientRequest r;
    r.port = server.boundPort();
    r.target = "/host";
    Result good, again, bad, fixed, numeric;
    r.host = "good.test";
    client.request(r, collect(good));
    runUntil(loop, [&] { return good.done; });
    client.request(r, collect(again));
    r.host = "bad.test";
    client.request(r, collect(bad));
    r.host = "fixed.test";
    client.request(r, collect(fixed));
    r.host = "127.0.0.1";
    client.request(r, collect(numeric));
    runUntil(loop, [&] { return again.done && bad.done && fixed.done && numeric.done; });
    CHECK_EQ(good.status, 200);
    CHECK_EQ(good.body, "good.test:" + std::to_string(server.boundPort()));
    CHECK_EQ(again.status, 200);
    CHECK_EQ(bad.error, EHOSTUNREACH);
    CHECK_EQ(fixed.status, 200);
    CHECK_EQ(numeric.status, 200);
    CHECK_EQ(asked.size(), std::size_t(2));  // good.test once, bad.test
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

TEST(webSocketEchoAndClosesBothWays)
{
    net::IoLoop loop;
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    std::vector<std::shared_ptr<http::WebSocketConnection>> keep;
    std::vector<std::string> serverClosed;
    server.onWebSocket("/echo", [&keep, &serverClosed](std::shared_ptr<http::WebSocketConnection> c) {
        http::WebSocketConnection* raw = c.get();
        c->onMessage([raw](std::string_view data, bool binary) {
            if (data == "close-me")
                raw->close(4001, "bye");
            else
                raw->send(data, binary);
        });
        keep.push_back(c);
        c->onClose([raw, &serverClosed] { serverClosed.push_back(std::to_string(raw->closeCode()) + " " + raw->closeReason()); });
    });
    server.attach(loop);
    http::Client client(loop);
    http::ClientRequest r;
    r.host = "127.0.0.1";
    r.port = server.boundPort();
    r.target = "/echo";

    std::vector<std::string> got;
    int closeCode = 0, opened = 0, errors = 0;
    std::string closeReason;
    auto handlers = [&] {
        http::ClientWebSocketHandlers h;
        h.onOpen = [&](http::ClientResponseHead&& head) { opened += head.status == 101; };
        h.onMessage = [&](std::string_view data, bool binary) { got.push_back((binary ? "b:" : "t:") + std::to_string(data.size())); };
        h.onClose = [&](int code, std::string reason) {
            closeCode = code;
            closeReason = std::move(reason);
        };
        h.onError = [&](int, std::string) { ++errors; };
        return h;
    };
    const std::uint64_t a = client.webSocket(r, handlers());
    loop.runWhile([&] { return opened < 1; });
    CHECK(client.webSocketSend(a, "hello", false));
    CHECK(client.webSocketSend(a, std::string(1 << 20, 'x'), true));
    loop.runWhile([&] { return got.size() < 2; });
    CHECK_EQ(got[0], std::string("t:5"));
    CHECK_EQ(got[1], std::string("b:1048576"));
    client.webSocketClose(a, 1000, "done");
    loop.runWhile([&] { return closeCode == 0; });
    CHECK_EQ(closeCode, 1000);
    CHECK(!client.webSocketSend(a, "late", false));

    closeCode = 0;
    const std::uint64_t b = client.webSocket(r, handlers());
    loop.runWhile([&] { return opened < 2; });
    client.webSocketSend(b, "close-me", false);
    loop.runWhile([&] { return closeCode == 0; });
    CHECK_EQ(closeCode, 4001);
    CHECK_EQ(closeReason, std::string("bye"));
    loop.runWhile([&] { return serverClosed.size() < 2; });
    CHECK_EQ(serverClosed[0], std::string("1000 done"));  // the client's code and reason
    CHECK_EQ(serverClosed[1], std::string("4001 bye"));   // the server's own

    http::ClientRequest missing = r;
    missing.target = "/nothing-here";
    client.webSocket(missing, handlers());
    loop.runWhile([&] { return errors == 0; });
    CHECK_EQ(opened, 2);
    CHECK_EQ(client.stats().active, std::size_t(0));
    server.detach();
}

int main() { return tst::runAll("client"); }
