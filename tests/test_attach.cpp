// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Server::attach: a server on a loop its caller runs, its handlers on that thread; onRequest answers what no route
// took, later, from a timer of the same loop; port 0 and boundPort.
#include <atomic>
#include <string>
#include <thread>

#include "http/server.hpp"
#include "test_support.hpp"
#include "mini_test.hpp"

TEST(attachedServerAnswersOnTheCallersLoop)
{
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    net::IoLoop loop;
    const std::thread::id loopThread = std::this_thread::get_id();
    std::atomic<bool> onLoopThread{true};
    server.onGet("/fixed", [&](http::HttpContext& c) {
        if (std::this_thread::get_id() != loopThread)
            onLoopThread = false;
        c.text("fixed");
    });
    server.onRequest([&](http::HttpContext& c, std::function<void()> done) {
        if (std::this_thread::get_id() != loopThread)
            onLoopThread = false;
        std::string path(c.request().path);
        // Answered later, as a host answers from its own event loop.
        loop.addTimer(std::chrono::milliseconds(5), [&c, done, path] {
            c.status(201).text("late:" + path);
            done();
        });
    });
    server.attach(loop);
    const uint16_t port = server.boundPort();
    CHECK(port != 0);
    std::string fixed, late, method;
    std::atomic<bool> finished{false};
    std::thread client([&] {
        fixed = testsupport::roundTrip(port, "GET /fixed HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        late = testsupport::roundTrip(port, "GET /any/path HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        method = testsupport::roundTrip(port, "POST /fixed HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        finished = true;
        loop.post([] {});
    });
    loop.runWhile([&] { return !finished.load(); });
    client.join();
    CHECK(onLoopThread.load());
    CHECK(fixed.find("200") != std::string::npos && fixed.find("fixed") != std::string::npos);
    CHECK(late.find("201") != std::string::npos && late.find("late:/any/path") != std::string::npos);
    // A method no route has for a known path goes to onRequest too: the host decides.
    CHECK(method.find("201") != std::string::npos);
    server.detach();
    CHECK_EQ(server.boundPort(), uint16_t(0));
}

// attach with helper loops: the caller's loop keeps its first connection, the next ones go to the helpers, whose
// handlers hand the request to the caller's loop and answer by a post back to the request's own loop.
TEST(attachedServerDealsConnectionsToHelperLoops)
{
    http::ServerConfig config;
    config.host = "127.0.0.1";
    config.port = 0;
    http::Server server(config);
    net::IoLoop loop;
    const std::thread::id loopThread = std::this_thread::get_id();
    std::atomic<int> onHelpers{0}, onCaller{0};
    server.onRequest([&](http::HttpContext& c, std::function<void()> done) {
        const bool local = &c.loop() == &loop;
        (local ? onCaller : onHelpers)++;
        if (local != (std::this_thread::get_id() == loopThread))
            onCaller = -1000;  // a handler on a thread other than its loop's
        std::string path(c.request().path);
        loop.post([&c, done, path] {
            // On the caller's loop: the answer is made here and given to the request's loop.
            c.loop().post([&c, done, path] {
                c.text("for:" + path);
                done();
            });
        });
    });
    server.attach(loop, 2, 1);
    const uint16_t port = server.boundPort();
    constexpr int kConnections = 6;
    std::string answers[kConnections];
    std::atomic<bool> finished{false};
    std::thread client([&] {
        int fds[kConnections];
        // All connected before any request, so that they are open at once.
        for (int& fd : fds)
            fd = testsupport::connectTo(port);
        for (int i = 0; i < kConnections; ++i) {
            const std::string req = "GET /c" + std::to_string(i) + " HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
            CHECK(::send(fds[i], req.data(), req.size(), 0) == ssize_t(req.size()));
        }
        for (int i = 0; i < kConnections; ++i) {
            char buf[4096];
            ssize_t n;
            while ((n = ::recv(fds[i], buf, sizeof buf, 0)) > 0)
                answers[i].append(buf, size_t(n));
            ::close(fds[i]);
        }
        finished = true;
        loop.post([] {});
    });
    loop.runWhile([&] { return !finished.load(); });
    client.join();
    for (int i = 0; i < kConnections; ++i)
        CHECK(answers[i].find("for:/c" + std::to_string(i)) != std::string::npos);
    CHECK_EQ(onCaller.load(), 1);
    CHECK_EQ(onHelpers.load(), kConnections - 1);
    server.detach();
    CHECK_EQ(server.boundPort(), uint16_t(0));
}

int main() { return tst::runAll("attach"); }
