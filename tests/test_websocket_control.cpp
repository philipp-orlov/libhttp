// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// What a WebSocket can do besides messages, on both ends: pauseReading, ping and pong, bufferedBytes and onDrained,
// terminate. Server and client share one loop.
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include "http/client.hpp"
#include "http/server.hpp"
#include "mini_test.hpp"

namespace {
struct Pair
{
    net::IoLoop loop;
    std::unique_ptr<http::Server> server;
    std::unique_ptr<http::Client> client;
    std::shared_ptr<http::WebSocketConnection> peer;
    std::uint64_t id = 0;
    std::vector<std::string> atServer, atClient;
    int serverClosed = 0, clientClosed = 0;
    int drained = 0;
    std::string controlAtServer, controlAtClient;

    explicit Pair(int idleSeconds = 0, bool pings = false)
    {
        http::ServerConfig config;
        config.host = "127.0.0.1";
        config.port = 0;
        config.maxWebSocketQueuedBytes = std::size_t(256) << 20;
        config.maxWebSocketQueuedFrames = 1 << 20;
        server = std::make_unique<http::Server>(config);
        http::WebSocketRouteOptions options;
        options.idleTimeoutSeconds = idleSeconds;
        options.sendPings = pings;
        options.maxMessageBytes = std::size_t(16) << 20;
        server->onWebSocket("/ws", [this](std::shared_ptr<http::WebSocketConnection> c) {
            peer = c;
            c->onMessage([this](std::string_view data, bool) { atServer.emplace_back(data); });
            c->onControl([this](std::string_view data, bool pong) { controlAtServer += (pong ? "pong:" : "ping:") + std::string(data) + " "; });
            c->onDrained([this] { ++drained; });
            c->onClose([this, raw = c.get()] { serverClosed = raw->closeCode(); });
        }, options);
        server->attach(loop);
        client = std::make_unique<http::Client>(loop);
        http::ClientRequest request;
        request.host = "127.0.0.1";
        request.port = server->boundPort();
        request.target = "/ws";
        http::ClientWebSocketHandlers handlers;
        bool open = false;
        handlers.onOpen = [&open](http::ClientResponseHead&&) { open = true; };
        handlers.onMessage = [this](std::string_view data, bool) { atClient.emplace_back(data); };
        handlers.onControl = [this](std::string_view data, bool pong) { controlAtClient += (pong ? "pong:" : "ping:") + std::string(data) + " "; };
        handlers.onClose = [this](int code, std::string) { clientClosed = code; };
        id = client->webSocket(std::move(request), std::move(handlers));
        until([&] { return open && peer; });
    }
    ~Pair() { server->detach(); }

    template <class F>
    bool until(F&& condition, int milliseconds = 5000)
    {
        bool late = false;
        const auto timer = loop.addTimer(std::chrono::milliseconds(milliseconds), [&late] { late = true; });
        loop.runWhile([&] { return !late && !condition(); });
        if (!late)
            loop.cancelTimer(timer);
        return !late;
    }
    void wait(int milliseconds) { until([] { return false; }, milliseconds); }
};
}  // namespace

TEST(aPausedServerSocketGetsItsMessagesAfterResume)
{
    Pair p;
    p.peer->pauseReading();
    for (int i = 0; i < 3; ++i)
        p.client->webSocketSend(p.id, "m" + std::to_string(i), false);
    p.wait(50);
    CHECK_EQ(p.atServer.size(), std::size_t(0));
    p.peer->resumeReading();
    CHECK_EQ(p.atServer.size(), std::size_t(0));  // never from inside the call
    CHECK(p.until([&] { return p.atServer.size() == 3; }));
    CHECK_EQ(p.atServer[2], std::string("m2"));
    // Paused by its own handler: the frames already read wait too.
    p.atServer.clear();
    p.peer->onMessage([&p](std::string_view data, bool) {
        p.atServer.emplace_back(data);
        p.peer->pauseReading();
    });
    for (int i = 0; i < 3; ++i)
        p.client->webSocketSend(p.id, "n" + std::to_string(i), false);
    p.wait(50);
    CHECK_EQ(p.atServer.size(), std::size_t(1));
    p.peer->resumeReading();
    CHECK(p.until([&] { return p.atServer.size() == 2; }));
    p.peer->pauseReading();
    p.peer->resumeReading();
    CHECK(p.until([&] { return p.atServer.size() == 3; }));
}

TEST(aPausedServerSocketIsNotIdle)
{
    Pair p(1);
    p.peer->pauseReading();
    p.wait(2300);
    CHECK_EQ(p.serverClosed, 0);
    p.peer->resumeReading();
    CHECK(p.until([&] { return p.serverClosed != 0; }, 4000));
}

TEST(aQuietClientThatAnswersPingsStaysOpen)
{
    Pair p(2, true);
    p.wait(4500);
    CHECK_EQ(p.serverClosed, 0);
    CHECK(p.controlAtServer.find("pong:") != std::string::npos);
    p.client->webSocketPause(p.id, true);  // it reads no ping any more
    CHECK(p.until([&] { return p.serverClosed != 0; }, 4500));
}

TEST(aPausedClientSocketGetsItsMessagesAfterResume)
{
    Pair p;
    CHECK(p.client->webSocketPause(p.id, true));
    for (int i = 0; i < 3; ++i)
        p.peer->send("m" + std::to_string(i));
    p.wait(50);
    CHECK_EQ(p.atClient.size(), std::size_t(0));
    CHECK(p.client->webSocketPause(p.id, false));
    CHECK_EQ(p.atClient.size(), std::size_t(0));
    CHECK(p.until([&] { return p.atClient.size() == 3; }));
    // A close while paused: the peer's answer is read.
    p.client->webSocketPause(p.id, true);
    p.client->webSocketClose(p.id, 1000, "bye");
    CHECK(p.until([&] { return p.clientClosed != 0 && p.serverClosed != 0; }));
    CHECK_EQ(p.clientClosed, 1000);
    CHECK_EQ(p.serverClosed, 1000);
    CHECK(!p.client->webSocketPause(p.id, true));
}

TEST(pingsAndPongsAreHeard)
{
    Pair p;
    CHECK(p.peer->ping("a"));
    CHECK(p.client->webSocketControl(p.id, false, "b"));
    CHECK(p.until([&] { return p.controlAtServer.find("pong:a") != std::string::npos && p.controlAtClient.find("pong:b") != std::string::npos; }));
    CHECK_EQ(p.controlAtClient.substr(0, 7), std::string("ping:a "));
    CHECK(p.controlAtServer.find("ping:b") != std::string::npos);
}

TEST(aSenderHearsWhenASlowPeerHasTakenAll)
{
    Pair p;
    CHECK_EQ(p.peer->bufferedBytes(), std::size_t(0));
    p.client->webSocketPause(p.id, true);
    const std::string block(1 << 20, 'x');
    for (int i = 0; i < 12; ++i)
        p.peer->send(block);
    p.wait(50);
    CHECK(p.peer->bufferedBytes() > 0);
    CHECK_EQ(p.drained, 0);
    p.client->webSocketPause(p.id, false);
    CHECK(p.until([&] { return p.atClient.size() == 12 && p.drained == 1; }));
    CHECK_EQ(p.peer->bufferedBytes(), std::size_t(0));
}

TEST(terminateClosesWithNoHandshake)
{
    Pair p;
    p.peer->terminate();
    CHECK_EQ(p.serverClosed, 1006);
    CHECK(p.until([&] { return p.clientClosed != 0; }));
    CHECK_EQ(p.clientClosed, 1006);
    CHECK(!p.peer->ping());
    Pair q;
    q.client->webSocketSend(q.id, std::string(1 << 20, 'x'), false);  // still being written
    q.client->webSocketTerminate(q.id);
    CHECK_EQ(q.clientClosed, 0);
    CHECK(q.until([&] { return q.clientClosed != 0 && q.serverClosed != 0; }));
    CHECK_EQ(q.clientClosed, 1006);
    CHECK_EQ(q.serverClosed, 1006);
}

int main() { return tst::runAll("websocket control"); }
