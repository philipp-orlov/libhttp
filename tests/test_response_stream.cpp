// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HttpResponse::stream: a body written piece by piece, over HTTP/1.1, HTTP/1.0 and HTTP/2. Server, client and raw
// connections share one loop.
#include <chrono>
#include <memory>
#include <string>
#include <thread>

#include "http/client.hpp"
#include "http/server.hpp"
#include "mini_test.hpp"
#include "test_support.hpp"

namespace {
struct Fixture
{
    net::IoLoop loop;
    std::unique_ptr<http::Server> server;
    std::shared_ptr<http::ResponseStream> stream;
    std::string length;  ///< a Content-Length the handler sets
    bool failAtStart = false;
    int requests = 0, closed = 0, drained = 0;

    explicit Fixture(int idleSeconds = 60)
    {
        http::ServerConfig config;
        config.host = "127.0.0.1";
        config.port = 0;
        config.keepAliveTimeoutSeconds = idleSeconds;
        server = std::make_unique<http::Server>(config);
        server->onRequest([this](http::HttpContext& c, std::function<void()> done) {
            ++requests;
            if (c.request().path == "/plain") {
                c.text("plain");
                done();
                return;
            }
            if (c.request().path == "/later") {
                c.onDisconnect([this] { ++closed; });
                const std::string body(reinterpret_cast<const char*>(c.request().body.data()), c.request().body.size());
                loop.addTimer(std::chrono::milliseconds(60), [&c, done, body] {
                    c.text("later" + body);
                    done();
                });
                return;
            }
            stream = std::make_shared<http::ResponseStream>();
            stream->onClose([this] { ++closed; });
            stream->onDrained([this] { ++drained; });
            if (!length.empty())
                c.header("Content-Length", length);
            c.response().stream = stream;
            if (failAtStart)
                stream->abort();
            done();
        });
        server->attach(loop);
    }
    ~Fixture() { server->detach(); }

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
    /// One raw exchange on a thread of its own: everything until the server closes.
    std::string raw(const std::string& request, const std::function<void()>& serve)
    {
        std::string answer;
        std::atomic<bool> finished{false};
        std::thread peer([&] {
            answer = testsupport::roundTrip(server->boundPort(), request);
            finished = true;
            loop.post([] {});
        });
        CHECK(until([&] { return stream != nullptr; }));
        serve();
        CHECK(until([&] { return finished.load(); }));
        peer.join();
        return answer;
    }
};

struct Result
{
    int status = 0, error = 0;
    std::string body;
    bool done = false;
};
http::ClientHandlers collect(Result& r)
{
    http::ClientHandlers h;
    h.onHead = [&r](http::ClientResponseHead&& head) { r.status = head.status; };
    h.onBody = [&r](std::string_view b) { r.body.append(b); };
    h.onEnd = [&r] { r.done = true; };
    h.onError = [&r](int code, std::string) { r.error = code; r.done = true; };
    return h;
}
http::ClientRequest get(const Fixture& f, const std::string& target)
{
    http::ClientRequest r;
    r.host = "127.0.0.1";
    r.port = f.server->boundPort();
    r.target = target;
    return r;
}
std::string bodyOf(const std::string& answer) { return answer.substr(answer.find("\r\n\r\n") + 4); }
}  // namespace

TEST(chunksGoOutAsTheyAreWrittenAndTheNextRequestIsServed)
{
    Fixture f;
    // Two requests at once: the second waits for the end of the first one's body.
    const std::string answer = f.raw("GET / HTTP/1.1\r\nHost: x\r\n\r\nGET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", [&] {
        CHECK(f.stream->open());
        CHECK(f.stream->write("one"));
        f.until([] { return false; }, 30);
        CHECK_EQ(f.requests, 1);
        CHECK(f.stream->write("0123456789abcdef"));
        CHECK(f.stream->write(""));
        f.stream->end();
        CHECK(!f.stream->write("late"));
    });
    CHECK(answer.find("Transfer-Encoding: chunked") != std::string::npos);
    CHECK(answer.find("Content-Length: 5") > answer.find("0\r\n\r\n"));
    CHECK_EQ(bodyOf(answer).substr(0, 35), std::string("3\r\none\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n"));
    CHECK(answer.size() > 5 && answer.substr(answer.size() - 5) == "plain");
    CHECK_EQ(f.closed, 0);
}

TEST(aRequestThatComesWhileTheHandlerWorksIsServedNext)
{
    Fixture f;
    std::string answer;
    std::atomic<bool> finished{false};
    std::thread peer([&] {
        answer = testsupport::roundTrip(f.server->boundPort(), "GET /later HTTP/1.1\r\nHost: x\r\n\r\nGET /plain HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        finished = true;
        f.loop.post([] {});
    });
    CHECK(f.until([&] { return finished.load(); }));
    peer.join();
    CHECK(answer.find("later") != std::string::npos && answer.find("plain", answer.find("later")) != std::string::npos);
    CHECK_EQ(f.closed, 0);
}

TEST(aLengthOfTheHandlersOwnMeansNoChunks)
{
    Fixture f;
    f.length = "5";
    const std::string answer = f.raw("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", [&] {
        f.stream->write("ab");
        f.stream->write("cde");
        f.stream->end();
    });
    CHECK(answer.find("chunked") == std::string::npos);
    CHECK_EQ(bodyOf(answer), std::string("abcde"));
}

TEST(http10EndsWithItsConnectionAndHeadHasNoBody)
{
    Fixture f;
    std::string answer = f.raw("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", [&] {
        f.stream->write("ab");
        f.stream->end();
    });
    CHECK(answer.find("chunked") == std::string::npos);
    CHECK_EQ(bodyOf(answer), std::string("ab"));
    f.stream.reset();
    answer = f.raw("HEAD / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", [&] { CHECK(!f.stream->open()); });
    CHECK_EQ(bodyOf(answer), std::string());
}

TEST(aBodyThatFailsCutsTheConnection)
{
    Fixture f;
    const std::string answer = f.raw("GET / HTTP/1.1\r\nHost: x\r\n\r\n", [&] {
        f.stream->write("ab");
        f.stream->abort();
    });
    CHECK_EQ(bodyOf(answer), std::string("2\r\nab\r\n"));
    CHECK_EQ(f.closed, 0);
}

TEST(theWriterHearsOfAPeerThatGoesAway)
{
    for (const bool http2 : {false, true}) {
        Fixture f;
        http::ClientOptions options;
        options.http2PriorKnowledge = http2;
        http::Client client(f.loop, options);
        Result r;
        const auto id = client.request(get(f, "/"), collect(r));
        CHECK(f.until([&] { return f.stream && r.status == 200; }));
        f.stream->write("x");
        CHECK(f.until([&] { return r.body == "x"; }));
        client.cancel(id);
        CHECK(f.until([&] { return f.closed == 1; }));
        CHECK(!f.stream->write("y"));
    }
}

TEST(aHandlerAtWorkHearsOfAPeerThatGoesAway)
{
    for (const bool http2 : {false, true}) {
        Fixture f;
        http::ClientOptions options;
        options.http2PriorKnowledge = http2;
        http::Client client(f.loop, options);
        Result r, answered;
        const auto id = client.request(get(f, "/later"), collect(r));
        CHECK(f.until([&] { return f.requests == 1; }));
        client.cancel(id);
        CHECK(f.until([&] { return f.closed == 1; }));
        f.until([] { return false; }, 100);  // its late answer goes nowhere
        // One that stays: heard of nothing, and its connection goes on.
        for (int i = 0; i < 2; ++i) {
            answered = Result();
            http::ClientRequest post = get(f, "/later");
            post.method = "POST";
            post.body = "!";
            client.request(std::move(post), collect(answered));
            CHECK(f.until([&] { return answered.done; }));
            CHECK_EQ(answered.body, std::string("later!"));
        }
        CHECK_EQ(f.closed, 1);
        CHECK_EQ(client.stats().connects, std::uint64_t(http2 ? 1 : 2));
    }
}

TEST(aSlowPeerHoldsTheWriterBack)
{
    for (const bool http2 : {false, true}) {
        Fixture f;
        http::ClientOptions options;
        options.http2PriorKnowledge = http2;
        http::Client client(f.loop, options);
        Result r;
        client.request(get(f, "/"), collect(r));
        CHECK(f.until([&] { return f.stream != nullptr; }));
        const std::string block(1 << 20, 'z');
        for (int i = 0; i < 8; ++i)
            CHECK(f.stream->write(block));
        CHECK(f.stream->bufferedBytes() > 0);
        CHECK_EQ(f.drained, 0);
        CHECK(f.until([&] { return f.drained == 1; }));
        CHECK_EQ(f.stream->bufferedBytes(), std::size_t(0));
        f.stream->write("end");
        f.stream->end();
        CHECK(f.until([&] { return r.done; }));
        CHECK_EQ(r.error, 0);
        CHECK_EQ(r.body.size(), (std::size_t(8) << 20) + 3);
        Result next;  // the connection goes on
        client.request(get(f, "/plain"), collect(next));
        CHECK(f.until([&] { return next.done; }));
        CHECK_EQ(next.body, std::string("plain"));
        CHECK_EQ(client.stats().connects, std::uint64_t(1));
    }
}

TEST(aBodyThatFailsBeforeItsHeadIsNoAnswer)
{
    for (const bool http2 : {false, true}) {
        Fixture f;
        f.failAtStart = true;
        http::ClientOptions options;
        options.http2PriorKnowledge = http2;
        http::Client client(f.loop, options);
        Result r;
        client.request(get(f, "/"), collect(r));
        CHECK(f.until([&] { return r.done; }));
        CHECK_EQ(r.status, 0);
        CHECK(r.error != 0);
    }
}

TEST(anHttp2BodyThatFailsIsAnError)
{
    Fixture f;
    http::ClientOptions options;
    options.http2PriorKnowledge = true;
    http::Client client(f.loop, options);
    Result r;
    client.request(get(f, "/"), collect(r));
    CHECK(f.until([&] { return f.stream != nullptr; }));
    f.stream->write("x");
    f.stream->abort();
    CHECK(f.until([&] { return r.done; }));
    CHECK(r.error != 0);
}

TEST(theIdleTimeoutOfABodyCanBeChanged)
{
    Fixture f(1);
    http::Client client(f.loop);
    Result r, kept;
    client.request(get(f, "/"), collect(r));
    CHECK(f.until([&] { return f.stream != nullptr; }));
    const auto first = std::move(f.stream);
    f.stream.reset();
    client.request(get(f, "/"), collect(kept));
    CHECK(f.until([&] { return f.stream != nullptr; }));
    f.stream->idleTimeout(0);
    CHECK(f.until([&] { return r.done; }, 3000));
    CHECK(!f.until([&] { return kept.done; }, 1500));
    CHECK(f.stream->write("x"));
    f.stream->end();
    CHECK(f.until([&] { return kept.done; }));
    CHECK_EQ(kept.error, 0);
}

TEST(aDrainedServerWaitsForTheBody)
{
    Fixture f;
    bool drained = false;
    const std::string answer = f.raw("GET / HTTP/1.1\r\nHost: x\r\n\r\n", [&] {
        f.stream->write("a");
        f.server->drain([&] { drained = true; });
        f.until([] { return false; }, 30);
        CHECK(!drained);
        f.stream->write("b");
        f.stream->end();
    });
    CHECK(f.until([&] { return drained; }));
    CHECK_EQ(bodyOf(answer), std::string("1\r\na\r\n1\r\nb\r\n0\r\n\r\n"));
}

int main() { return tst::runAll("response stream"); }
