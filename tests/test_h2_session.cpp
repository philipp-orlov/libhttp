// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The two HTTP/2 sessions against each other, with no socket: bytes move between them in pieces of an odd size.

#include "http/h2_session.hpp"

#include <deque>

#include "mini_test.hpp"

using namespace http;

namespace
{

struct Pair
{
    ServerConfig config;
    BufferPool pool;
    Router router;
    IoLoop loop;
    std::string toServer, toClient;
    std::unique_ptr<H2ServerSession> server;
    std::unique_ptr<H2ClientSession> client;

    void start()
    {
        server = std::make_unique<H2ServerSession>(config, pool, router, loop, "test:1",
                                                   [this](std::string_view data) { toClient += data; });
        client = std::make_unique<H2ClientSession>([this](std::string_view data) { toServer += data; });
    }
    void run()
    {
        while (!toServer.empty() || !toClient.empty()) {
            std::string a, b;
            a.swap(toServer);
            b.swap(toClient);
            for (std::size_t at = 0; at < a.size(); at += 777)
                CHECK(server->receive(std::string_view(a).substr(at, 777)));
            for (std::size_t at = 0; at < b.size(); at += 1001)
                CHECK(client->receive(std::string_view(b).substr(at, 1001)));
            server->writable();
        }
    }
};

struct Answer
{
    int status = 0;
    std::string body, error = "none";
    H2ClientSession::Handlers handlers()
    {
        H2ClientSession::Handlers h;
        h.onHead = [this](int s, const H2ClientSession::Headers&) { status = s; };
        h.onBody = [this](std::string_view data) { body += data; };
        h.onEnd = [this](std::string_view e) { error = std::string(e); };
        return h;
    }
};

H2ClientSession::Request post(std::string path, std::string body)
{
    H2ClientSession::Request r;
    r.method = "POST";
    r.authority = "test";
    r.path = std::move(path);
    r.body = std::move(body);
    return r;
}

}  // namespace

TEST(requestsBothWays)
{
    Pair p;
    p.router.onPost("/echo/{name}", [](HttpContext& c) {
        c.text(std::string(c.routeParam("name")) + ":" + std::string(c.request().body.view()));
    });
    p.start();
    Answer small, large, missing;
    p.client->request(post("/echo/a", "hello"), small.handlers());
    const std::string big = tst::blob(9 << 20, 7);  // past every window, both ways
    p.client->request(post("/echo/b", big), large.handlers());
    p.client->request(post("/other", ""), missing.handlers());
    p.run();
    CHECK_EQ(small.status, 200);
    CHECK_EQ(small.body, std::string("a:hello"));
    CHECK_EQ(small.error, std::string());
    CHECK(large.body == "b:" + big && large.error.empty());
    CHECK_EQ(missing.status, 404);
}

TEST(streamedAnswer)
{
    Pair p;
    std::shared_ptr<ResponseStream> stream;
    bool closed = false;
    p.router.onPost("/map", [&](HttpContext& c, std::function<void()> done) {
        stream = std::make_shared<ResponseStream>();
        stream->onClose([&] { closed = true; });
        c.response().stream = stream;
        done();
        stream->write("first ");
    });
    p.start();
    Answer a;
    const std::uint32_t id = p.client->request(post("/map", "x"), a.handlers());
    p.run();
    CHECK_EQ(a.body, std::string("first "));
    stream->write("second");  // later, from outside receive()
    p.run();
    CHECK_EQ(a.body, std::string("first second"));
    CHECK_EQ(a.error, std::string("none"));
    p.client->cancel(id);
    p.run();
    CHECK(closed);

    Answer b;
    p.client->request(post("/map", "x"), b.handlers());
    p.run();
    stream->end();
    p.run();
    CHECK_EQ(b.error, std::string());
}

TEST(sessionsEnd)
{
    Pair p;
    std::function<void()> late;
    p.router.onPost("/late", [&](HttpContext& c, std::function<void()> done) {
        c.text("too late");
        late = std::move(done);
    });
    p.start();
    Answer a;
    p.client->request(post("/late", ""), a.handlers());
    p.run();
    p.server.reset();
    late();  // the handler outlives its session
    CHECK(p.toClient.empty());
    p.client->lost("gone");
    CHECK_EQ(a.error, std::string("gone"));
    CHECK_EQ(p.client->request(post("/late", ""), a.handlers()), 0u);

    p.start();
    Answer b;
    p.client->request(post("/x", ""), b.handlers());
    CHECK(!p.client->receive(std::string("\xff\xff\xff\x00\x00\x00\x00\x00\x00", 9)));
    CHECK(!b.error.empty() && b.error != "none");
}

int main() { return tst::runAll("http_h2_session"); }
