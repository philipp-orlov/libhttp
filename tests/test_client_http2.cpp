// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client over HTTP/2 against http::Server on the same loop: h2c by prior knowledge, and h2 over TLS by ALPN.
// Many requests share one connection; bodies larger than the windows go both ways; a server stream limit queues the
// rest; a server without HTTP/2 gets HTTP/1.1; a cancel resets one stream and the others go on.
#include <cerrno>
#include <string>

#include "http/client.hpp"
#include "http/server.hpp"
#include "mini_test.hpp"
#include "test_support.hpp"
#include "tls_pki.hpp"

namespace {

struct Result
{
    int status = 0;
    std::string reason;
    std::string body;
    std::string contentType;
    std::string tlsVersion;
    int error = 0;
    bool done = false;
};

http::ClientHandlers collect(Result& r)
{
    http::ClientHandlers h;
    h.onHead = [&r](http::ClientResponseHead&& head) {
        r.status = head.status;
        r.reason = head.reason;
        r.tlsVersion = head.tlsInfo.version;
        for (auto& [k, v] : head.headers)
            if (k == "content-type")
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

struct Fixture
{
    net::IoLoop loop;
    http::ServerConfig config;
    std::unique_ptr<http::Server> server;
    std::size_t peakActive = 0, active = 0;

    explicit Fixture(const testsupport::Pki* pki = nullptr, bool http2 = true, std::uint32_t maxStreams = 100)
    {
        config.host = "127.0.0.1";
        config.port = 0;
        config.http2 = http2;
        config.http2MaxConcurrentStreams = maxStreams;
        if (pki)
            config.tls = http::TlsConfig{testsupport::freePort(), pki->certificate, pki->key};
        server = std::make_unique<http::Server>(config);
        server->onGet("/hello", [](http::HttpContext& c) { c.text("hello there"); });
        server->onHead("/hello", [](http::HttpContext& c) { c.text("hello there"); });
        server->onPost("/echo", [](http::HttpContext& c) {
            c.bytes(c.request().body.data(), c.request().body.size(), "application/octet-stream");
        });
        server->onGet("/big", [](http::HttpContext& c) {
            const std::string body(3 << 20, 'b');
            c.bytes(body.data(), body.size(), "application/octet-stream");
        });
        // Answered a little later: the streams overlap.
        server->onGet("/slow", [this](http::HttpContext& c, std::function<void()> done) {
            peakActive = std::max(peakActive, ++active);
            c.loop().addTimer(std::chrono::milliseconds(20), [this, &c, done] {
                --active;
                c.text("slow");
                done();
            });
        });
        server->attach(loop);
    }
    ~Fixture() { server->detach(); }

    http::ClientRequest request(const std::string& target, bool tls = false)
    {
        http::ClientRequest q;
        q.host = tls ? "localhost" : "127.0.0.1";
        q.port = tls ? server->boundTlsPort() : server->boundPort();
        q.tls = tls;
        q.target = target;
        return q;
    }
};

http::ClientOptions h2c()
{
    http::ClientOptions o;
    o.http2PriorKnowledge = true;
    return o;
}

}  // namespace

TEST(h2cGetPostHeadAndNotFound)
{
    Fixture f;
    http::Client client(f.loop, h2c());
    Result a, b, c, d;
    client.request(f.request("/hello"), collect(a));
    f.loop.runWhile([&] { return !a.done; });
    CHECK_EQ(a.status, 200);
    CHECK_EQ(a.reason, std::string("OK"));
    CHECK_EQ(a.body, std::string("hello there"));
    CHECK(a.contentType.find("text/plain") == 0);

    http::ClientRequest post = f.request("/echo");
    post.method = "POST";
    post.body = std::string(3 << 20, 'z');  // more than the server's windows
    client.request(post, collect(b));
    http::ClientRequest head = f.request("/hello");
    head.method = "HEAD";
    client.request(head, collect(c));
    client.request(f.request("/missing"), collect(d));
    f.loop.runWhile([&] { return !b.done || !c.done || !d.done; });
    CHECK_EQ(b.status, 200);
    CHECK(b.body == post.body);
    CHECK_EQ(c.status, 200);
    CHECK(c.body.empty());
    CHECK_EQ(d.status, 404);
    CHECK_EQ(client.stats().connects, std::uint64_t(1));
}

TEST(h2cManyStreamsOnOneConnectionAndALargeDownload)
{
    Fixture f;
    http::Client client(f.loop, h2c());
    std::vector<Result> results(50);
    for (auto& r : results)
        client.request(f.request("/slow"), collect(r));
    Result big;
    client.request(f.request("/big"), collect(big));
    f.loop.runWhile([&] {
        for (auto& r : results)
            if (!r.done)
                return true;
        return !big.done;
    });
    for (auto& r : results) {
        CHECK_EQ(r.status, 200);
        CHECK_EQ(r.body, std::string("slow"));
    }
    CHECK_EQ(big.body.size(), std::size_t(3 << 20));
    CHECK_EQ(client.stats().connects, std::uint64_t(1));
    CHECK(f.peakActive > 10);  // they overlapped: multiplexed, not one after another
}

TEST(theServersStreamLimitQueuesTheRest)
{
    Fixture f(nullptr, true, 4);
    http::Client client(f.loop, h2c());
    std::vector<Result> results(30);
    for (auto& r : results)
        client.request(f.request("/slow"), collect(r));
    f.loop.runWhile([&] {
        for (auto& r : results)
            if (!r.done)
                return true;
        return false;
    });
    for (auto& r : results)
        CHECK_EQ(r.status, 200);
    CHECK_EQ(client.stats().connects, std::uint64_t(1));
    CHECK(f.peakActive <= 4);
}

TEST(aCancelResetsOneStreamOnly)
{
    Fixture f;
    http::Client client(f.loop, h2c());
    Result a, b;
    const std::uint64_t id = client.request(f.request("/slow"), collect(a));
    client.request(f.request("/slow"), collect(b));
    f.loop.runWhile([&] { return f.active < 2; });
    client.cancel(id);
    f.loop.runWhile([&] { return !a.done || !b.done; });
    CHECK_EQ(a.error, ECANCELED);
    CHECK_EQ(b.status, 200);
    Result c;
    client.request(f.request("/hello"), collect(c));
    f.loop.runWhile([&] { return !c.done; });
    CHECK_EQ(c.status, 200);
    CHECK_EQ(client.stats().connects, std::uint64_t(1));
}

TEST(h2OverTlsByAlpn)
{
    testsupport::Pki pki;
    Fixture f(&pki);
    http::ClientOptions o;
    o.caFile = pki.certificate;
    o.http2 = true;
    http::Client client(f.loop, o);
    std::vector<Result> results(20);
    for (auto& r : results)
        client.request(f.request("/slow", true), collect(r));
    http::ClientRequest post = f.request("/echo", true);
    post.method = "POST";
    post.body = std::string(2 << 20, 'q');
    Result echoed;
    client.request(post, collect(echoed));
    f.loop.runWhile([&] {
        for (auto& r : results)
            if (!r.done)
                return true;
        return !echoed.done;
    });
    for (auto& r : results) {
        CHECK_EQ(r.status, 200);
        CHECK(r.tlsVersion.rfind("TLSv1.", 0) == 0);  // (each stream has the TLS facts of the connection)
    }
    CHECK(echoed.body == post.body);
    CHECK_EQ(client.stats().connects, std::uint64_t(1));  // all of them waited for the first connection's ALPN
    CHECK(f.peakActive > 10);
}

TEST(aServerWithoutHttp2GetsHttp11)
{
    testsupport::Pki pki;
    Fixture f(&pki, false);
    http::ClientOptions o;
    o.caFile = pki.certificate;
    o.http2 = true;
    o.maxConnectionsPerHost = 4;
    http::Client client(f.loop, o);
    std::vector<Result> results(8);
    for (auto& r : results)
        client.request(f.request("/slow", true), collect(r));
    f.loop.runWhile([&] {
        for (auto& r : results)
            if (!r.done)
                return true;
        return false;
    });
    for (auto& r : results) {
        CHECK_EQ(r.status, 200);
        CHECK_EQ(r.body, std::string("slow"));
    }
    CHECK_EQ(client.stats().connects, std::uint64_t(4));  // HTTP/1.1: one request at a time on each
}

int main() { return tst::runAll("client_http2"); }
