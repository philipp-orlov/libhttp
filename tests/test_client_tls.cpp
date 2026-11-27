// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client over https against http::Server's TLS listener on the same loop: a trusted certificate by host name
// and by address, keep-alive over TLS, a large body both ways, and the refusals: the system's roots (a self-signed
// certificate), a certificate for another name, and verification turned off.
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
    std::string body;
    int error = 0;
    std::string message;
    bool done = false;
};

http::ClientHandlers collect(Result& r)
{
    http::ClientHandlers h;
    h.onHead = [&r](http::ClientResponseHead&& head) { r.status = head.status; };
    h.onBody = [&r](std::string_view b) { r.body.append(b); };
    h.onEnd = [&r] { r.done = true; };
    h.onError = [&r](int code, std::string message) {
        r.error = code;
        r.message = std::move(message);
        r.done = true;
    };
    return h;
}

struct TlsServer
{
    net::IoLoop loop;
    http::ServerConfig config;
    std::unique_ptr<http::Server> server;

    explicit TlsServer(const testsupport::Pki& pki)
    {
        config.host = "127.0.0.1";
        config.port = 0;
        config.tls = http::TlsConfig{testsupport::freePort(), pki.certificate, pki.key};
        server = std::make_unique<http::Server>(config);
        server->onGet("/hello", [](http::HttpContext& c) { c.text("hello over tls"); });
        server->onPost("/echo", [](http::HttpContext& c) {
            c.bytes(c.request().body.data(), c.request().body.size(), "application/octet-stream");
        });
        server->attach(loop);
    }
    ~TlsServer() { server->detach(); }

    Result get(http::Client& client, const std::string& host, const std::string& target = "/hello", std::string body = {})
    {
        Result r;
        http::ClientRequest q;
        q.host = host;
        q.port = config.tls->port;
        q.tls = true;
        q.target = target;
        if (!body.empty()) {
            q.method = "POST";
            q.body = std::move(body);
        }
        client.request(q, collect(r));
        loop.runWhile([&] { return !r.done; });
        return r;
    }
};

}  // namespace

TEST(httpsWithATrustedCertificate)
{
    testsupport::Pki pki;
    TlsServer s(pki);
    http::ClientOptions o;
    o.caFile = pki.certificate;
    http::Client client(s.loop, o);
    Result a = s.get(client, "localhost");
    CHECK_EQ(a.status, 200);
    CHECK_EQ(a.body, std::string("hello over tls"));
    Result b = s.get(client, "localhost", "/echo", std::string(300000, 'q'));
    CHECK_EQ(b.status, 200);
    CHECK_EQ(b.body.size(), std::size_t(300000));
    Result c = s.get(client, "127.0.0.1");
    CHECK_EQ(c.status, 200);
    const auto stats = client.stats();
    CHECK_EQ(stats.connects, std::uint64_t(2));  // localhost once, kept; 127.0.0.1 is another host
    CHECK_EQ(stats.reused, std::uint64_t(1));
}

TEST(httpsRefusesWhatItCannotTrust)
{
    testsupport::Pki pki;
    TlsServer s(pki);
    {
        http::Client client(s.loop);  // the system's roots: the self-signed certificate is not among them
        Result r = s.get(client, "localhost");
        CHECK_EQ(r.error, EPROTO);
        CHECK(r.message.find("certificate verify failed") != std::string::npos);
    }
    {
        http::ClientOptions o;
        o.caFile = pki.otherCertificate;
        http::Client client(s.loop, o);
        Result r = s.get(client, "localhost");
        CHECK_EQ(r.error, EPROTO);
    }
    {
        http::ClientOptions o;
        o.verifyPeer = false;
        http::Client client(s.loop, o);
        Result r = s.get(client, "localhost");
        CHECK_EQ(r.status, 200);
        CHECK_EQ(r.body, std::string("hello over tls"));
    }
}

int main() { return tst::runAll("client_tls"); }
