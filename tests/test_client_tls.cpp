// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client over https against http::Server's TLS listener on the same loop: a trusted certificate by host name
// and by address, keep-alive over TLS, a large body both ways, and the refusals: the system's roots (a self-signed
// certificate), a certificate for another name, and verification turned off. One server takes its certificate as PEM
// text and port 0 (`boundTlsPort`).
#include <cerrno>
#include <cstdio>
#include <string>

#include "http/client.hpp"
#include "http/internal/tls_stream.hpp"
#include "http/server.hpp"
#include "http/websocket_connection.hpp"
#include "mini_test.hpp"
#include "net/connect.hpp"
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
    http::ClientTlsInfo tls;
};

http::ClientHandlers collect(Result& r)
{
    http::ClientHandlers h;
    h.onHead = [&r](http::ClientResponseHead&& head) {
        r.status = head.status;
        r.tls = head.tlsInfo;
    };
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

    std::uint16_t port = 0;
    std::vector<std::shared_ptr<http::WebSocketConnection>> sockets;

    static std::string readFile(const char* path)
    {
        std::string out;
        if (FILE* f = std::fopen(path, "rb")) {
            char buffer[4096];
            for (std::size_t n; (n = std::fread(buffer, 1, sizeof buffer, f)) > 0;)
                out.append(buffer, n);
            std::fclose(f);
        }
        return out;
    }

    explicit TlsServer(const testsupport::Pki& pki, bool fromPem = false,
                       const std::function<void(http::TlsConfig&)>& configure = nullptr)
    {
        config.host = "127.0.0.1";
        config.port = 0;
        config.tls = http::TlsConfig{testsupport::freePort(), pki.certificate, pki.key};
        if (fromPem) {
            config.httpEnabled = false;
            config.tls->port = 0;
            config.tls->certificateFile.clear();
            config.tls->privateKeyFile.clear();
            config.tls->certificatePem = readFile(pki.certificate);
            config.tls->privateKeyPem = readFile(pki.key);
        }
        if (configure)
            configure(*config.tls);
        server = std::make_unique<http::Server>(config);
        server->onGet("/hello", [](http::HttpContext& c) { c.text("hello over tls"); });
        server->onPost("/echo", [](http::HttpContext& c) {
            c.bytes(c.request().body.data(), c.request().body.size(), "application/octet-stream");
        });
        server->onWebSocket("/ws", [this](std::shared_ptr<http::WebSocketConnection> c) {
            http::WebSocketConnection* raw = c.get();
            c->onMessage([raw](std::string_view data, bool binary) { raw->send(data, binary); });
            sockets.push_back(c);
        });
        server->attach(loop);
        port = server->boundTlsPort();
    }
    ~TlsServer() { server->detach(); }

    Result get(http::Client& client, const std::string& host, const std::string& target = "/hello", std::string body = {})
    {
        Result r;
        http::ClientRequest q;
        q.host = host;
        q.port = port;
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
    CHECK(a.tls.version.rfind("TLSv1.", 0) == 0);  // the TLS version, and the issuer of the server's certificate
    CHECK_EQ(a.tls.issuer, std::string("localhost"));
    Result b = s.get(client, "localhost", "/echo", std::string(300000, 'q'));
    CHECK_EQ(b.status, 200);
    CHECK_EQ(b.body.size(), std::size_t(300000));
    Result c = s.get(client, "127.0.0.1");
    CHECK_EQ(c.status, 200);
    const auto stats = client.stats();
    CHECK_EQ(stats.connects, std::uint64_t(2));  // localhost once, kept; 127.0.0.1 is another host
    CHECK_EQ(stats.reused, std::uint64_t(1));
}

TEST(aServerWithItsCertificateAsPemText)
{
    testsupport::Pki pki;
    TlsServer s(pki, true);
    CHECK(s.port != 0);
    CHECK_EQ(s.server->boundPort(), std::uint16_t(0));
    http::ClientOptions o;
    o.caFile = pki.certificate;
    http::Client client(s.loop, o);
    Result r = s.get(client, "localhost");
    CHECK_EQ(r.status, 200);
    CHECK_EQ(r.body, std::string("hello over tls"));
}

TEST(webSocketOverTls)
{
    testsupport::Pki pki;
    TlsServer s(pki);
    http::ClientOptions o;
    o.caFile = pki.certificate;
    http::Client client(s.loop, o);
    http::ClientRequest q;
    q.host = "localhost";
    q.port = s.port;
    q.tls = true;
    q.target = "/ws";
    std::string got;
    bool open = false;
    int closed = 0;
    http::ClientWebSocketHandlers h;
    h.onOpen = [&](http::ClientResponseHead&&) { open = true; };
    h.onMessage = [&](std::string_view data, bool) { got.assign(data); };
    h.onClose = [&](int code, std::string) { closed = code; };
    const std::uint64_t id = client.webSocket(q, h);
    s.loop.runWhile([&] { return !open; });
    client.webSocketSend(id, "secure echo", false);
    s.loop.runWhile([&] { return got.empty(); });
    CHECK_EQ(got, std::string("secure echo"));
    client.webSocketClose(id);
    s.loop.runWhile([&] { return closed == 0; });
    CHECK_EQ(closed, 1000);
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

#if !defined(HTTP_TLS_SCHANNEL)
TEST(clientCertificates)
{
    testsupport::Pki pki;
    http::TlsSettings own;
    own.certificate = TlsServer::readFile(pki.certificate);
    own.privateKey = TlsServer::readFile(pki.key);
    own.ca = own.certificate;
    own.verify = http::TlsSettings::Verify::Require;
    TlsServer s(pki, true, [&](http::TlsConfig& tls) { tls.settings = own; });
    http::ClientOptions o;
    o.tls.emplace();
    o.tls->ca = own.ca;
    {
        http::Client client(s.loop, o);
        Result r = s.get(client, "localhost");  // no certificate: the server's alert tells why
        CHECK_EQ(r.error, EPROTO);
        CHECK(r.message.find("certificate required") != std::string::npos);
    }
    o.tls->certificate = own.certificate;
    o.tls->privateKey = own.privateKey;
    http::Client client(s.loop, o);
    CHECK_EQ(s.get(client, "localhost").status, 200);
}

TEST(aCertificateReplacedWhileServing)
{
    testsupport::Pki pki;
    const std::string first = TlsServer::readFile(pki.certificate), second = TlsServer::readFile(pki.otherCertificate);
    for (const bool asSettings : {false, true}) {
        TlsServer s(pki, true, [&](http::TlsConfig& tls) {
            if (!asSettings)
                return;
            tls.settings.emplace();
            tls.settings->certificate = first;
            tls.settings->privateKey = TlsServer::readFile(pki.key);
        });
        std::string seen;
        const auto options = [&](const std::string& protocol) {
            http::ClientOptions o;
            o.tls.emplace();
            o.tls->ca = first + second;
            if (!protocol.empty())
                o.tls->protocols = {protocol};
            o.checkServer = [&](const std::string&, const std::string& der) {
                seen = der;
                return std::string();
            };
            return o;
        };
        http::Client kept(s.loop, options(""));
        CHECK_EQ(s.get(kept, "127.0.0.1").status, 200);
        const std::string before = seen;
        bool refused = false;
        try {
            s.server->setCertificate(first, TlsServer::readFile(pki.otherKey));
        } catch (const std::runtime_error&) {
            refused = true;
        }
        CHECK(refused);
        CHECK_EQ(s.get(kept, "127.0.0.1").status, 200);
        s.server->setCertificate(second, TlsServer::readFile(pki.otherKey));
        CHECK_EQ(s.get(kept, "127.0.0.1").status, 200);  // on its connection from before
        CHECK_EQ(seen, before);
        http::Client fresh(s.loop, options(""));
        CHECK_EQ(s.get(fresh, "127.0.0.1").status, 200);
        CHECK(!seen.empty() && seen != before);

        // The challenge's certificate is for the authority only, and only while there is one.
        const std::string normal = seen;
        const auto asAuthority = [&] {
            http::TlsSettings settings;
            settings.protocols = {"acme-tls/1"};
            std::string certificate;
            bool done = false;
            std::shared_ptr<http::internal::TlsStream> stream;
            sockaddr_storage address;
            socklen_t length = 0;
            CHECK(net::numericAddress("127.0.0.1", s.port, address, length));
            net::TcpConnect connect(s.loop);
            connect.start(address, length, std::chrono::seconds(5), [&](int fd, int error) {
                CHECK_EQ(error, 0);
                stream = std::make_shared<http::internal::TlsStream>(std::make_shared<net::TcpConnection>(s.loop, fd),
                                                                     http::internal::makeClientTlsContext(settings), "localhost", false);
                static const unsigned char text[] = "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n";
                stream->asyncWrite(text, sizeof text - 1, [&](net::IoResult) {
                    const http::TlsDetails d = stream->details();
                    if (d.protocol == "acme-tls/1" && !d.peer.empty())
                        certificate = d.peer[0];
                    done = true;
                });
            });
            s.loop.runWhile([&] { return !done; });
            if (stream)
                stream->close();
            return certificate;
        };
        s.server->setAcmeChallenge(first, TlsServer::readFile(pki.key));
        CHECK_EQ(asAuthority(), before);
        http::Client other(s.loop, options(""));
        CHECK_EQ(s.get(other, "127.0.0.1").status, 200);
        CHECK_EQ(seen, normal);
        s.server->setAcmeChallenge("", "");
        CHECK(asAuthority().empty());  // no protocol in common
    }
}

TEST(aRunningServerGetsCertificatesForNames)
{
    testsupport::Pki pki;
    const std::string first = TlsServer::readFile(pki.certificate), second = TlsServer::readFile(pki.otherCertificate);
    const std::string firstKey = TlsServer::readFile(pki.key), secondKey = TlsServer::readFile(pki.otherKey);
    for (const bool asSettings : {false, true}) {
        TlsServer s(pki, true, [&](http::TlsConfig& tls) {
            if (!asSettings)
                return;
            tls.settings.emplace();
            tls.settings->certificate = first;
            tls.settings->privateKey = firstKey;
            tls.names.emplace_back("*.test", *tls.settings);
        });
        std::string seen;
        const auto options = [&](const std::string& name) {
            http::ClientOptions o;
            o.tls.emplace();
            o.tls->ca = first + second;
            o.tls->protocols = {"h2", "http/1.1"};
            o.tlsServerName = name;
            o.checkServer = [&](const std::string&, const std::string& der) {
                seen = der;
                return std::string();
            };
            return o;
        };
        const auto certificateFor = [&](const std::string& name) {
            http::Client client(s.loop, options(name));
            CHECK_EQ(s.get(client, "127.0.0.1").status, 200);
            return seen;
        };
        http::Client kept(s.loop, options("own.test"));
        CHECK_EQ(s.get(kept, "127.0.0.1").status, 200);
        const std::string plain = seen;

        s.server->setCertificate("Own.Test", second, secondKey);
        const std::string own = certificateFor("own.test");
        CHECK(!own.empty() && own != plain);
        CHECK_EQ(certificateFor("OWN.test"), own);
        CHECK_EQ(certificateFor("a.own.test"), plain);
        CHECK_EQ(certificateFor("own.tes"), plain);
        CHECK_EQ(certificateFor("localhost"), plain);
        seen.clear();
        CHECK_EQ(s.get(kept, "127.0.0.1").status, 200);  // on its connection from before
        CHECK(seen.empty());

        // A key of another certificate changes nothing, and neither does another certificate for the other names.
        bool refused = false;
        try {
            s.server->setCertificate("own.test", first, secondKey);
        } catch (const std::runtime_error&) {
            refused = true;
        }
        CHECK(refused);
        CHECK_EQ(certificateFor("own.test"), own);
        s.server->setCertificate(second, secondKey);
        s.server->setCertificate("own.test", first, firstKey);
        CHECK_EQ(certificateFor("own.test"), plain);
        CHECK_EQ(certificateFor("localhost"), own);

        s.server->setCertificate("own.test", "", "");
        s.server->setCertificate("never.there", "", "");
        CHECK_EQ(certificateFor("localhost"), own);
        CHECK_EQ(certificateFor("own.test"), asSettings ? plain : own);  // what TlsConfig::names has, or the first one
    }
}

TEST(certificatesByServerName)
{
    testsupport::Pki pki;
    const std::string first = TlsServer::readFile(pki.certificate), second = TlsServer::readFile(pki.otherCertificate);
    TlsServer s(pki, true, [&](http::TlsConfig& tls) {
        tls.settings.emplace();
        tls.settings->certificate = first;
        tls.settings->privateKey = TlsServer::readFile(pki.key);
        http::TlsSettings other;
        other.certificate = second;
        other.privateKey = TlsServer::readFile(pki.otherKey);
        tls.names.emplace_back("*.Other.test", other);
    });
    const auto certificateFor = [&](const std::string& name) {
        std::string seen;
        http::ClientOptions o;
        o.tls.emplace();
        o.tls->ca = first + second;
        o.tlsServerName = name;
        o.checkServer = [&](const std::string& host, const std::string& der) {
            CHECK_EQ(host, name);
            seen = der;
            return std::string();
        };
        http::Client client(s.loop, o);
        CHECK_EQ(s.get(client, "127.0.0.1").status, 200);
        return seen;
    };
    const std::string plain = certificateFor("localhost");
    CHECK(!plain.empty());
    CHECK(certificateFor("a.other.test") != plain);
    CHECK_EQ(certificateFor("a.b.other.test"), plain);  // "*" stands for one label

    http::ClientOptions o;
    o.tls.emplace();
    o.tls->ca = first;
    o.checkServer = [](const std::string&, const std::string&) { return std::string("not this one"); };
    http::Client client(s.loop, o);
    CHECK_EQ(s.get(client, "localhost").message, std::string("not this one"));
}
#endif

int main() { return tst::runAll("client_tls"); }
