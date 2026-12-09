// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// https with HTTP/2 and HTTP/1.1, chosen by the client in ALPN, and plain http with HTTP/1.1 and h2c on another
// port. Needs a build with -DHTTP_WITH_SSL=ON.
//
//   http_example_tls_server certificate.pem key.pem [port]     (http on port, https on port + 1; default 8080)
//
//   curl -k https://127.0.0.1:8081/                      HTTP/2 (curl offers h2 first)
//   curl -k --http1.1 https://127.0.0.1:8081/            HTTP/1.1
//   curl -k https://127.0.0.1:8081/later                 answered from a worker thread
//   curl -k -d 'some bytes' https://127.0.0.1:8081/echo  the body comes back
//   h2load -n 10000 -c 10 -m 10 https://127.0.0.1:8081/  10 streams at once on each of 10 connections
//
// A self-signed certificate for a test:
//   openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -keyout key.pem -out certificate.pem

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <thread>

#include "http/server.hpp"
#include "json/json.hpp"

namespace {
volatile std::sig_atomic_t stopRequested = 0;
void handleSignal(int) { stopRequested = 1; }
}  // namespace

int main(int argc, char** argv)
try {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s certificate.pem key.pem [port]\n", argv[0]);
        return 2;
    }
    http::Pal pal;
    std::signal(SIGINT, handleSignal);
    std::signal(SIGTERM, handleSignal);

    http::ServerConfig config;
    config.port = argc > 3 ? static_cast<uint16_t>(std::atoi(argv[3])) : 8080;
    config.tls.emplace();
    config.tls->port = static_cast<uint16_t>(config.port + 1);
    config.tls->certificateFile = argv[1];
    config.tls->privateKeyFile = argv[2];
    config.workerThreads = 16;  // /later holds a worker for 100 ms: this many at once
    // HTTP/2 is on by default; these are its limits for each connection.
    config.http2MaxConcurrentStreams = 100;      // streams a client may have open at once
    config.http2InitialWindowSize = 1024 * 1024;  // request body bytes a stream may send ahead

    http::Server server(config);
    server
        .onGet("/",
               [](http::HttpContext& context) {
                   const auto& request = context.request();
                   context.json(json::Json{
                       {"protocol", request.versionMajor == 2 ? "HTTP/2" : "HTTP/1.1"},
                       {"host", std::string(request.headers.get("Host"))},
                       {"path", std::string(request.path)},
                   });
               })
        // A handler that answers later: the work runs on a worker, and the answer goes back on the connection's
        // loop. On HTTP/2 the other streams of the connection go on meanwhile.
        .onGet("/later",
               [&server](http::HttpContext& context, std::function<void()> done) {
                   server.pool().enqueue([&context, done] {
                       std::this_thread::sleep_for(std::chrono::milliseconds(100));  // stands in for real work
                       context.loop().post([&context, done] {
                           context.text("done later\n");
                           done();
                       });
                   });
               })
        .onPost("/echo", [](http::HttpContext& context) {
            const auto& body = context.request().body;
            context.bytes(body.data(), body.size(), "application/octet-stream");
        });

    std::printf("http on %u (HTTP/1.1, h2c), https on %u (h2, HTTP/1.1)\n", config.port, config.tls->port);
    server.run([] { return stopRequested != 0; });
    return 0;
} catch (const std::exception& error) {
    std::fprintf(stderr, "%s\n", error.what());
    return 1;
}
