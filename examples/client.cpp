// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// http::Client over HTTP/1.1 or HTTP/2: sends a request (or many at once) and prints the answer.
//
//   http_example_client [options] URL
//     --http2      https: offer h2 in ALPN; http: speak h2c from the first byte (prior knowledge)
//     -n COUNT     send COUNT requests at once (default 1)
//     -d DATA      POST DATA as the body
//     -k           do not check the server's certificate (a test server)
//
//   http_example_client http://127.0.0.1:8080/hello
//   http_example_client --http2 http://127.0.0.1:8080/hello           h2c
//   http_example_client --http2 -k -n 50 https://127.0.0.1:8081/      50 streams on one connection
//   http_example_client -k -n 50 https://127.0.0.1:8081/              HTTP/1.1: a pool of connections
//
// One request prints the status, the headers and the body. Many print a summary: how many succeeded, and how many
// connections they took.

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "http/client.hpp"

namespace {

// http[s]://host[:port][/target]; false when it is not that.
bool parseUrl(const std::string& url, http::ClientRequest& request)
{
    std::string rest;
    if (url.rfind("https://", 0) == 0) {
        request.tls = true;
        request.port = 443;
        rest = url.substr(8);
    } else if (url.rfind("http://", 0) == 0) {
        rest = url.substr(7);
    } else {
        return false;
    }
    const size_t slash = rest.find('/');
    std::string authority = rest.substr(0, slash);
    request.target = slash == std::string::npos ? "/" : rest.substr(slash);
    size_t colon = authority.rfind(':');
    if (!authority.empty() && authority.front() == '[') {  // [IPv6]:port
        const size_t close = authority.find(']');
        if (close == std::string::npos)
            return false;
        request.host = authority.substr(1, close - 1);
        colon = authority.find(':', close);
    } else {
        request.host = authority.substr(0, colon);
    }
    if (colon != std::string::npos)
        request.port = static_cast<std::uint16_t>(std::atoi(authority.c_str() + colon + 1));
    return !request.host.empty() && request.port != 0;
}

}  // namespace

int main(int argc, char** argv)
{
    sys::Pal pal;  // (sockets on Windows)
    http::ClientOptions options;
    http::ClientRequest request;
    bool http2 = false;
    int count = 1;
    std::string url;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--http2")) {
            http2 = true;
        } else if (!std::strcmp(argv[i], "-k")) {
            options.verifyPeer = false;
        } else if (!std::strcmp(argv[i], "-n") && i + 1 < argc) {
            count = std::max(1, std::atoi(argv[++i]));
        } else if (!std::strcmp(argv[i], "-d") && i + 1 < argc) {
            request.method = "POST";
            request.body = argv[++i];
            request.headers.emplace_back("Content-Type", "application/octet-stream");
        } else {
            url = argv[i];
        }
    }
    if (!parseUrl(url, request)) {
        std::fprintf(stderr, "usage: %s [--http2] [-n COUNT] [-d DATA] [-k] http[s]://host[:port][/path]\n", argv[0]);
        return 2;
    }
    // HTTP/2 over TLS is offered in ALPN, and the server decides. Over plain http there is nothing to negotiate
    // with: the client speaks HTTP/2 from the first byte, so the server must accept h2c.
    options.http2 = http2;
    options.http2PriorKnowledge = http2;
    options.maxConnectionsPerHost = 8;  // HTTP/1.1 runs one request at a time on each

    net::IoLoop loop;
    http::Client client(loop, options);
    int finished = 0, succeeded = 0;
    const auto start = std::chrono::steady_clock::now();
    for (int i = 0; i < count; ++i) {
        http::ClientHandlers handlers;
        handlers.onHead = [count, &succeeded](http::ClientResponseHead&& head) {
            if (head.status < 400)
                ++succeeded;
            if (count > 1)
                return;
            std::printf("%d %s\n", head.status, head.reason.c_str());
            for (const auto& [name, value] : head.headers)
                std::printf("%s: %s\n", name.c_str(), value.c_str());
            std::printf("\n");
        };
        handlers.onBody = [count](std::string_view bytes) {
            if (count == 1)
                std::fwrite(bytes.data(), 1, bytes.size(), stdout);
        };
        handlers.onEnd = [&finished] { ++finished; };
        handlers.onError = [&finished](int code, std::string message) {
            std::fprintf(stderr, "error %d: %s\n", code, message.c_str());
            ++finished;
        };
        client.request(request, std::move(handlers));
    }
    loop.runWhile([&] { return finished < count; });
    if (count > 1) {
        const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        std::printf("%d of %d succeeded in %.3f s on %llu connection(s)\n", succeeded, count, seconds,
                    static_cast<unsigned long long>(client.stats().connects));
    }
    return succeeded == count ? 0 : 1;
}
