// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// The smallest server: one route, on one port, for HTTP/1.1 and HTTP/2.
//
//   http_example_minimal_server [port]          (default 8080)
//
//   curl http://127.0.0.1:8080/hello                          HTTP/1.1
//   curl --http2-prior-knowledge http://127.0.0.1:8080/hello  HTTP/2 (h2c)
//
// The same handler answers both: the server finds HTTP/2 from the first bytes of the connection.

#include <cstdlib>

#include "http/server.hpp"

int main(int argc, char** argv)
{
    http::Pal pal;
    http::ServerConfig config;
    config.port = argc > 1 ? static_cast<uint16_t>(std::atoi(argv[1])) : 8080;
    http::Server server(config);
    server.onGet("/hello", [](http::HttpContext& context) {
        context.text(context.request().versionMajor == 2 ? "hello over HTTP/2\n" : "hello over HTTP/1.1\n");
    });
    server.run();  // until the process is stopped (Ctrl-C)
}
