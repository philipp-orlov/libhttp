// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "http/io_loop.hpp"
#include "http/memory_pool.hpp"
#include "http/raw_connection.hpp"
#include "http/route_pattern.hpp"
#include "http/router.hpp"
#include "http/static_files.hpp"
#include "http/response_stream.hpp"
#include "http/streaming_connection.hpp"
#include "http/thread_pool.hpp"
#include "http/tls_settings.hpp"
#include "http/websocket_connection.hpp"

namespace http {

class Session;
namespace internal {
struct ServerTls;
struct SessionPool;
}

struct TlsConfig
{
    uint16_t port = 8443;
    std::string certificateFile;
    std::string privateKeyFile;
    /// The certificate chain and the key as PEM text, in place of the files (when `certificateFile` is empty).
    std::string certificatePem;
    std::string privateKeyPem;
    std::string passphrase;  ///< of an encrypted key given as PEM text
    /// All of it as settings, in place of the members above: also the authorities of client certificates. ALPN's names
    /// are the server's own (`protocols` is not read).
    std::optional<TlsSettings> settings;
    /// Certificates by the name in the client's hello (SNI), beside `settings`; "*.example.com" takes one label.
    std::vector<std::pair<std::string, TlsSettings>> names;
};

struct ServerConfig
{
    std::string host = "0.0.0.0";
    uint16_t port = 8080;
    bool httpEnabled = true;
    std::optional<TlsConfig> tls;

    // 0 => hardware_concurrency() reactor threads, each with its own
    // epoll/IOCP loop and (on Linux) its own SO_REUSEPORT accept queue.
    unsigned ioThreads = 0;

    // Worker threads for Server::pool(), used by handlers to offload long or
    // CPU-bound work off the reactor threads.
    // 0 => 2 threads. Created by pool() or before run() accepts connections.
    unsigned workerThreads = 0;
    size_t workerQueueCapacity = 128;
    size_t reactorTaskCapacity = 1024;
    size_t reactorTimerCapacity = 4096;
    size_t maxConnectionsPerLoop = 256;
    // Concurrent connections one client address may hold on one reactor
    // (connections spread over ioThreads loops, so the server-wide cap is up
    // to ioThreads times this). 0 = unlimited.
    size_t maxConnectionsPerIp = 0;
    // Counts all addresses of an IPv6 /64 network as one address for maxConnectionsPerIp. One customer of a provider
    // has at least such a network, so a limit for each single address stops nobody there.
    bool ipv6NetworkIsOneIp = false;
    size_t maxWebSocketMessageBytes = 1024 * 1024;
    size_t maxWebSocketQueuedBytes = 4 * 1024 * 1024;
    // The largest buffer a connection keeps between requests, and that an idle pooled Session keeps. Lower it on a
    // small device: what stays allocated after a burst is about ioThreads x maxConnectionsPerLoop x 6 x this.
    size_t maxRetainedSessionBytes = 64 * 1024;
    // A browser sends Origin on a WebSocket handshake and does not confine it to the page's own site. Off by
    // default, so cross-site sockets are accepted. When true and allowedOrigins is empty, refuse an Origin whose
    // host differs from the Host header. Clients other than browsers send no Origin and are not affected.
    bool webSocketSameOrigin = false;
    size_t maxWebSocketQueuedFrames = 256;
    // What a send does when the frames waiting for a slow client would pass
    // maxWebSocketQueuedFrames or maxWebSocketQueuedBytes: false closes the
    // connection; true drops the oldest waiting Text/Binary frames (never one
    // the socket has started to take, never a control frame) until the new
    // one fits, and closes only if it still does not. For live feeds, where
    // a stale frame is worth less than a fresh one.
    bool dropOldestWebSocketFrames = false;
    // Text frames sent through WebSocketConnection::send are checked to be
    // UTF-8 (one that is not closes the connection). A server that sends only
    // text it produced itself (JSON from json::Json, say) can skip the scan.
    bool validateOutgoingWebSocketText = true;
    BufferPool::Config buffers;

    size_t maxHeaderBytes = 64 * 1024;
    size_t maxBodyBytes = 256ull * 1024 * 1024;  // generous cap for image uploads
    int keepAliveTimeoutSeconds = 75;
    // Every this many seconds each loop looks over its WebSocket connections;
    // one that has carried nothing since the last look, and has nothing half
    // read or written, gives its buffers back (a few KiB each: what lets a
    // server hold very many idle sockets). Busy connections keep theirs. 0 = never.
    int idleTrimSeconds = 10;
    int requestTimeoutSeconds = 120;
    // A client has this long, from its first byte (or from accept), to
    // finish the request line and headers; the rest of the request is
    // bounded by requestTimeoutSeconds. 0 disables.
    int headerReadTimeoutSeconds = 10;
    bool reusePort = true;
    std::string serverHeader = "ws";

    // Value echoed in Access-Control-Allow-Origin on every response, and the
    // switch for preflight (OPTIONS) CORS headers. Empty disables CORS: a
    // browser on another origin then cannot call the API at all.
    std::string corsAllowOrigin;

    // Host names (no port; IPv6 literals in brackets) this server answers
    // to, compared case-insensitively against the Host header. A request for
    // any other name gets 421, which is what stops a DNS-rebinding page from
    // talking to a service bound to a private address. Empty accepts any
    // Host -- unsafe on anything but a trusted network.
    std::vector<std::string> allowedHosts;

    // Origins ("https://ops.example:8443") allowed to open a WebSocket, which
    // browsers do not confine by the same-origin policy. A handshake carrying
    // another Origin gets 403; one with no Origin (not a browser) is let
    // through. Empty accepts any Origin.
    std::vector<std::string> allowedOrigins;

    // HTTP/2 (RFC 9113): offered as "h2" in TLS ALPN (OpenSSL builds), and taken on a plain connection that starts
    // with the HTTP/2 preface (h2c by prior knowledge). The same routes, handlers and static files serve both.
    // WebSocket upgrades and raw routes stay HTTP/1.1: a browser opens those on a connection of their own.
    bool http2 = true;
    // Streams one HTTP/2 connection may have open at once (SETTINGS_MAX_CONCURRENT_STREAMS). Streams the peer
    // resets while their handler still runs count too, up to twice this.
    uint32_t http2MaxConcurrentStreams = 100;
    // What a client may send ahead on each stream (SETTINGS_INITIAL_WINDOW_SIZE): large enough that an upload is
    // not held back by the round trip.
    uint32_t http2InitialWindowSize = 1024 * 1024;

    // Request headers a CORS preflight may be granted; others named in
    // Access-Control-Request-Headers are left out of the reply.
    std::vector<std::string> corsAllowedHeaders = {"Content-Type", "Authorization",
                                                   "X-Requested-With", "Accept"};
};

// Fluent HTTP + WebSocket server:
//   Server server(config);
//   server.onGet("/health", [](HttpContext& context){ context.json({{"status","ok"}}); })
//         .onPost("/upload/{name}", [](HttpContext& context, std::function<void()> done){ ... })
//         .onStaticFiles("/static", "./public")
//         .onWebSocket("/ws", [](std::shared_ptr<WebSocketConnection> ws){ ... });
//   server.run();
class Server
{
public:
    explicit Server(ServerConfig config = {});
    ~Server();
    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    template <class F>
    Server& onGet(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onGet(std::move(pattern), std::forward<F>(handlerFunction),
                      std::move(defaultValues));
        return *this;
    }
    template <class F>
    Server& onHead(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onHead(std::move(pattern), std::forward<F>(handlerFunction),
                       std::move(defaultValues));
        return *this;
    }
    template <class F>
    Server& onPost(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onPost(std::move(pattern), std::forward<F>(handlerFunction),
                       std::move(defaultValues));
        return *this;
    }
    template <class F>
    Server& onPut(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onPut(std::move(pattern), std::forward<F>(handlerFunction),
                      std::move(defaultValues));
        return *this;
    }
    template <class F>
    Server& onPatch(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onPatch(std::move(pattern), std::forward<F>(handlerFunction),
                        std::move(defaultValues));
        return *this;
    }
    template <class F>
    Server& onDelete(std::string pattern, F&& handlerFunction, RouteDefaults defaultValues = {})
    {
        router_.onDelete(std::move(pattern), std::forward<F>(handlerFunction),
                         std::move(defaultValues));
        return *this;
    }

    Server& onStaticFiles(std::string urlPrefix, std::string rootDir);
    Server& onStaticFiles(std::string urlPrefix, std::string rootDir,
                          StaticFileHandler::Options options);
    Server& onWebSocket(std::string pattern, WebSocketHandler handler);
    // The same with a per-route accept hook, sub-protocols and limits.
    Server& onWebSocket(std::string pattern, WebSocketHandler handler, WebSocketRouteOptions options);
    // GET only: a long-lived, server-push response (see streaming_connection.hpp).
    Server& onStream(std::string pattern, StreamHandler handler);
    // Takes over connections whose request head `match` claims, from the first byte of that request: the handler reads
    // and writes the raw byte stream (see RawConnection). Checked in order of registration, before any other route and
    // before the allowedHosts check, at the start of each request on a connection. While any raw route exists, a request
    // is parsed only once its whole head has arrived. Register before run().
    Server& onRaw(RawMatch match, RawHandler handler, RawRouteOptions options = {});

    // Replaces the built-in `404 Not Found` body for a path no route and no
    // static handler claimed. Useful when routes are registered from data
    // and a caller cannot guess them -- the handler can list what does exist.
    // The status is already set to 404 when it runs; 405 is not routed here,
    // since the path did match, only the method did not.
    Server& onNotFound(std::function<void(HttpContext&)> handler)
    {
        notFound_ = std::move(handler);
        return *this;
    }

    // Every request that no route, stream, WebSocket or static file route took: the asynchronous form, before the
    // 404 or 405 the server would answer. For a host with its own routing (pechka's Bun.serve).
    Server& onRequest(Handler handler)
    {
        fallback_ = std::move(handler);
        return *this;
    }
    // Every WebSocket upgrade that no WebSocket route took, on any path. Its accept hook may pass a request on to the
    // plain routes and onRequest (status 0).
    Server& onWebSocketFallback(WebSocketHandler handler, WebSocketRouteOptions options);

    // Lazily creates (on first call) and returns the worker thread
    // pool, sized from config_.workerThreads (default 2 if unset).
    ThreadPool& pool();

    // The caller coordinates shutdown; reactors run on dedicated threads.
    // shouldStop is polled on the caller, suitable for a sig_atomic_t flag.
    // onListening, when given, runs once the listening sockets are bound, so
    // a client that waits for it cannot be refused.
    void run(std::function<bool()> shouldStop = {}, std::function<void()> onListening = {});
    void stop();

    // Serve on a loop the caller owns and runs, instead of run()'s threads: handlers run on that loop's thread, with
    // no hop. One loop (ioThreads is taken as 1). Throws what binding the port throws. detach() closes the listeners
    // and every connection; call both on the loop's thread. A server is run() or attached, once.
    void attach(IoLoop& loop);
    // The same, and up to `helpers` loops of their own threads, started when first needed: the caller's loop keeps up
    // to `localConnections` connections at a time, and the connections past them go to the helpers in turn. The
    // handlers of a helper's connections run on its thread: a handler that answers from the caller's loop posts to
    // HttpContext::loop() to touch the context again. Register the routes before the first helper starts:
    // the helpers read them with no lock. detach() stops the helpers and waits for them.
    void attach(IoLoop& loop, unsigned helpers, size_t localConnections);
    void detach();
    // A graceful end of an attached server: it takes no more connections, closes the ones that wait for a request, and
    // closes each other one once it has answered (a WebSocket, once it closes). `done` runs on the caller's loop when
    // none is left; detach() may be called at any time, also then. On the loop's thread, once.
    void drain(std::function<void()> done);
    // The port of the HTTP listener: the one the system chose when port 0 was asked. 0 before listening.
    uint16_t boundPort() const;
    /// The same for the HTTPS listener.
    uint16_t boundTlsPort() const;

    /// Another certificate chain and key (PEM text) for the connections that come from now on; those that are there keep
    /// theirs. The other settings stay. From any thread. Throws std::runtime_error when they are not usable: nothing
    /// changes then.
    void setCertificate(const std::string& certificatePem, const std::string& privateKeyPem);
    /// The same for the clients that ask for `name` (SNI), before TlsConfig::names; empty texts: they get what the others
    /// get. For names that come and go while the server runs. The name as it is: "*" means nothing. OpenSSL only: throws
    /// std::runtime_error elsewhere.
    void setCertificate(const std::string& name, const std::string& certificatePem, const std::string& privateKeyPem);
    /// The certificate for an ACME authority that checks a name by "tls-alpn-01" (RFC 8737); empty texts end it. From any
    /// thread. OpenSSL only: throws std::runtime_error elsewhere.
    void setAcmeChallenge(const std::string& certificatePem, const std::string& privateKeyPem);

    const ServerConfig& config() const { return config_; }
    BufferPool::Stats bufferStats() const { return buffers_.stats(); }
    // The pool request and response bodies come from. Thread-safe: a worker
    // may lease a Buffer from it, fill it and answer with
    // HttpContext::bytes(Buffer&&).
    BufferPool& bufferPool() { return buffers_; }

    // Work handed to the bounded queues that did not run, for the operator:
    // a nonzero rejected count means completions or posted tasks were lost
    // (size reactorTaskCapacity >= workerQueueCapacity + workers, and check
    // the result of IoLoop::tryPost / ThreadPool::tryEnqueue); failed counts
    // tasks that threw. Callable from any thread once run() has started.
    struct Stats
    {
        size_t reactorTasksFailed = 0;
        size_t reactorTasksRejected = 0;
        size_t reactorQueueDepth = 0;  // summed over the loops
        size_t workerTasksFailed = 0;
        size_t workerTasksRejected = 0;
        size_t workerQueueDepth = 0;
        // Buffer capacity (heap strings and pooled blocks) that Sessions keep
        // for reuse between connections, summed over the loops, as measured
        // when each Session was last released. Bounded by about 64 KiB per
        // buffer per Session whatever the largest message was.
        size_t retainedBytes = 0;
    };
    Stats stats() const;

private:
    friend class Session;

    void runLoop(size_t index);
    void scheduleIdleSweep(size_t index);
    void handleAccept(size_t index, socket_t fd, bool tls = false);
    // With one listener for every loop (see run): hands the connection to the next loop in turn. Loop 0 only.
    void dealAccept(socket_t fd, bool tls);
    // attach() with helpers: the caller's loop keeps the connection, or gives it to a helper loop. Loop 0 only.
    void attachedAccept(socket_t fd, bool tls);
    void startHelper(size_t index);
    void releaseSession(size_t index, Session& session, size_t retainedBefore,
                        size_t retainedAfter);
    void connectionClosed(size_t index, const std::string& peerIp);

    ServerConfig config_;
    // "[Connection: ...\r\n]Server: ...\r\n[CORS]\r\n": the fixed end of every
    // response head, assembled once (see Session::serializeHead).
    std::string headTailPersistent_;  ///< HTTP/1.1 keep-alive: no Connection field
    std::string headTailKeepAlive_;
    std::string headTailClose_;
    std::unique_ptr<internal::ServerTls> tls_;
    BufferPool buffers_;
    Router router_;
    std::vector<StaticFileHandler> staticHandlers_;
    std::function<void(HttpContext&)> notFound_;
    struct WebSocketRoute
    {
        WebSocketHandler handler;
        WebSocketRouteOptions options;
    };
    RouteTable<WebSocketRoute> webSocketRoutes_;
    std::optional<WebSocketRoute> webSocketFallback_;
    RouteTable<StreamHandler> streamRoutes_;
    struct RawRoute
    {
        RawMatch match;
        RawHandler handler;
        RawRouteOptions options;
    };
    std::vector<RawRoute> rawRoutes_;

    mutable std::mutex poolMutex_;
    std::unique_ptr<ThreadPool> pool_;

    std::vector<IoLoop*> loops_;
    std::vector<std::unique_ptr<IoLoop>> ownedLoops_;  // run()'s; empty when attached
    bool attached_ = false;
    std::vector<uint64_t> sweepTimers_;
    Handler fallback_;
    std::atomic<bool> loopsReady_{false};  // loops_ is complete and no longer changes
    std::vector<std::unique_ptr<TcpListener>> listeners_;
    std::vector<std::unique_ptr<TcpListener>> tlsListeners_;
    std::vector<std::thread> threads_;
    // One pool per loop: sessions are recycled across connections rather than
    // allocated per accept (see Session in server.cpp).
    std::vector<std::unique_ptr<internal::SessionPool>> sessionPools_;
    std::atomic<size_t> retainedBytes_{0};  // see Stats::retainedBytes
    std::mutex stopMutex_;
    std::condition_variable stopCv_;
    size_t closedListeners_ = 0;
    size_t nextAcceptLoop_ = 0;  // loop 0 only
    unsigned helpers_ = 0;  // attach(): helper loops at most, at loops_[1..helpers_]
    size_t localConnections_ = 0;
    std::atomic<bool> running_{false};
    void connectionEnded();
    std::atomic<bool> draining_{false};
    std::atomic<size_t> openConnections_{0};  // with those on their way to a helper loop
    std::function<void()> drained_;           // loop 0 only
};

}  // namespace http
