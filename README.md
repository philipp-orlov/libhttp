# libhttp

The fastest HTTP/2 server we have measured, and an HTTP/1.1 server that is 12% faster than uWebSockets on
pipelined requests and within 1.5% of it otherwise, in one small library for C++17. HTTP/1.1, HTTP/2 and WebSockets share one fluent router, with TLS, static files, typed query parameters, an
HTTP/1.1 and HTTP/2 client, and a worker pool for the work that must not run on an I/O thread. A reactor per thread
uses `epoll` on Linux, IOCP on Windows and kqueue on macOS. No third-party dependency is necessary.

One server thread, 64 connections, h2load, the same "Hello, World!" answer from each server (requests per second):

| Load                               |     libhttp |         h2o |     nghttpd | uWebSockets | libhttp vs uWebSockets |
|------------------------------------|------------:|------------:|------------:|------------:|-----------------------:|
| HTTP/2 h2c, 16 streams each        | **1.90M**   |        817k |        878k |  no HTTP/2  |                     -- |
| HTTP/2 over TLS, 16 streams each   | **1.54M**   |        826k |        799k |  no HTTP/2  |                     -- |
| HTTP/1.1, 16 pipelined each        | **2.40M**   |        253k |   no HTTP/1 |       2.15M |             **+12.1%** |
| HTTP/1.1, one request at a time    | 192k        |        147k |   no HTTP/1 |        194k |                  -1.4% |

- **HTTP/2:** one core of libhttp answers 2.2 to 2.3 times as many requests as h2o or nghttpd over h2c, and 1.9 times
  as many over TLS. With 5 threads it answers 5.94M (h2c) and 5.18M (TLS), against 3.82M and 3.62M for the next best.
- **HTTP/1.1:** 12% ahead of uWebSockets with pipelining on one thread, 1.5% ahead on 5 threads, and within 1.5% of it
  with one request at a time. The libhttp and uWebSockets numbers of the HTTP/1.1 rows come from the table under
  Performance; h2o and nghttpd were measured in an earlier run of the same matrix.
- **WebSockets:** within 1.5% of uWebSockets in every echo row (it was 2 to 7% behind before).
- **Zero allocations per request** in steady state, over HTTP/1.1 and HTTP/2. A test fails if a request calls
  `operator new`.
- **Hardened HTTP/2:** h2spec passes 146 of 146 over TLS. Budgets stop rapid reset (CVE-2023-44487), CONTINUATION
  floods, HPACK bombs, and SETTINGS and PING floods. The HPACK decoder and the frame parser are fuzzed.

The machine is a 20-core ARM (Cortex-X925). `benchmarks/benchmarks.md` has all the rows, the 5-thread results and the
procedure, so you can measure on your own machine.

```cpp
#include "http/server.hpp"
#include "json/json.hpp"

int main()
{
    http::ServerConfig config;
    config.port = 8080;

    http::Server server(config);

    server.onGet("/health", [](http::HttpContext& context) {
              context.json(json::Json{{"status", "ok"}});
          })
          .onGet("/api/{controller}/{action}", [](http::HttpContext& context) {
              context.json(json::Json{{"controller", context.routeParam("controller")},
                                      {"action", context.routeParam("action")}});
          }, {{"action", "index"}})   // trailing parameter made optional
          .onStaticFiles("/static", "./public")
          .onWebSocket("/ws", [](std::shared_ptr<http::WebSocketConnection> socket) {
              socket->onMessage([socket](std::string_view data, bool binary) {
                  socket->send(data, binary);
              });
          });

    server.run();  // HTTP/1.1 and HTTP/2 (h2c) on port 8080; add config.tls for h2 by ALPN
}
```

## What you get

- **A reactor per thread.** Each I/O thread owns its own event loop and, on
  Linux, its own `SO_REUSEPORT` accept queue, so connections spread across
  threads without a shared accept lock. Handlers run on the loop that owns the
  connection, so nothing in a handler needs a mutex.
- **Routing that reads like the URL.** `"/api/{controller}/{action}"` with
  per-route default values for trailing parameters, a handler per verb, and a
  `onNotFound` hook for listing what does exist when routes are registered from
  data.
- **Synchronous or deferred, per handler.** Take an `HttpContext&` and answer
  now, or take an extra `std::function<void()> done`, hand the work to
  `Server::pool()`, hop back onto the connection's loop and answer then. The
  session and its context stay alive until `done` fires.
- **Typed query parameters.** Declare a struct of `IntParameter`,
  `FloatParameter`, `StringParameter` (with a choice list), `SizeArrayParameter`
  and so on with ranges and defaults; `bindQuery` parses, validates and answers
  `400` with a readable message before your handler runs.
- **HTTP/2 with nothing to change.** Your routes and handlers serve HTTP/2 as they are. h2 by ALPN on TLS, h2c by
  prior knowledge on the plain port, its own HPACK and framing (no nghttp2), flood budgets, and no allocation per
  request. Many requests run at the same time on one connection, and a slow handler does not hold up the others.
  The client speaks it too. See HTTP/2 below.
- **WebSockets** with per-message and per-connection byte and frame caps,
  optional **TLS** (OpenSSL, or SChannel on Windows; opt-in) alongside or
  instead of plain HTTP,
  **static files** with content types, ETags and `304` conditional replies,
  **cookies**, and a **CORS** switch that is one config field.
- **Bounded everywhere.** Header and body caps, keep-alive and request
  timeouts, connections per loop, worker queue depth, reactor task and timer
  slots: every queue has a size and a defined behavior when it is full, which
  is what keeps a busy server answering instead of swelling.
- **Pooled buffers, pooled sessions.** Connection buffers come from a shared
  pool with observable statistics (`Server::bufferStats()`) rather than from
  the allocator on every request; the per-connection session objects are
  recycled across connections, and the buffers a connection's responses and
  WebSocket frames are assembled in stay with it, so a server answering at
  request rate for months does not take a fresh block from the heap per
  request or per message -- the steady-state request path allocates nothing.
- **Fast.** One `recv` and one `send` per request and no `epoll_ctl` on the
  request path; pipelined requests and HTTP/2 streams are answered in one write.
  On one core it answers more than twice as many HTTP/2 requests as h2o or
  nghttpd, and 12% more pipelined HTTP/1.1 requests than uWebSockets.
  With 5 threads it answers 8.7M pipelined requests per second -- see
  Performance below.
- **Static by default.** C++17, Linux, Windows and macOS, no third-party dependency
  in the default build (OpenSSL is opt-in, for TLS only -- see Building
  below; the WebSocket handshake digest is a self-contained SHA-1 and never
  needed it), and a bundled JSON value/parser/serializer (`json::Json`,
  `#include "json/json.hpp"`) for bodies. The example links fully static
  when built with TLS and the OpenSSL archives are installed, so it drops
  onto a target device without a matching toolchain.

## WebSocket routes

`Server::onWebSocket(pattern, handler, WebSocketRouteOptions)` takes per-route settings: an `accept` hook that sees
the handshake (headers, route parameters, peer address) and returns a status (`101` to upgrade, or `401`, `403`, ...
to refuse), a `userData` handed to the handler, the `subprotocols` a client must offer (the first it offers that the
route lists is echoed in `Sec-WebSocket-Protocol`), and a `maxMessageBytes` and `idleTimeoutSeconds` for this route's
connections alone. `WebSocketConnection::send(Buffer&&)` sends a pooled block without copying it: frames of 8 KiB or
more are written from the block itself (queued behind the socket if need be, in order with the copied ones) and the
block returns to its pool once written.

## WebSocket client

`http::WebSocketClient` (`http/websocket_client.hpp`) is a synchronous client for the same protocol: `connect("ws://host:port/path", options)`
(extra headers, offered sub-protocols, connect timeout, message limit), `sendBinary`/`sendText`/`ping` from any thread,
and `receive(deadline, pingEvery)`, which answers the server's pings, reassembles fragments, pings on silence and returns
an 8-aligned view of the next message. A warm connection allocates nothing per message. `wss://` works in a
build with `HTTP_WITH_SSL`: the certificate chain and the host name (or IP) are verified against `caFile` or the system's
roots (`insecureSkipVerify` is for tests); without it `connect` throws `WebSocketError::Kind::Tls`. The Windows SChannel build (`HTTP_TLS_SCHANNEL`) has `wss://` too.

## HTTP/2

The server and `http::Client` speak HTTP/2 (RFC 9113) with their own framing and HPACK (RFC 7541). There is no
third-party dependency.

The server:

- Uses h2 on a TLS connection when the client selects it in ALPN. This works with OpenSSL and with SChannel.
- Uses h2c on the plain port when the first bytes are the HTTP/2 connection preface ("prior knowledge"). HTTP/1.1
  requests on the same port work as before. The server does not accept `Upgrade: h2c`.
- Sends each request to the same routes, handlers and static files as HTTP/1.1. Deferred handlers and stream routes
  also work. One connection can have many requests in progress at the same time.
- Keeps WebSocket and raw routes on HTTP/1.1. Clients open an HTTP/1.1 connection for them, because the server does
  not advertise RFC 8441.

`ServerConfig` fields:

| Field                       | Default | Meaning                                                              |
|-----------------------------|--------:|----------------------------------------------------------------------|
| `http2`                     |  `true` | Accept HTTP/2: ALPN h2 on TLS, and h2c by prior knowledge.           |
| `http2MaxConcurrentStreams` |   `100` | Streams a client can have open on one connection. More are refused.  |
| `http2InitialWindowSize`    | 1 MiB   | Request body bytes a client can send on a stream before an update.   |

The existing limits apply to each stream: `maxHeaderBytes` limits the header list, and `maxBodyBytes` limits the
body (`431` and `413`). The server stops a connection with `GOAWAY ENHANCE_YOUR_CALM` when a client goes above one
of these budgets in one second:

| Budget                                                        | Frames each second                        |
|---------------------------------------------------------------|-------------------------------------------|
| Streams the client resets, and streams refused at the limit   | 200 + 2 × `http2MaxConcurrentStreams`     |
| SETTINGS and PING                                             | 1000                                      |
| Empty frames, and frames of unknown types                     | 100                                       |
| PRIORITY frames, counted together with the line above         | 1000                                      |

The first budget stops "rapid reset" (CVE-2023-44487). The server also refuses a new stream when its open streams,
plus the handlers that continue after their streams were reset, reach 2 × `http2MaxConcurrentStreams`.

The server also sends `GOAWAY ENHANCE_YOUR_CALM` when the header block of one request, with its CONTINUATION frames,
gets larger than `maxHeaderBytes` + 16 KiB. The HPACK decoder stops when the decoded list becomes larger than
`maxHeaderBytes`, so a small block cannot expand into a large one.

The client:

- `ClientOptions::http2` offers h2 in ALPN on https. When the server selects h2, all requests to that host go on one
  connection as streams.
- `ClientOptions::http2PriorKnowledge` speaks h2c on http from the first byte. Use it only for a server that accepts
  h2c.
- Queues requests above the server's stream limit until a stream ends. A request the server refused
  (`REFUSED_STREAM`, or above the last stream of a `GOAWAY`) is sent again.
- Gives the handlers the same calls as on HTTP/1.1. Header names are in lower case, and the reason phrase is the
  standard one for the status.

Verification:

- h2spec 2.6.0 passes all 146 cases over TLS. Over h2c it passes 145. The one failure is case 3.5/2 (an invalid
  preface), which gets an HTTP/1.1 `505` because the plain port also serves HTTP/1.1.
- `http_alloc_budget` requires zero `operator new` calls for each HTTP/2 request: a GET, a GET with route
  parameters, 16 streams in parallel, a 1 MiB POST answered from a worker, and a pooled 2 MiB answer.
- `fuzz_hpack` and `fuzz_h2_server` run under ASan and UBSan. The server target checks that all output is complete
  frames, and that no handler is left pending.
- The client is tested against libhttp's own server, nghttpd and h2o, over h2c and TLS.

### HTTP/2 without a socket

`http/h2_session.hpp` has HTTP/2 over any byte stream that you carry: an encrypted channel, a tunnel, a pipe.
`H2ServerSession` answers with the routes of a `Router`, with response streams; `H2ClientSession` sends requests. You
pass what the peer sent to `receive()`, and send what the write function is given.

## JSON

`json::Json` (`include/json/json.hpp`, `src/json.cpp`) is a small,
self-contained JSON value/parser/serializer built directly into `http` --
no separate library or link line needed, just `#include "json/json.hpp"`.

```cpp
json::Json body{
    {"status", "ok"},
    {"visits", 3},
    {"tags", json::Json::array()},
};
body["tags"].push_back("fast");

std::string out;              // a buffer the caller keeps and reuses
body.dump(out);               // {"status":"ok","visits":3,"tags":["fast"]}

json::Json parsed;
std::string error;
if (!json::Json::parse(out, parsed, error))
    std::puts(error.c_str()); // "JSON parse error at line 1, column 7: ..."
else if (const json::Json* status = parsed.find("status"))
    std::puts(status->asString().c_str());
```

- **One value type.** `Json` is a variant over null, bool, double, string,
  array and object, with implicit constructors for the types you already have
  and `asBool`/`asDouble`/`asInt`/`asString`/`asArray`/`asObject` to get them
  back out. Numbers are `double`, as JSON itself defines only one numeric type;
  integers up to 2^53 are exact.
- **Order is preserved.** Objects and arrays are flat vectors, so a document
  comes out of `dump()` in the order it was built or parsed, not sorted by key.
- **A parser that says no.** One pass over a fully buffered string, with errors
  carrying a 1-based line and column, and hard limits on everything an untrusted
  body can inflate: 16 MiB per document, 64 levels of nesting, 100k nodes, 4096
  members per object, 128 characters per number. Duplicate keys, unpaired
  surrogates, control characters in strings and malformed UTF-8 are all
  rejected rather than repaired.
- **Buffers that come back.** String, array and object buffers are recycled
  through a per-thread, byte-budgeted pool as values are destroyed and rebuilt,
  so a long-lived service settles on a fixed set of blocks instead of
  fragmenting the heap. A thread whose own pool is full passes buffers on to
  one bounded list shared by all threads, and a thread whose pool is empty
  takes from it, so a document built on a worker and destroyed on a reactor
  costs no allocation either. `Json::trimCache()` hands that memory back
  (this thread's and the shared list's) after an unusually large document.
- **Numbers without allocation.** Doubles are written and read with
  `std::to_chars`/`std::from_chars`, or, on a standard library without their
  floating-point overloads (libstdc++ before 11, e.g. GCC 9 on JetPack 5), with
  `snprintf`/`strtod` in the "C" locale: never through iostreams, and with a
  `.` whatever locale the process has set. The same holds for
  `FloatParameter`/`DoubleParameter`.
- **Into memory of your own.** `dump(std::string&)` appends to a string you
  recycle; `dump(char* out, size_t capacity)` writes into memory leased
  elsewhere (an `http::Buffer`) and returns the length, writing nothing when
  that exceeds `capacity`.

## Long-running servers

What a server keeps does not depend on the largest message it has carried, and
the answers that matter most can avoid the copy:

- **Bounded retention.** A connection's Session is recycled, and each of its
  buffers (request head, response body, output, stream and WebSocket buffers,
  spare header and query strings) that grew past 64 KiB is freed when the
  connection closes. `Server::stats().retainedBytes` reports what the pooled
  Sessions keep.
- **Pooled response bodies.** `HttpContext::bytes(Buffer&&, contentType)`
  answers with a body in a block of the server's pool: lease it on a worker
  with `http::Buffer body(server.bufferPool(), size)`, encode into it
  (`body.data()`, then `body.setSize(n)`; `Json::dump(char*, size_t)` writes a
  document there), and answer from the loop. The block is sent as it is,
  together with the response head in one `sendmsg` when the socket takes it,
  and goes back to the pool once written. `std::string` bodies work as before.
- **Stream chunks without a copy.** `StreamingConnection::write(std::string&&)`
  sends a chunk from the caller's string and hands back the storage of the
  previous chunk, empty, to build the next one in.
- **WebSocket back-pressure.** `ServerConfig::dropOldestWebSocketFrames`
  drops the oldest waiting Text/Binary frames of a slow client instead of
  closing the connection at `maxWebSocketQueuedFrames`/`maxWebSocketQueuedBytes`
  (off by default). The limits apply to `wss` as to `ws`, because a TLS connection reads while it writes.
  `ServerConfig::validateOutgoingWebSocketText = false`
  skips the UTF-8 scan of text the server produced itself (on by default).
- **Thread-safe hand-off.** `WebSocketConnection::post()` and
  `StreamingConnection::post()` may be called from any thread, also while the
  client disconnects; they return `false` once the connection is gone.
- **A handler that answers late.** A Session whose handler has not called
  `done` stays out of the pool until it does, however long that takes; past
  twice `requestTimeoutSeconds` (at least 60 s) this is logged. A `done`
  called again later does nothing.
- **Buffer pool classes.** Blocks come in 512 B, 4 KiB, 16 KiB, 64 KiB, 96 KiB,
  192 KiB, 256 KiB, 384 KiB, 768 KiB, then powers of two from 1 MiB to 256 MiB,
  so a body of a few hundred KiB does not take a 1 MiB block.
  `BufferPool::Config::initialSlabs` is indexed by class: write
  `initialSlabs[BufferPool::classIndex(65536)]` rather than a literal index.
- **Idle loops sleep.** A loop with nothing to do waits for its next timer, or
  for work, without waking on its own.

### Settings for a small device

These values are starting points for a small device. They were not tuned on real hardware, so adjust them to the device; the defaults suit a large machine.

```cpp
http::ServerConfig c;
c.ioThreads = 2;                                // default: one per core
c.workerThreads = 2;                            // default 2
c.maxConnectionsPerLoop = 64;                   // default 256
c.maxBodyBytes = 16u << 20;                     // default 256 MiB
c.maxRetainedSessionBytes = 8 * 1024;           // default 64 KiB

http::BufferPool::Config pool;                  // before the server starts
pool.maxBytes = 64u << 20;                      // default 512 MiB
http::BufferPool::shared().configure(pool);
```

## Building

libcore is a git submodule in `deps/`. Run `git submodule update --init` after the clone. To build against another
checkout of libcore, set `HTTP_LIBCORE_DIR`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build
```

No third-party dependency is needed for the default build: TLS is **off**
by default (`HTTP_WITH_SSL=OFF`) to keep the dependency list at zero --
plain HTTP and WebSocket (whose handshake digest is its own self-contained
SHA-1, never OpenSSL's) work exactly the same either way, and the bundled
JSON value/parser/serializer never needed a dependency in the first place.

To enable TLS, install OpenSSL 1.1.1 or newer and turn the option on:

```sh
sudo apt install libssl-dev        # Debian/Ubuntu
# or: sudo dnf install openssl-devel     (Fedora/RHEL)
# or: brew install openssl@3             (macOS)

cmake -S . -B build -DHTTP_WITH_SSL=ON
cmake --build build -j
```

On Windows, `-DHTTP_TLS_SCHANNEL=ON` (with `HTTP_WITH_SSL=ON`) puts TLS on
SChannel, the system's own, instead of OpenSSL, so there is no OpenSSL to
install. The server, `http::Client`, `TlsStream` and the blocking
`WebSocketClient` use it, with h2 by ALPN. SChannel uses a server's key in
another process (LSASS), so the key goes into the user's key store while its
context lives and is deleted after.

With `HTTP_WITH_SSL=ON`, `ServerConfig::tls` works as documented (see the
top of this README); with it left `OFF`, setting `ServerConfig::tls` throws
`std::runtime_error` at startup instead of failing to link, so the mistake
surfaces immediately rather than silently.

Options: `HTTP_BUILD_TESTS`, `HTTP_BUILD_EXAMPLES`, `HTTP_WITH_SSL` (default
`OFF`), `HTTP_TLS_SCHANNEL` (default `OFF`, Windows only; see above), `HTTP_BUILD_BENCHMARKS` (default `OFF`; builds the load-test server
under `benchmarks/`, see Performance below), `HTTP_LTO` (default `OFF`;
link-time optimization for the library and the programs built here -- it
measured within noise on the request path, which is mostly kernel time),
`HTTP_WITH_IO_URING` (default `OFF`, Linux only; drives sockets through
io_uring instead of epoll -- needs liburing, see Performance below for what
it does and does not buy). The optimization level follows
`CMAKE_BUILD_TYPE`; a build configured without one still gets `-O2`.

Using it from another project, vendor it directly:

```cmake
add_subdirectory(libhttp)
target_link_libraries(my_app PRIVATE http)
```

## The example

`examples/quickstart.cpp` (built as `http_example`) serves `./public`,
the routes above, an echo WebSocket and a binary in/binary out endpoint that
offloads to the worker pool -- the shape any CPU-bound endpoint takes. Pass
`--tls-cert`/`--tls-key` to also listen on HTTPS -- that needs a build with
`-DHTTP_WITH_SSL=ON` (see Building above).

Three small examples show HTTP/1.1 and HTTP/2 side by side. Each file starts with the commands that try it.

| Example                       | Program                       | What it shows                                                     |
|-------------------------------|-------------------------------|-------------------------------------------------------------------|
| `examples/minimal_server.cpp` | `http_example_minimal_server` | One route on one port for HTTP/1.1 and h2c (prior knowledge).      |
| `examples/tls_server.cpp`     | `http_example_tls_server`     | https with h2 and HTTP/1.1 by ALPN, a handler on a worker, a POST. |
| `examples/client.cpp`         | `http_example_client`         | `http::Client` over HTTP/1.1 or HTTP/2, one request or many.       |

`http_example_tls_server` needs `-DHTTP_WITH_SSL=ON`. For example, run 50 requests that each take 100 ms on a
worker:

```sh
build/http_example_tls_server certificate.pem key.pem 8080 &
build/http_example_client -k -n 50 https://127.0.0.1:8081/later           # HTTP/1.1: 8 connections
build/http_example_client --http2 -k -n 50 https://127.0.0.1:8081/later   # HTTP/2: 1 connection, 50 streams
```

## Tests

On Windows, `ctest` passes without TLS, with OpenSSL and with SChannel (2026-12-02). CI builds and runs it there with SChannel. The SChannel build runs all TLS tests
except `http_tls_stream`, which uses OpenSSL as its client (2026-12-11). `tests/tls_pki.hpp` makes the test certificates
with CNG there. The socket tests take their
POSIX headers from `tests/windows`. Some checks do not run there: file modes, running out of descriptors, and symbolic
links without Developer Mode. On Windows, a client that sends before an over-capacity rejection can get a reset instead
of the 503.

`ctest` covers the request parser, the router's parameters, the memory pool, the
thread pool, the task and timer queues, the WebSocket framing, the TLS stream,
static file serving, the server end to end over a real socket (including
pipelined requests answered in order, a body too large to batch, an upgrade
pipelined behind a request, and bursts of WebSocket frames), and the bundled
JSON value/parser/serializer (finite numbers, duplicate keys, nesting depth,
UTF-8 and surrogate limits, round-tripping, and a 20k build/render/parse soak
test for leaks and heap growth). `http_alloc_budget` counts the server side's
`operator new` calls after warm-up and requires zero per keep-alive request, per
request with query and route parameters from a non-loopback peer, per 1 MiB
POST answered from a worker, per JSON answer of 1000 doubles, per pooled 2 MiB
answer, per WebSocket echo and per stream chunk, and bounds what Sessions keep
after serving 20 MB responses. `http_float_fallback` runs the number tests on
the `snprintf`/`strtod` path that GCC 9 builds take.
The memory-pool regression performs over ten million block acquire/return pairs
across 64 slabs, checks their contents after shuffled reuse, and requires zero heap or
backing allocations and frees after provisioning.
Buffer tests also cover self-appends across a size-class change: the source
view must follow the data into the new block before the old block is reused.

## Performance

The request path is built to do the minimum the kernel requires and nothing
more:

- **epoll, registered once.** A connection is added to epoll
  when accepted and removed when closed; `EPOLLOUT` is added only while a
  write is actually blocked. Readiness is tracked in flags, so a read issued
  right after a response waits for epoll instead of paying for a
  `recv` that would only return `EAGAIN`. Steady state is one `recv` and one
  `send` per request, plus an `epoll_wait` amortized over every ready
  connection.
- **The trigger mode that suits the client.** A connection starts
  level-triggered: epoll then keeps the order of the connections from one
  round to the next, a client thread gets its answers close together, and
  it wakes less often. A connection that pipelines HTTP/1.1 requests or
  multiplexes HTTP/2 streams goes edge-triggered, which serves it faster.
  Each choice is worth about 10% on its own load, all of it in the kernel.
  The change is one `epoll_ctl`, once per connection.
- **Corked output.** A response is appended to the connection's output buffer
  rather than sent on the spot; everything appended while the input at hand
  is being worked through goes to the socket in one `send`. A client that
  pipelines gets all its responses in one write and one segment; one that
  does not pays nothing for it. Output is bounded: past 64 KiB of corked
  bytes parsing pauses until the socket has caught up.
- **Nothing allocated per request.** Sessions are pooled per loop and recycled
  across connections, completion callbacks capture nothing but a pointer (so
  they live inside `std::function` without a heap block), request strings
  and header entries keep their storage between requests, and the response
  head is assembled in a stack buffer and appended once.
  Idle slab blocks carry their occupancy index inside the unused payload, so
  acquisition validates ownership in constant time without scanning slabs or
  allocating separate per-block metadata. Returns still validate the caller's
  pointer before linking it back into the pool.
- **One receive buffer per loop.** Reads land in a 256 KiB buffer shared by
  every connection of the loop (each read is consumed before the next can
  complete) and are parsed in place; only a partial request or frame is
  copied to the connection. A WebSocket frame is unmasked in place and handed
  to the handler as a view; a large one is sent straight from that buffer
  with one `sendmsg`, copied only if the socket did not take all of it.
- **Lazy timers.** Each read and write only records the connection's new
  deadline. The timer heap changes only when a deadline comes earlier; a timer
  that fires before the recorded deadline sets itself again. A loop with no
  timer due sleeps until the next one, with no periodic wakeup.
- **Large bodies.** A response body over 64 KiB is written from where it is
  (the handler's string or pooled block) rather than copied into the output,
  in one `sendmsg` together with the head; a request body is read straight
  into its block, as much per `recv` as the block has room for.

### Measurements

All numbers in this section come from one machine: a 20-core ARM (10 Cortex-X925 and 10 Cortex-A725 cores), Linux.
The server runs on X925 cores 5 to 9, and the load generator on X925 cores 15 to 19, so they do not share a core.
Each number is the median of 5 runs, except where the text says otherwise. The runs of the servers alternate.

`benchmarks/hello.cpp` (`-DHTTP_BUILD_BENCHMARKS=ON`, built as `http_bench_hello [threads] [port]`) answers `GET /`
with `Hello, World!` and echoes WebSocket messages on `/`. uWebSockets (master, `-O3 -flto`, no TLS, no compression)
serves the same answer and the same echo from the same number of threads. HTTP/1.1 load comes from h2load `--h1`
(5 client threads). WebSocket load comes from uWebSockets' own `benchmarks/load_test`, one process for each client
core.

| Load                                              |     libhttp | uWebSockets | libhttp vs uWebSockets |
|---------------------------------------------------|------------:|------------:|-----------------------:|
| HTTP/1.1, 1 thread, 64 conns                      |  192k req/s |  194k req/s |                  -1.4% |
| HTTP/1.1, 1 thread, 64 conns, 16 pipelined each   | 2.40M req/s | 2.15M req/s |             **+12.1%** |
| HTTP/1.1, 5 threads, 256 conns                    |  882k req/s |  879k req/s |                  +0.4% |
| HTTP/1.1, 5 threads, 256 conns, 16 pipelined each | 8.91M req/s | 8.77M req/s |              **+1.5%** |
| WebSocket echo, 1 thread, 64 conns, 20 B          |  200k msg/s |  199k msg/s |                  +0.6% |
| WebSocket echo, 1 thread, 64 conns, 1 KiB         |  162k msg/s |  164k msg/s |                  -1.5% |
| WebSocket echo, 1 thread, 512 conns, 16 KiB       |  124k msg/s |  126k msg/s |                  -1.1% |
| WebSocket echo, 5 threads, 256 conns, 20 B        | 1.18M msg/s | 1.19M msg/s |                  -1.1% |

The first row is the median of 18 runs, because two of its first 5 runs were 8% low. The one-thread rows vary by up
to 15% from run to run, and the ranges of the two servers overlap in each of them, except the pipelined row. With 16
pipelined requests one thread of libhttp is 12% faster in every run. With 5 threads on HTTP/1.1, the load generator's
5 cores are the limit, so those rows are close for both servers.

The 5-thread WebSocket row does not vary, and there uWebSockets is 1.1% ahead. Before this work it was 3.9% ahead,
and 7.2% ahead in the 1 KiB row. More than 90% of the server's time is in the kernel (`recv`, `send`, `epoll_wait`).
Both servers make the same system calls and send the same packets. The difference that is left is cache use: libhttp
runs 1,130 instructions for each echoed message and uWebSockets runs 780, and the larger code pushes kernel code out
of the instruction cache.

These changes closed most of the gap:

- A connection's per-message fields are together in the first cache lines of its objects. Data cache misses for each
  message went from 27 to 15.
- A write that the socket takes at once makes no callback and moves no buffer.
- The WebSocket unmasking loop compiles to one vector XOR. It was 7 times slower.
- `recv` and `send` go to the kernel without glibc's cancellation checks.
- An HTTP/1.1 keep-alive response has no `Connection` field (HTTP/1.1 connections are persistent by default).
- The benchmark is built with link-time optimization, as uWebSockets is.

The io_uring backend (see below) was measured again for this work. On this machine it is 11 to 13% slower than epoll
on these loads, so epoll stays the default.

Over HTTP/2 on the same machine, one server thread of libhttp answers 1.90M requests per second over h2c and 1.54M
over TLS, with 16 streams on each of 64 connections. h2o 2.2.5 answers 817k and 826k, and nghttpd answers 878k and
799k. With 5 threads, libhttp answers 5.94M over h2c and 5.18M over TLS. `benchmarks/benchmarks.md` has the full
table, the procedure, what decides the HTTP/1.1 rows, and older measurements on a Xeon machine.

To reproduce, pin the server and the client to different cores:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DHTTP_BUILD_BENCHMARKS=ON -DCMAKE_INTERPROCEDURAL_OPTIMIZATION=ON
cmake --build build -j
taskset -c 5 build/http_bench_hello 1 8080 &
taskset -c 15-19 h2load --h1 -t 5 -c 64 -D 8 --warm-up-time=2 http://127.0.0.1:8080/
taskset -c 15-19 h2load --h1 -t 5 -c 64 -m 16 -D 8 --warm-up-time=2 http://127.0.0.1:8080/
taskset -c 15-19 h2load -t 5 -c 64 -m 16 -D 8 --warm-up-time=2 http://127.0.0.1:8080/      # HTTP/2 (h2c)
taskset -c 15 stdbuf -oL ws_load_test 32 127.0.0.1 8080 0 0 20 &                       # WebSocket echo,
taskset -c 16 stdbuf -oL ws_load_test 32 127.0.0.1 8080 0 0 20                         # 2 clients
```

### io_uring

`-DHTTP_WITH_IO_URING=ON` (Linux, liburing, a 6.x kernel) swaps the epoll
backend for one on io_uring: every read and write of a round goes to the
kernel in the one `io_uring_enter` that also waits for completions, reads
take their buffer from a group the loop provides, accept is multishot. Same
`IoLoop` API, same behavior. On the ARM machine of the table above, 4 of the 44
tests time out on this backend (`http_client`, `http_client_tls`,
`http_client_http2`, `http_limits`); the cause is not known yet. Measured against the
epoll backend on the 2x Xeon Gold 6252 machine of `benchmarks/benchmarks.md`,
with bombardier and wrk. This table compares only the two backends, and it is
older than the table above:

| Load                                        | epoll       | io_uring    |
|---------------------------------------------|------------:|------------:|
| 1 thread, 64 conns, bombardier              |  120k req/s |  109k req/s |
| 1 thread, 64 conns, wrk pipelined x16       | 1004k req/s |  975k req/s |
| 1 thread, 1024 conns, bombardier            |  113k req/s |   89k req/s |
| 12 threads, 256 conns, bombardier           |  806k req/s |  815k req/s |
| 12 threads, 256 conns, wrk pipelined x16    | 11.1M req/s | 10.9M req/s |
| WebSocket echo, 1 thread, 64 conns, 1 KiB   |  119k msg/s |  111k msg/s |
| WebSocket echo, 1 thread, 512 conns, 16 KiB |   59k msg/s |   55k msg/s |

It halves the server's user-space CPU per request (0.5 us against 0.9 us)
but the kernel does more work per operation than the two syscalls it
replaces, so on this kernel it lands a little below epoll on one core and
level with it across threads. epoll stays the default; the backend is
there for kernels and workloads where the balance tips the other way, and
as the base for what io_uring can do that epoll cannot (registered files,
zero-copy sends). Two kernel behaviors to know about, both seen on
Ubuntu's 6.8: `IORING_REGISTER_PBUF_RING` is refused with `EINVAL` (the
backend provides buffers with `IORING_OP_PROVIDE_BUFFERS` instead), and a
thread waiting in `io_uring_enter` can make a *timed* blocking socket read
on another thread of the same process return `EINTR` once -- code doing
such reads alongside this backend must retry on `EINTR`, as the tests do.

## License

Apache License 2.0; see [LICENSE](LICENSE) and [NOTICE](NOTICE).
