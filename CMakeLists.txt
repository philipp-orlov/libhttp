# libhttp: the reusable HTTP/WebSocket server library (reactor + router +
# JSON + pooled buffers).

cmake_minimum_required(VERSION 3.15)
project(libhttp LANGUAGES CXX)

# Standalone builds need CTest for the tests below; a parent project provides its own.
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    include(CTest)
endif()

option(HTTP_BUILD_EXAMPLES "Build the libhttp example program" ON)
option(HTTP_BUILD_TESTS "Build CPU-only HTTP tests" ON)
option(HTTP_BUILD_BENCHMARKS "Build the libhttp load-test servers (benchmarks/)" OFF)
# Sanitizers for the library and everything linked with it, e.g.
#   -DHTTP_SANITIZE=address,undefined   or   -DHTTP_SANITIZE=thread
# (the value goes to -fsanitize=; address and thread cannot be combined).
set(HTTP_SANITIZE "" CACHE STRING "Sanitizers to build with (-fsanitize= value), empty for none")
# Fuzz targets (fuzz/): libFuzzer executables with Clang, otherwise a small
# mutation driver that runs a fixed number of iterations (a smoke test under
# ctest, and a fuzzer of sorts under -DHTTP_SANITIZE=address,undefined).
option(HTTP_BUILD_FUZZ "Build the fuzz targets (fuzz/)" OFF)
# Link-time optimization for the library and the programs built here. On the
# request path it measured within run-to-run noise of a plain -O3 build
# (user space is about 15% of a saturated core; the rest is the kernel), so
# it is off by default and here for consumers whose own code may gain from
# it. Silently skipped when the toolchain cannot do it.
option(HTTP_LTO "Build with link-time optimization when the toolchain supports it" OFF)
# Controls TLS support only -- WebSocket's handshake digest is a
# self-contained SHA-1 (src/websocket.cpp) and never needed OpenSSL. Default
# OFF to keep the base build dependency-free (no libssl-dev needed); turn it
# ON to get TLS. OFF makes TlsStream a plain passthrough (src/tls_stream.cpp)
# and configuring ServerConfig::tls throws at runtime instead of failing to
# link.
option(HTTP_WITH_SSL "Build with OpenSSL/TLS support" OFF)
# Windows only, with HTTP_WITH_SSL: TLS on SChannel and CNG, the system's own, instead of OpenSSL. TlsStream and
# http::Client then need no OpenSSL; the blocking WebSocketClient has no wss:// in this build.
option(HTTP_TLS_SCHANNEL "Windows: TLS on SChannel instead of OpenSSL" OFF)
# Linux only: drive sockets through io_uring (liburing, kernel 6.x) instead
# of epoll. Same IoLoop API and behaviour; all of a round's reads and writes
# go to the kernel in one syscall (see src/platform/linux/io_loop_uring.cpp).
option(HTTP_WITH_IO_URING "Use io_uring instead of epoll on Linux (needs liburing)" OFF)

# The blocking http::WebSocketClient. http::Client, on a loop, has WebSockets without it. The tests need it.
option(HTTP_WITH_SYNC_WS_CLIENT "Build the blocking WebSocketClient" ON)

set(HTTP_SOURCES
    src/memory_pool.cpp
    src/logger.cpp
    src/http_parser.cpp
    src/hpack.cpp
    src/h2_server.cpp
    src/h2_session.cpp
    src/http_context.cpp
    src/parameters.cpp
    src/tls_stream.cpp
    src/tls_schannel.cpp
    src/route_pattern.cpp
    src/static_files.cpp
    src/websocket.cpp
    src/thread_pool.cpp
    src/server.cpp
)
list(APPEND HTTP_SOURCES src/client.cpp)  # on libnet's TcpConnect and TcpConnection
if(HTTP_WITH_SYNC_WS_CLIENT OR HTTP_BUILD_TESTS)
    list(APPEND HTTP_SOURCES src/websocket_client.cpp)
endif()
list(APPEND HTTP_SOURCES src/dns.cpp)

# libcore supplies libbase (base64, UTF-8, SHA-1) and libjson: the git submodule in deps/ by default, ignored when the
# including project already provides the targets.
set(HTTP_LIBCORE_DIR "${CMAKE_CURRENT_SOURCE_DIR}/deps/libcore" CACHE PATH "Source directory of libcore")
if(NOT TARGET core::json)
    if(NOT EXISTS "${HTTP_LIBCORE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "${HTTP_LIBCORE_DIR} is empty. Run: git submodule update --init")
    endif()
    set(CORE_BUILD_TESTS OFF CACHE BOOL "")
    set(CORE_NET_IO_URING ${HTTP_WITH_IO_URING} CACHE BOOL "" FORCE)
    # ThreadSanitizer must see the atomics in libcore's queues, so libcore is built with it too.
    if(HTTP_SANITIZE MATCHES "thread")
        add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    endif()
    add_subdirectory("${HTTP_LIBCORE_DIR}" libcore)
endif()

add_library(http STATIC ${HTTP_SOURCES})
target_link_libraries(http PUBLIC core::net core::sched core::json core::log core::sys core::base)

if(NOT WIN32 AND HTTP_WITH_IO_URING)
    # liburing (apt install liburing-dev, or a build of
    # https://github.com/axboe/liburing found through CMAKE_PREFIX_PATH).
    find_path(LIBURING_INCLUDE_DIR liburing.h)
    # The archive first: the example links -static, and liburing has no
    # dependencies of its own to pull in dynamically.
    find_library(LIBURING_LIBRARY NAMES liburing.a uring)
    if(NOT LIBURING_INCLUDE_DIR OR NOT LIBURING_LIBRARY)
        message(FATAL_ERROR "HTTP_WITH_IO_URING=ON but liburing was not found; install liburing-dev or point CMAKE_PREFIX_PATH at a liburing build")
    endif()
    target_include_directories(http SYSTEM PUBLIC ${LIBURING_INCLUDE_DIR})
    target_link_libraries(http PUBLIC ${LIBURING_LIBRARY})
    target_compile_definitions(http PUBLIC HTTP_WITH_IO_URING=1)
endif()

target_include_directories(http PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_compile_features(http PUBLIC cxx_std_17)
# The optimization level follows CMAKE_BUILD_TYPE (Release: -O3); a build
# configured without one -- easy to do by accident -- still gets -O2 rather
# than nothing.
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(HTTP_DEFAULT_OPTIMIZATION $<$<CXX_COMPILER_ID:GNU,Clang>:-O2>)
endif()
target_compile_options(http PRIVATE
    $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra>
    ${HTTP_DEFAULT_OPTIMIZATION}
    $<$<CXX_COMPILER_ID:MSVC>:/W4>
)

if(HTTP_LTO)
    include(CheckIPOSupported)
    check_ipo_supported(RESULT HTTP_LTO_SUPPORTED OUTPUT HTTP_LTO_MESSAGE LANGUAGES CXX)
    if(HTTP_LTO_SUPPORTED)
        set_property(TARGET http PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    else()
        message(STATUS "libhttp: link-time optimization not available: ${HTTP_LTO_MESSAGE}")
    endif()
endif()
# Applies HTTP_LTO to a program built here; static-archive LTO only pays
# off when the final link participates too.
function(http_apply_lto target)
    if(HTTP_LTO AND HTTP_LTO_SUPPORTED)
        set_property(TARGET ${target} PROPERTY INTERPROCEDURAL_OPTIMIZATION TRUE)
    endif()
endfunction()

find_package(Threads REQUIRED)
target_link_libraries(http PUBLIC Threads::Threads)

if(HTTP_SANITIZE)
    string(REPLACE ";" "," HTTP_SANITIZE_LIST "${HTTP_SANITIZE}")
    target_compile_options(http PUBLIC -fsanitize=${HTTP_SANITIZE_LIST} -fno-omit-frame-pointer)
    target_link_options(http PUBLIC -fsanitize=${HTTP_SANITIZE_LIST})
endif()

# Some tests replace the global operator new to count allocations. That cannot
# link under ThreadSanitizer, whose runtime defines operator new itself, so
# those tests are skipped there.
set(HTTP_COUNTS_ALLOCATIONS ON)
if(HTTP_SANITIZE MATCHES "thread")
    set(HTTP_COUNTS_ALLOCATIONS OFF)
endif()

if(HTTP_WITH_SSL AND WIN32 AND HTTP_TLS_SCHANNEL)
    target_link_libraries(http PUBLIC bcrypt secur32 crypt32 ncrypt)
    target_compile_definitions(http PUBLIC HTTP_WITH_SSL=1 HTTP_TLS_SCHANNEL=1)
elseif(HTTP_WITH_SSL)
    # OpenSSL provides TLS.
    #
    # Linked by plain name plus an explicit -L rather than through the
    # OpenSSL::Crypto imported target: that target carries an absolute path to
    # libcrypto.so, which makes a -static consumer (http_example below) fail with
    # "attempted static link of dynamic object". By name, the linker picks the .a
    # or the .so according to the consumer's own link mode.
    find_package(OpenSSL 1.1.1 REQUIRED)
    get_filename_component(HTTP_OPENSSL_LIBDIR "${OPENSSL_CRYPTO_LIBRARY}" DIRECTORY)

    target_include_directories(http SYSTEM PUBLIC ${OPENSSL_INCLUDE_DIR})
    if(WIN32)
        # The libraries are libssl.lib and libcrypto.lib there, and there is no static-versus-shared choice to leave to
        # the consumer's linker: the imported targets name them. crypt32 is the Windows certificate store, which the
        # WebSocket client reads for the trusted roots.
        target_link_libraries(http PUBLIC OpenSSL::SSL OpenSSL::Crypto crypt32)
    elseif(OPENSSL_USE_STATIC_LIBS)
        # A consumer that asked for OpenSSL's static libraries (FindOpenSSL found the .a files): by their paths, since
        # by name the linker takes the .so when there is one. libcrypto.a needs the dynamic loader's library.
        target_link_libraries(http PUBLIC ${OPENSSL_SSL_LIBRARY} ${OPENSSL_CRYPTO_LIBRARY} ${CMAKE_DL_LIBS})
    else()
        target_link_directories(http PUBLIC ${HTTP_OPENSSL_LIBDIR})
        target_link_libraries(http PUBLIC ssl crypto)
    endif()
    target_compile_definitions(http PUBLIC HTTP_WITH_SSL=1)
endif()

if(HTTP_BUILD_FUZZ)
    foreach(target http_parser ws_frames json hpack h2_server)
        add_executable(fuzz_${target} fuzz/fuzz_${target}.cpp)
        target_link_libraries(fuzz_${target} PRIVATE http)
        if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
            if(HTTP_SANITIZE)
                # libFuzzer runs under the library's sanitizer; the default
                # address,undefined would clash with thread.
                set(HTTP_FUZZ_SANITIZE fuzzer,${HTTP_SANITIZE_LIST})
            else()
                set(HTTP_FUZZ_SANITIZE fuzzer,address,undefined)
            endif()
            target_compile_options(fuzz_${target} PRIVATE -fsanitize=${HTTP_FUZZ_SANITIZE})
            target_link_options(fuzz_${target} PRIVATE -fsanitize=${HTTP_FUZZ_SANITIZE})
        else()
            target_sources(fuzz_${target} PRIVATE fuzz/fuzz_driver.cpp)
            if(BUILD_TESTING)
                add_test(NAME http_fuzz_${target} COMMAND fuzz_${target} --iterations=3000 --seed=1)
                set_tests_properties(http_fuzz_${target} PROPERTIES TIMEOUT 300)
            endif()
        endif()
    endforeach()
endif()

if(HTTP_BUILD_TESTS AND BUILD_TESTING)
    add_executable(http_test_parameters tests/test_parameters.cpp)
    target_link_libraries(http_test_parameters PRIVATE http)
    add_test(NAME http_parameters COMMAND http_test_parameters)

    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_memory_pool tests/test_memory_pool.cpp)
        target_link_libraries(http_test_memory_pool PRIVATE http)
        add_test(NAME http_memory_pool COMMAND http_test_memory_pool)
    endif()
    add_executable(http_test_parser tests/test_parser.cpp)
    target_link_libraries(http_test_parser PRIVATE http)
    add_test(NAME http_parser COMMAND http_test_parser)
    add_executable(http_test_thread_pool tests/test_thread_pool.cpp)
    target_link_libraries(http_test_thread_pool PRIVATE http)
    add_test(NAME http_thread_pool COMMAND http_test_thread_pool)
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_task_queue tests/test_task_queue.cpp)
        target_link_libraries(http_test_task_queue PRIVATE http)
        add_test(NAME http_task_queue COMMAND http_test_task_queue)
    endif()
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_timer_queue tests/test_timer_queue.cpp)
        target_link_libraries(http_test_timer_queue PRIVATE http)
        add_test(NAME http_timer_queue COMMAND http_test_timer_queue)
    endif()
    add_executable(http_test_websocket tests/test_websocket.cpp)
    target_link_libraries(http_test_websocket PRIVATE http)
    add_test(NAME http_websocket COMMAND http_test_websocket)
    add_executable(http_test_hpack tests/test_hpack.cpp)
    target_link_libraries(http_test_hpack PRIVATE http)
    add_test(NAME http_hpack COMMAND http_test_hpack)
    add_executable(http_test_http2 tests/test_http2.cpp)
    target_link_libraries(http_test_http2 PRIVATE http)
    add_test(NAME http_http2 COMMAND http_test_http2)
    set_tests_properties(http_http2 PROPERTIES TIMEOUT 120)

    add_executable(http_test_h2_session tests/test_h2_session.cpp)
    target_link_libraries(http_test_h2_session PRIVATE http)
    target_include_directories(http_test_h2_session PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_h2_session COMMAND http_test_h2_session)

    # Socket-level.
    add_executable(http_test_portable_server tests/test_portable_server.cpp)
    target_link_libraries(http_test_portable_server PRIVATE http)
    add_test(NAME http_portable_server COMMAND http_test_portable_server)
    set_tests_properties(http_portable_server PROPERTIES TIMEOUT 120)

    # A memory soak over real sockets; run by hand (http_soak_portable [seconds] [clients]).
    add_executable(http_soak_portable tests/soak_portable.cpp)
    target_link_libraries(http_soak_portable PRIVATE http)
    if(WIN32)
        target_link_libraries(http_soak_portable PRIVATE psapi)
    endif()

    add_executable(http_test_dns tests/test_dns.cpp)
    target_link_libraries(http_test_dns PRIVATE http)
    target_include_directories(http_test_dns PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_dns COMMAND http_test_dns)

    add_executable(http_test_client tests/test_client.cpp)
    target_link_libraries(http_test_client PRIVATE http)
    target_include_directories(http_test_client PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_client COMMAND http_test_client)
    set_tests_properties(http_client PROPERTIES TIMEOUT 60)

    add_executable(http_test_attach tests/test_attach.cpp)
    target_link_libraries(http_test_attach PRIVATE http)
    target_include_directories(http_test_attach PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_attach COMMAND http_test_attach)
    set_tests_properties(http_attach PROPERTIES TIMEOUT 60)

    add_executable(http_test_websocket_control tests/test_websocket_control.cpp)
    target_link_libraries(http_test_websocket_control PRIVATE http)
    target_include_directories(http_test_websocket_control PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_websocket_control COMMAND http_test_websocket_control)
    set_tests_properties(http_websocket_control PROPERTIES TIMEOUT 60)

    add_executable(http_test_response_stream tests/test_response_stream.cpp)
    target_link_libraries(http_test_response_stream PRIVATE http)
    target_include_directories(http_test_response_stream PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
    add_test(NAME http_response_stream COMMAND http_test_response_stream)
    set_tests_properties(http_response_stream PROPERTIES TIMEOUT 60)

    add_executable(http_test_raw_routes tests/test_raw_routes.cpp)
    target_link_libraries(http_test_raw_routes PRIVATE http)
    add_test(NAME http_raw_routes COMMAND http_test_raw_routes)
    set_tests_properties(http_raw_routes PROPERTIES TIMEOUT 60)

    add_executable(http_test_websocket_idle tests/test_websocket_idle.cpp)
    target_link_libraries(http_test_websocket_idle PRIVATE http)
    add_test(NAME http_websocket_idle COMMAND http_test_websocket_idle)
    set_tests_properties(http_websocket_idle PROPERTIES TIMEOUT 60)

    add_executable(http_test_json tests/test_json.cpp)
    target_link_libraries(http_test_json PRIVATE http)
    add_test(NAME http_json COMMAND http_test_json)
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_float_formats tests/test_float_formats.cpp)
        target_link_libraries(http_test_float_formats PRIVATE http)
        add_test(NAME http_float_formats COMMAND http_test_float_formats)
        # The same test on the snprintf/strtod path of a standard library without
        # floating-point <charconv> (libstdc++ before 11, e.g. GCC 9 on JetPack 5).
        add_executable(http_test_float_fallback tests/test_float_formats.cpp $<TARGET_PROPERTY:core_json,SOURCE_DIR>/src/json.cpp
                                                src/parameters.cpp)
        target_include_directories(http_test_float_fallback PRIVATE include $<TARGET_PROPERTY:core_json,SOURCE_DIR>/include)
        target_link_libraries(http_test_float_fallback PRIVATE core::base)
        target_compile_features(http_test_float_fallback PRIVATE cxx_std_17)
        target_compile_definitions(http_test_float_fallback PRIVATE JSON_FP_CHARCONV=0
                                   HTTP_FP_CHARCONV=0 FLOAT_FORMATS_LABEL="snprintf/strtod")
        if(HTTP_SANITIZE)
            target_compile_options(http_test_float_fallback PRIVATE
                -fsanitize=${HTTP_SANITIZE_LIST} -fno-omit-frame-pointer)
            target_link_options(http_test_float_fallback PRIVATE -fsanitize=${HTTP_SANITIZE_LIST})
        endif()
        add_test(NAME http_float_fallback COMMAND http_test_float_fallback)
    endif()
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_json_soak tests/test_json_soak.cpp)
        target_link_libraries(http_test_json_soak PRIVATE http)
        add_test(NAME http_json_soak COMMAND http_test_json_soak)
        set_tests_properties(http_json_soak PROPERTIES TIMEOUT 300)
    endif()
    add_executable(http_test_logger tests/test_logger.cpp)
    target_link_libraries(http_test_logger PRIVATE http)
    add_test(NAME http_logger COMMAND http_test_logger)
    # Under ThreadSanitizer the logger test takes about 45 s.
    set(HTTP_LOGGER_TIMEOUT 30)
    if(HTTP_SANITIZE)
        set(HTTP_LOGGER_TIMEOUT 120)
    endif()
    set_tests_properties(http_logger PROPERTIES TIMEOUT ${HTTP_LOGGER_TIMEOUT})

    if(HTTP_WITH_SSL)
        add_executable(http_test_tls_duplex tests/test_tls_duplex.cpp)
        target_link_libraries(http_test_tls_duplex PRIVATE http)
        add_test(NAME http_tls_duplex COMMAND http_test_tls_duplex)
        set_tests_properties(http_tls_duplex PROPERTIES TIMEOUT 60)
        # tests/tls_pki.hpp makes their certificates with OpenSSL, or with CNG in the SChannel build.
        add_executable(http_test_websocket_client_tls tests/test_websocket_client_tls.cpp)
        target_link_libraries(http_test_websocket_client_tls PRIVATE http)
        add_test(NAME http_websocket_client_tls COMMAND http_test_websocket_client_tls)
        add_executable(http_test_client_tls tests/test_client_tls.cpp)
        target_link_libraries(http_test_client_tls PRIVATE http)
        target_include_directories(http_test_client_tls PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
        add_test(NAME http_client_tls COMMAND http_test_client_tls)
        set_tests_properties(http_client_tls PROPERTIES TIMEOUT 30)
        add_executable(http_test_client_http2 tests/test_client_http2.cpp)
        target_link_libraries(http_test_client_http2 PRIVATE http)
        target_include_directories(http_test_client_http2 PRIVATE ${HTTP_LIBCORE_DIR}/libbase/tests)
        add_test(NAME http_client_http2 COMMAND http_test_client_http2)
        set_tests_properties(http_client_http2 PROPERTIES TIMEOUT 60)
        set_tests_properties(http_websocket_client_tls PROPERTIES TIMEOUT 60)
    endif()
    # This one uses OpenSSL itself as the client, so not in the SChannel build.
    if(HTTP_WITH_SSL AND NOT (WIN32 AND HTTP_TLS_SCHANNEL))
        add_executable(http_test_tls_stream tests/test_tls_stream.cpp)
        target_link_libraries(http_test_tls_stream PRIVATE http)
        add_test(NAME http_tls_stream COMMAND http_test_tls_stream)
        set_tests_properties(http_tls_stream PROPERTIES TIMEOUT 20)
    endif()
    add_executable(http_test_server tests/test_server.cpp)
    target_link_libraries(http_test_server PRIVATE http)
    add_test(NAME http_server COMMAND http_test_server)
    set_tests_properties(http_server PROPERTIES TIMEOUT 15)
    add_executable(http_test_static_files tests/test_static_files.cpp)
    target_link_libraries(http_test_static_files PRIVATE http)
    add_test(NAME http_static_files COMMAND http_test_static_files)
    add_executable(http_test_streaming tests/test_streaming.cpp)
    target_link_libraries(http_test_streaming PRIVATE http)
    add_test(NAME http_streaming COMMAND http_test_streaming)
    set_tests_properties(http_streaming PROPERTIES TIMEOUT 15)
    add_executable(http_test_pipelining tests/test_pipelining.cpp)
    target_link_libraries(http_test_pipelining PRIVATE http)
    add_test(NAME http_pipelining COMMAND http_test_pipelining)
    set_tests_properties(http_pipelining PROPERTIES TIMEOUT 15)
    add_executable(http_test_pool_admission tests/test_pool_admission.cpp)
    target_link_libraries(http_test_pool_admission PRIVATE http)
    add_test(NAME http_pool_admission COMMAND http_test_pool_admission)
    set_tests_properties(http_pool_admission PROPERTIES TIMEOUT 30)
    add_executable(http_test_origin_host tests/test_origin_host.cpp)
    target_link_libraries(http_test_origin_host PRIVATE http)
    add_test(NAME http_origin_host COMMAND http_test_origin_host)
    set_tests_properties(http_origin_host PROPERTIES TIMEOUT 30)
    add_executable(http_test_zombie_session tests/test_zombie_session.cpp)
    target_link_libraries(http_test_zombie_session PRIVATE http)
    add_test(NAME http_zombie_session COMMAND http_test_zombie_session)
    set_tests_properties(http_zombie_session PROPERTIES TIMEOUT 30)
    add_executable(http_test_keepalive tests/test_keepalive.cpp)
    target_link_libraries(http_test_keepalive PRIVATE http)
    add_test(NAME http_keepalive COMMAND http_test_keepalive)
    set_tests_properties(http_keepalive PROPERTIES TIMEOUT 30)
    add_executable(http_test_limits tests/test_limits.cpp)
    target_link_libraries(http_test_limits PRIVATE http)
    add_test(NAME http_limits COMMAND http_test_limits)
    set_tests_properties(http_limits PROPERTIES TIMEOUT 60)
    add_executable(http_test_response_headers tests/test_response_headers.cpp)
    target_link_libraries(http_test_response_headers PRIVATE http)
    add_test(NAME http_response_headers COMMAND http_test_response_headers)
    set_tests_properties(http_response_headers PROPERTIES TIMEOUT 30)
    add_executable(http_test_server_stats tests/test_server_stats.cpp)
    target_link_libraries(http_test_server_stats PRIVATE http)
    add_test(NAME http_server_stats COMMAND http_test_server_stats)
    set_tests_properties(http_server_stats PROPERTIES TIMEOUT 30)
    add_executable(http_test_listen_addresses tests/test_listen_addresses.cpp)
    target_link_libraries(http_test_listen_addresses PRIVATE http)
    add_test(NAME http_listen_addresses COMMAND http_test_listen_addresses)
    set_tests_properties(http_listen_addresses PROPERTIES TIMEOUT 60)
    add_executable(http_test_error_status tests/test_error_status.cpp)
    target_link_libraries(http_test_error_status PRIVATE http)
    add_test(NAME http_error_status COMMAND http_test_error_status)
    set_tests_properties(http_error_status PROPERTIES TIMEOUT 30)
    add_executable(http_test_callback_release tests/test_callback_release.cpp)
    target_link_libraries(http_test_callback_release PRIVATE http)
    add_test(NAME http_callback_release COMMAND http_test_callback_release)
    set_tests_properties(http_callback_release PROPERTIES TIMEOUT 30)
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_accept_failure tests/test_accept_failure.cpp)
        target_link_libraries(http_test_accept_failure PRIVATE http)
        add_test(NAME http_accept_failure COMMAND http_test_accept_failure)
        set_tests_properties(http_accept_failure PROPERTIES TIMEOUT 30)
    endif()
    add_executable(http_test_websocket_backpressure tests/test_websocket_backpressure.cpp)
    target_link_libraries(http_test_websocket_backpressure PRIVATE http)
    add_test(NAME http_websocket_backpressure COMMAND http_test_websocket_backpressure)
    set_tests_properties(http_websocket_backpressure PROPERTIES TIMEOUT 30)
    add_executable(http_test_websocket_client tests/test_websocket_client.cpp)
    target_link_libraries(http_test_websocket_client PRIVATE http)
    target_compile_definitions(http_test_websocket_client PRIVATE HTTP_COUNTS_ALLOCATIONS=$<BOOL:${HTTP_COUNTS_ALLOCATIONS}>)
    add_test(NAME http_websocket_client COMMAND http_test_websocket_client)
    set_tests_properties(http_websocket_client PROPERTIES TIMEOUT 60)
    add_executable(http_test_websocket_routes tests/test_websocket_routes.cpp)
    target_link_libraries(http_test_websocket_routes PRIVATE http)
    add_test(NAME http_websocket_routes COMMAND http_test_websocket_routes)
    set_tests_properties(http_websocket_routes PROPERTIES TIMEOUT 60)
    add_executable(http_test_response_bodies tests/test_response_bodies.cpp)
    target_link_libraries(http_test_response_bodies PRIVATE http)
    add_test(NAME http_response_bodies COMMAND http_test_response_bodies)
    set_tests_properties(http_response_bodies PROPERTIES TIMEOUT 30)
    if(HTTP_COUNTS_ALLOCATIONS)
        add_executable(http_test_alloc_budget tests/test_alloc_budget.cpp)
        target_link_libraries(http_test_alloc_budget PRIVATE http)
        add_test(NAME http_alloc_budget COMMAND http_test_alloc_budget)
        set_tests_properties(http_alloc_budget PROPERTIES TIMEOUT 120)
    endif()

    # Windows: the socket tests find the POSIX headers they use in tests/windows. Only the tests: not the library.
    if(WIN32)
        get_directory_property(HTTP_TARGETS BUILDSYSTEM_TARGETS)
        foreach(target IN LISTS HTTP_TARGETS)
            if(target MATCHES "^http_test_")
                target_include_directories(${target} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/windows)
                # No `close`, `read`, ... from the C runtime: its `close` takes a descriptor, and a test's socket stays open.
                target_compile_definitions(${target} PRIVATE _CRT_DECLARE_NONSTDC_NAMES=0)
                if(HTTP_WITH_SSL AND NOT HTTP_TLS_SCHANNEL)
                    target_compile_definitions(${target} PRIVATE off_t=_off_t)  # OpenSSL's headers use it
                endif()
            endif()
        endforeach()
    endif()
endif()

if(WIN32)
    target_link_libraries(http PUBLIC ws2_32 mswsock)
endif()

if(HTTP_BUILD_BENCHMARKS)
    add_executable(http_bench_hello benchmarks/hello.cpp)
    target_link_libraries(http_bench_hello PRIVATE http)
    http_apply_lto(http_bench_hello)
    # Kernel diagnostics for the io_uring backend (liburing only, no libhttp).
    if(NOT WIN32 AND HTTP_WITH_IO_URING)
        add_executable(http_io_uring_probe benchmarks/io_uring_probe.cpp)
        target_include_directories(http_io_uring_probe SYSTEM PRIVATE ${LIBURING_INCLUDE_DIR})
        target_link_libraries(http_io_uring_probe PRIVATE ${LIBURING_LIBRARY} Threads::Threads)
    endif()
endif()

if(HTTP_BUILD_EXAMPLES)
    # The small examples: a server for HTTP/1.1 and h2c, a TLS server for h2 and HTTP/1.1, and a client for both.
    set(HTTP_SMALL_EXAMPLES minimal_server client)
    if(HTTP_WITH_SSL)
        list(APPEND HTTP_SMALL_EXAMPLES tls_server)
    endif()
    foreach(example ${HTTP_SMALL_EXAMPLES})
        add_executable(http_example_${example} examples/${example}.cpp)
        target_link_libraries(http_example_${example} PRIVATE http)
        target_compile_options(http_example_${example} PRIVATE
            $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra>
            ${HTTP_DEFAULT_OPTIMIZATION}
        )
    endforeach()

    add_executable(http_example examples/quickstart.cpp)
    target_link_libraries(http_example PRIVATE http)
    target_compile_options(http_example PRIVATE
        $<$<CXX_COMPILER_ID:GNU,Clang>:-Wall -Wextra>
        ${HTTP_DEFAULT_OPTIMIZATION}
    )
    http_apply_lto(http_example)

    # Fully static -- no libstdc++/libgcc/libc/libcrypto .so dependencies at
    # runtime, so it drops onto a target device without a matching toolchain
    # (e.g. a bare Jetson image). Needs libssl-dev's static archives.
    #
    # glibc before 2.34 (Ubuntu 20.04 / JetPack 5) keeps pthread and dl in
    # archives of their own, and libcrypto.a's references to them
    # (rwlocks, dlopen) come too late on the line for the linker's single
    # pass. Pulling both archives in whole up front resolves that; on a glibc
    # that already folded them into libc the archives are stubs and it is a
    # no-op.
    if(NOT WIN32 AND HTTP_WITH_SSL AND EXISTS "${HTTP_OPENSSL_LIBDIR}/libcrypto.a" AND EXISTS "${HTTP_OPENSSL_LIBDIR}/libssl.a")
        target_link_options(http_example PRIVATE
            $<$<CXX_COMPILER_ID:GNU,Clang>:-static>
            $<$<AND:$<CXX_COMPILER_ID:GNU,Clang>,$<PLATFORM_ID:Linux>>:-Wl,--whole-archive;-lpthread;-ldl;-Wl,--no-whole-archive>
        )
    endif()
endif()
