// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/internal/tls_stream.hpp"

#if defined(HTTP_TLS_SCHANNEL)
// TLS on SChannel: src/tls_schannel.cpp.
#elif defined(HTTP_WITH_SSL)

#if defined(_WIN32)
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <stdexcept>
#include <utility>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

namespace http::internal {
namespace {
constexpr size_t kPlaintextBytes = 16384;
// What outgoing_ keeps once a connection has nothing left to send.
constexpr size_t kRetainedOutgoingBytes = 4096;

// Decrypted bytes handed to a read callback that gave no buffer. One per
// thread serves every stream of its loop, since each callback consumes its
// bytes before returning; `busy` covers the one case where it would not: a
// callback whose own work pumps another stream of the same loop.
struct SharedPlaintext
{
    unsigned char bytes[kPlaintextBytes];
    bool busy = false;
};
thread_local SharedPlaintext t_plaintext;

struct PlaintextUse
{
    explicit PlaintextUse(bool active) : active_(active)
    {
        if (active_)
            t_plaintext.busy = true;
    }
    ~PlaintextUse()
    {
        if (active_)
            t_plaintext.busy = false;
    }
    PlaintextUse(const PlaintextUse&) = delete;
    PlaintextUse& operator=(const PlaintextUse&) = delete;

private:
    bool active_;
};

int noPassword(char*, int, int, void*)
{
    return 0;
}

// The server's preference: h2 first when the context offers it (offerHttp2), then http/1.1.
const unsigned char kHttp2AndHttp11[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};

int selectProtocol(SSL*, const unsigned char** output, unsigned char* outputLength,
                   const unsigned char* input, unsigned int inputLength, void* http2)
{
    const unsigned char* protocols = http2 ? kHttp2AndHttp11 : kHttp2AndHttp11 + 3;
    const unsigned int length = http2 ? sizeof kHttp2AndHttp11 : sizeof kHttp2AndHttp11 - 3;
    unsigned char* selected = nullptr;
    if (SSL_select_next_proto(&selected, outputLength, protocols, length, input,
                              inputLength) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;

    *output = selected;
    return SSL_TLSEXT_ERR_OK;
}
}  // namespace

/// The server context's settings after its certificate and key.
static void finishServerContext(SSL_CTX* context);

TlsContext makeTlsContext(const std::string& certificate, const std::string& privateKey)
{
    TlsContext context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    if (!context)
        throw std::runtime_error("cannot create TLS context");

    SSL_CTX_set_default_passwd_cb(context.get(), noPassword);
    if (SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) != 1 ||
        SSL_CTX_use_certificate_chain_file(context.get(), certificate.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(context.get(), privateKey.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(context.get()) != 1)
        throw std::runtime_error("invalid TLS certificate or private key configuration");
    finishServerContext(context.get());
    return context;
}

TlsContext makeTlsContextFromPem(const std::string& certificatePem, const std::string& privateKeyPem,
                                 const std::string& passphrase)
{
    TlsContext context(SSL_CTX_new(TLS_server_method()), SSL_CTX_free);
    if (!context)
        throw std::runtime_error("cannot create TLS context");
    using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
    Bio certificates(BIO_new_mem_buf(certificatePem.data(), int(certificatePem.size())), BIO_free);
    Bio key(BIO_new_mem_buf(privateKeyPem.data(), int(privateKeyPem.size())), BIO_free);
    if (!certificates || !key)
        throw std::runtime_error("cannot create TLS context");
    std::unique_ptr<X509, decltype(&X509_free)> leaf(PEM_read_bio_X509_AUX(certificates.get(), nullptr, nullptr, nullptr),
                                                      X509_free);
    bool ok = leaf && SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) == 1 &&
              SSL_CTX_use_certificate(context.get(), leaf.get()) == 1;
    // The rest of the chain, in order.
    while (ok) {
        X509* next = PEM_read_bio_X509(certificates.get(), nullptr, nullptr, nullptr);
        if (!next)
            break;
        if (SSL_CTX_add0_chain_cert(context.get(), next) != 1) {
            X509_free(next);
            ok = false;
        }
    }
    ERR_clear_error();  // the end of the chain reads as an error
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(
        ok ? PEM_read_bio_PrivateKey(key.get(), nullptr, nullptr, const_cast<char*>(passphrase.c_str())) : nullptr,
        EVP_PKEY_free);
    if (!ok || !pkey || SSL_CTX_use_PrivateKey(context.get(), pkey.get()) != 1 || SSL_CTX_check_private_key(context.get()) != 1)
        throw std::runtime_error("invalid TLS certificate or private key configuration");
    finishServerContext(context.get());
    return context;
}

static void finishServerContext(SSL_CTX* context)
{
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    // The SSL's own record buffers (about 34 KiB together) go back to the heap
    // whenever they are empty, so an idle connection does not keep them.
    SSL_CTX_set_mode(context, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_alpn_select_cb(context, selectProtocol, nullptr);
}

void offerHttp2(const TlsContext& context)
{
    static int enabled = 1;
    SSL_CTX_set_alpn_select_cb(context.get(), selectProtocol, &enabled);
}

std::string_view TlsStream::selectedProtocol() const
{
    if (!ssl_)
        return {};
    const unsigned char* protocol = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(ssl_.get(), &protocol, &length);
    return std::string_view(reinterpret_cast<const char*>(protocol), length);
}

TlsContext makeClientTlsContext(bool verifyPeer, const std::string& caFile, bool http2)
{
    TlsContext context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context)
        throw std::runtime_error("cannot create TLS context");
    SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION);
    SSL_CTX_set_options(context.get(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF  // a server that closes without close_notify ends the stream, as plain TCP would
    SSL_CTX_set_options(context.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    SSL_CTX_set_mode(context.get(), SSL_MODE_RELEASE_BUFFERS);
    if (http2)
        SSL_CTX_set_alpn_protos(context.get(), kHttp2AndHttp11, sizeof kHttp2AndHttp11);
    else
        SSL_CTX_set_alpn_protos(context.get(), kHttp2AndHttp11 + 3, sizeof kHttp2AndHttp11 - 3);
    if (verifyPeer) {
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
        const int loaded = caFile.empty() ? SSL_CTX_set_default_verify_paths(context.get())
                                          : SSL_CTX_load_verify_locations(context.get(), caFile.c_str(), nullptr);
        if (loaded != 1)
            throw std::runtime_error("cannot load the trusted certificates");
    } else {
        SSL_CTX_set_verify(context.get(), SSL_VERIFY_NONE, nullptr);
    }
    return context;
}

std::string TlsStream::tlsVersion() const { return ssl_ ? std::string(SSL_get_version(ssl_.get())) : std::string(); }

std::string TlsStream::peerIssuer() const
{
    if (!ssl_)
        return {};
    X509* peer = SSL_get0_peer_certificate(ssl_.get());
    if (!peer)
        return {};
    const X509_NAME* name = X509_get_issuer_name(peer);
    for (int nid : {NID_organizationName, NID_commonName}) {
        const int at = X509_NAME_get_index_by_NID(name, nid, -1);
        unsigned char* text = nullptr;
        if (at < 0 || ASN1_STRING_to_UTF8(&text, X509_NAME_ENTRY_get_data(X509_NAME_get_entry(name, at))) < 0)
            continue;
        std::string out(reinterpret_cast<const char*>(text));
        OPENSSL_free(text);
        return out;
    }
    return {};
}

std::string TlsStream::verifyError() const
{
    if (!ssl_)
        return {};
    const long result = SSL_get_verify_result(ssl_.get());
    return result == X509_V_OK ? std::string() : std::string(X509_verify_cert_error_string(result));
}

TlsStream::TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext& context, const std::string& serverName)
    : connection_(std::move(connection))
{
    if (!context)
        return;

    ssl_.reset(SSL_new(context.get()));
    std::unique_ptr<BIO, decltype(&BIO_free)> input(BIO_new(BIO_s_mem()), BIO_free);
    std::unique_ptr<BIO, decltype(&BIO_free)> output(BIO_new(BIO_s_mem()), BIO_free);
    if (!ssl_ || !input || !output)
        throw std::runtime_error("cannot create TLS connection");

    BIO_set_mem_eof_return(input.get(), -1);
    BIO_set_mem_eof_return(output.get(), -1);
    SSL_set_bio(ssl_.get(), input.release(), output.release());
    if (serverName.empty()) {
        SSL_set_accept_state(ssl_.get());
        return;
    }
    // A client: the certificate must name the host (an address literal: carry it as an IP entry), and the name goes
    // in the hello (SNI) unless it is an address.
    in6_addr probe;
    const bool literal = ::inet_pton(AF_INET, serverName.c_str(), &probe) == 1 ||
                         ::inet_pton(AF_INET6, serverName.c_str(), &probe) == 1;
    const int set = literal ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_.get()), serverName.c_str())
                            : X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl_.get()), serverName.c_str(), 0);
    if (set != 1)
        throw std::runtime_error("cannot set the expected host name");
    if (!literal)
        SSL_set_tlsext_host_name(ssl_.get(), serverName.c_str());
    SSL_set_connect_state(ssl_.get());
}

TlsStream::~TlsStream()
{
    connection_->close();
}

void TlsStream::asyncRead(unsigned char* buffer, size_t capacity, IoCallback callback)
{
    if (!ssl_) {
        connection_->asyncRead(buffer, capacity, std::move(callback));
        return;
    }
    if (closed_) {
        callback({0, false, 0});
        return;
    }
    if (readCallback_ || (buffer && !capacity))
        throw std::logic_error("invalid concurrent TLS read");

    readShared_ = !buffer;
    if (readShared_)
        capacity = kPlaintextBytes;

    readBuffer_ = buffer;
    readCapacity_ = capacity;
    readCallback_ = std::move(callback);
    pump();
}

void TlsStream::asyncWrite(const unsigned char* data, size_t length, IoCallback callback)
{
    if (!ssl_) {
        connection_->asyncWrite(data, length, std::move(callback));
        return;
    }
    if (closed_) {
        callback({0, false, 0});
        return;
    }
    if (writeCallback_)
        throw std::logic_error("invalid concurrent TLS write");

    writeBuffer_ = data;
    writeLength_ = length;
    writeOffset_ = 0;
    writeCallback_ = std::move(callback);
    pump(false);  // a send must not run the reader's callback inside the sender
}

size_t TlsStream::tryWrite(const unsigned char* head, size_t headLength, const unsigned char* body,
                           size_t bodyLength)
{
    if (ssl_ || closed_)
        return 0;

    return connection_->tryWrite(head, headLength, body, bodyLength);
}

bool TlsStream::flush()
{
    if (sending_)
        return false;

    const size_t pending = BIO_ctrl_pending(SSL_get_wbio(ssl_.get()));
    if (!pending)
        return true;

    outgoing_.resize(std::min(pending, size_t{65536}));
    const int count =
        BIO_read(SSL_get_wbio(ssl_.get()), outgoing_.data(), static_cast<int>(outgoing_.size()));
    if (count <= 0) {
        fail();
        return false;
    }
    sending_ = true;
    auto self = shared_from_this();
    connection_->asyncWrite(outgoing_.data(), static_cast<size_t>(count), [self](IoResult result) {
        self->sending_ = false;
        if (!result.ok) {
            self->fail();
            return;
        }
        if (self->closed_) {
            self->finishClose();
            return;
        }
        self->pump();
        // Idle again: a burst's worth of buffer goes back.
        if (!self->sending_ && !self->writeCallback_ && self->outgoing_.capacity() > kRetainedOutgoingBytes)
            std::vector<unsigned char>().swap(self->outgoing_);
    });
    return !sending_ && !closed_;
}

void TlsStream::receive()
{
    if (receiving_ || closed_)
        return;

    receiving_ = true;
    auto self = shared_from_this();
    connection_->asyncRead(nullptr, 0, [self](IoResult result) {
        self->receiving_ = false;
        if (self->closed_)
            return;

        // Copied into the BIO before anything else can run: the loop's buffer
        // is ours only until this callback returns.
        if (!result.ok || !result.bytes ||
            BIO_write(SSL_get_rbio(self->ssl_.get()), result.data,
                      static_cast<int>(result.bytes)) != static_cast<int>(result.bytes)) {
            self->fail();
            return;
        }
        self->pump();
    });
}

void TlsStream::pump(bool reads)
{
    if (pumping_ || closed_)
        return;

    auto self = shared_from_this();
    pumping_ = true;
    try {
        // What an SSL call that did nothing asks for. True when there is more to do at once.
        const auto settle = [this](int result) {
            const int error = SSL_get_error(ssl_.get(), result);
            if (error == SSL_ERROR_WANT_READ) {
                flush();
                if (closed_)
                    return false;

                receive();
                return !receiving_;
            }
            if (error == SSL_ERROR_WANT_WRITE)
                return flush();

            if (error == SSL_ERROR_ZERO_RETURN) {
                auto read = std::exchange(readCallback_, nullptr);
                auto write = std::exchange(writeCallback_, nullptr);
                close();
                if (read)
                    read({0, true, 0});

                if (write)
                    write({0, false, 0});

            } else {
                fail();
            }
            return false;
        };
        size_t iterations = 0;
        while (!closed_) {
            if (++iterations > 64) {
                if (!connection_->loop().tryPost([self] { self->pump(); }))
                    fail();

                break;
            }
            // The two directions are independent: a socket write in progress holds back SSL_write, not SSL_read. Both
            // ends can be sending at once, and ends that stop reading then wait for each other for ever.
            const bool writable = flush();
            if (closed_)
                break;

            ERR_clear_error();
            if (!SSL_is_init_finished(ssl_.get())) {
                if (!writable)
                    break;

                const int result = SSL_do_handshake(ssl_.get());
                if (result != 1 && !settle(result))
                    break;

                continue;
            }
            bool more = false;
            if (writeCallback_ && writable) {
                if (writeOffset_ == writeLength_) {
                    auto callback = std::exchange(writeCallback_, nullptr);
                    callback({writeLength_, true, 0});
                    more = true;
                } else {
                    const int result = SSL_write(
                        ssl_.get(), writeBuffer_ + writeOffset_,
                        static_cast<int>(std::min(writeLength_ - writeOffset_, size_t{16384})));
                    if (result > 0) {
                        writeOffset_ += static_cast<size_t>(result);
                        more = true;
                    } else {
                        more = settle(result);
                    }
                }
            }
            if (reads && readCallback_ && !closed_) {
                unsigned char* target = readBuffer_;
                const bool shared = readShared_ && !t_plaintext.busy;
                if (shared) {
                    target = t_plaintext.bytes;
                    fallback_.reset();  // a nested read's, no longer needed
                } else if (readShared_) {
                    if (!fallback_)
                        fallback_.reset(new unsigned char[kPlaintextBytes]);
                    target = fallback_.get();
                }
                ERR_clear_error();
                const int result = SSL_read(ssl_.get(), target,
                                            static_cast<int>(std::min(readCapacity_, kPlaintextBytes)));
                if (result > 0) {
                    auto callback = std::exchange(readCallback_, nullptr);
                    {
                        PlaintextUse use(shared);
                        callback({static_cast<size_t>(result), true, 0, target});
                    }
                    more = true;
                } else if (!writeCallback_ || SSL_get_error(ssl_.get(), result) != SSL_ERROR_ZERO_RETURN) {
                    // (A peer that closed its side can still be taking what is being written: the end comes after.)
                    more = settle(result) || more;
                }
            }
            if (!more)
                break;
        }
        // A read that this call must not deliver, and that nothing else is going to drive.
        if (!reads && !closed_ && readCallback_ && !receiving_ &&
            !connection_->loop().tryPost([self] { self->pump(); }))
            fail();

    } catch (...) {
        fail();
        pumping_ = false;
        throw;
    }
    pumping_ = false;
}

void TlsStream::fail()
{
    closed_ = true;
    finishClose();
    auto read = std::exchange(readCallback_, nullptr);
    auto write = std::exchange(writeCallback_, nullptr);
    if (read)
        read({0, false, 0});

    if (write)
        write({0, false, 0});
}

void TlsStream::finishClose()
{
    if (closeTimer_) {
        connection_->loop().cancelTimer(closeTimer_);
        closeTimer_ = 0;
    }
    connection_->close();
}

void TlsStream::close()
{
    if (closed_)
        return;

    closed_ = true;
    readCallback_ = {};
    writeCallback_ = {};
    if (!ssl_ || sending_ || !SSL_is_init_finished(ssl_.get())) {
        finishClose();
        return;
    }
    ERR_clear_error();
    SSL_shutdown(ssl_.get());
    if (!BIO_ctrl_pending(SSL_get_wbio(ssl_.get()))) {
        finishClose();
        return;
    }
    auto self = shared_from_this();
    try {
        closeTimer_ =
            connection_->loop().addTimer(std::chrono::seconds(1), [self] { self->finishClose(); });
        flush();
    } catch (...) {
        finishClose();
    }
}

}  // namespace http::internal

#else  // !HTTP_WITH_SSL

#include <stdexcept>
#include <utility>

// Built without OpenSSL: a plain passthrough onto the underlying
// TcpConnection (mirrors TlsStream's own !ssl_ branch above for a
// not-actually-TLS connection), so plain HTTP/WebSocket still work; only
// enabling TLS itself (a non-null TlsContext) fails, loudly, at that point.
namespace http::internal {

TlsContext makeTlsContext(const std::string&, const std::string&)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

TlsContext makeTlsContextFromPem(const std::string&, const std::string&, const std::string&)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

void offerHttp2(const TlsContext&) {}

std::string_view TlsStream::selectedProtocol() const
{
    return {};
}

TlsContext makeClientTlsContext(bool, const std::string&, bool)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

TlsStream::TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext&, const std::string&)
    : connection_(std::move(connection))
{}

std::string TlsStream::verifyError() const { return {}; }
std::string TlsStream::tlsVersion() const { return {}; }
std::string TlsStream::peerIssuer() const { return {}; }

TlsStream::~TlsStream()
{
    connection_->close();
}

void TlsStream::asyncRead(unsigned char* buffer, size_t capacity, IoCallback callback)
{
    connection_->asyncRead(buffer, capacity, std::move(callback));
}

void TlsStream::asyncWrite(const unsigned char* data, size_t length, IoCallback callback)
{
    connection_->asyncWrite(data, length, std::move(callback));
}

size_t TlsStream::tryWrite(const unsigned char* head, size_t headLength, const unsigned char* body,
                           size_t bodyLength)
{
    return connection_->tryWrite(head, headLength, body, bodyLength);
}

void TlsStream::close()
{
    connection_->close();
}

}  // namespace http::internal

#endif  // HTTP_WITH_SSL