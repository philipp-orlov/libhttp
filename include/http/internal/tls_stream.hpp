// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(HTTP_WITH_SSL) && !defined(HTTP_TLS_SCHANNEL)
#include <openssl/ssl.h>
#endif

#include "http/io_loop.hpp"
#include "http/tls_settings.hpp"

namespace http::internal {

#if defined(HTTP_TLS_SCHANNEL)
// TLS on SChannel, Windows' own (src/tls_schannel.cpp): the credentials, and how the peer's certificate is checked.
struct SchannelContext;
class SchannelSession;
using TlsContext = std::shared_ptr<SchannelContext>;
#elif defined(HTTP_WITH_SSL)
using TlsContext = std::shared_ptr<SSL_CTX>;
#else
// Built with HTTP_WITH_SSL=OFF: always null: TlsStream below is a plain
// passthrough and makeTlsContext() throws if anyone tries to use it.
using TlsContext = std::shared_ptr<void>;
#endif
TlsContext makeTlsContext(const std::string& certificate, const std::string& privateKey);
/// The same from PEM text: the certificate chain (the leaf first), and the key, encrypted with `passphrase` or not.
TlsContext makeTlsContextFromPem(const std::string& certificatePem, const std::string& privateKeyPem,
                                 const std::string& passphrase);
/// A context for client connections: TLS 1.2 or later, the peer's certificate checked against `caFile` (a PEM bundle)
/// or the system's roots when it is empty, or not checked at all with `verifyPeer` false.
/// `http2`: "h2" is offered in ALPN before "http/1.1".
TlsContext makeClientTlsContext(bool verifyPeer, const std::string& caFile, bool http2 = false);
/// A context of a client or of a server, from its settings; throws std::runtime_error, its text OpenSSL's reason.
/// `names`: certificates a server picks by the name in the client's hello ("*.example.com" takes one label).
TlsContext makeClientTlsContext(const TlsSettings& settings);
TlsContext makeServerTlsContext(const TlsSettings& settings,
                                const std::vector<std::pair<std::string, TlsSettings>>& names = {});
/// A server context offers "h2" in ALPN before "http/1.1" (without TLS, this does nothing).
void offerHttp2(const TlsContext& context);

/// The certificate that proves a name to an ACME authority (RFC 8737), and those for single names, shared by a server's
/// contexts; none at first.
struct AcmeChallenge;
std::shared_ptr<AcmeChallenge> makeAcmeChallenge();
/// Empty texts: there is none any more. From any thread.
void setAcmeChallenge(AcmeChallenge& challenge, const std::string& certificatePem, const std::string& privateKeyPem);
/// For the clients that ask for this name; null: there is none any more. From any thread.
void setNamedCertificate(AcmeChallenge& challenge, std::string name, TlsContext context);
/// `context`, which shows clients that ask for the protocol "acme-tls/1", or for one of the names, those instead.
TlsContext withAcmeChallenge(const TlsContext& context, std::shared_ptr<AcmeChallenge> challenge);

#if defined(HTTP_TLS_SCHANNEL)
/// One TLS client connection without a loop, for a blocking caller (WebSocketClient): the caller moves the cipher text
/// between the socket and putInput() / output().
class TlsClientSession
{
public:
    enum Result { Ok, WantRead, Closed, Error };

    TlsClientSession(const TlsContext& context, const std::string& serverName);
    ~TlsClientSession();
    /// Ok when the handshake is done, WantRead for more input, Error (verifyError() tells a refused certificate).
    Result handshake();
    /// Plain text into `buffer`: Ok with `got` bytes, WantRead, Closed at the peer's close_notify, or Error.
    Result read(unsigned char* buffer, size_t capacity, size_t& got);
    /// Encrypts up to one record of `data` into output(); returns the bytes taken (0: failed).
    size_t write(const unsigned char* data, size_t size);
    /// Puts this side's close_notify in output().
    void shutdown();
    void putInput(const unsigned char* data, size_t size);
    std::vector<unsigned char>& output();
    /// read() has bytes to give without more input.
    bool pending() const;
    const std::string& verifyError() const;

private:
    std::unique_ptr<SchannelSession> session_;
};
#endif

class TlsStream : public std::enable_shared_from_this<TlsStream>
{
public:
    /// A server connection; with `serverName`, a client one to that host (SNI, and with `checkName` the certificate
    /// must name it).
    TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext& context, const std::string& serverName = {},
              bool checkName = true);
    ~TlsStream();
    void asyncRead(unsigned char* buffer, size_t capacity, IoCallback callback);
    void asyncWrite(const unsigned char* data, size_t length, IoCallback callback);
    // TcpConnection::tryWrite for a plain connection; 0 (nothing taken) over
    // TLS, where every byte goes through the record layer.
    size_t tryWrite(const unsigned char* head, size_t headLength, const unsigned char* body,
                    size_t bodyLength);
    void close();
    bool isOpen() const { return connection_->isOpen(); }
    socket_t nativeHandle() const { return connection_->nativeHandle(); }
    void preferEdgeTriggered() { connection_->preferEdgeTriggered(); }
    const std::string& peerAddress() const { return connection_->peerAddress(); }
    /// The connection itself when no TLS runs on it, or null: its reads and writes then need no detour through here.
    TcpConnection* plain() const
    {
#ifdef HTTP_WITH_SSL
        if (ssl_)
            return nullptr;
#endif
        return connection_.get();
    }
    /// The protocol ALPN chose ("h2", "http/1.1"), or empty: once the handshake is done.
    std::string_view selectedProtocol() const;
    /// Why the peer's certificate was refused, or empty: for the error of a client whose handshake failed.
    std::string verifyError() const;
    /// Once the handshake is done: the TLS version ("TLSv1.3"), and the organization (or else the common name) of the
    /// issuer of the peer's certificate. Empty on SChannel.
    TlsDetails details() const;
    /// Why the connection failed, in OpenSSL's words ("tlsv1 alert certificate required"), or empty; `code`, when not
    /// null, gets OpenSSL's packed number.
    std::string failure(unsigned long* code = nullptr) const;
    /// A server connection, before its first read: `hook` gets the name in the client's hello (empty: none), and the
    /// handshake waits until useCertificate() is called, inside the hook or later. (Not on SChannel.)
    void onServerName(std::function<void(const std::string& name)> hook);
    /// The certificate (and the authorities) of `context` for this connection; null: those of its own context.
    void useCertificate(const TlsContext& context);
    /// A client connection, before its handshake: `hook` gets each session the server gives, to be passed to resume() of
    /// a later connection to the same server. (Not on SChannel.)
    void onSession(std::function<void(const std::string& session)> hook);
    bool resume(const std::string& session);
    std::string tlsVersion() const;
    std::string peerIssuer() const;

private:
#ifdef HTTP_WITH_SSL
    /// Moves what can move in both directions. Without `reads`, no read callback runs inside this call.
    void pump(bool reads = true);
    bool flush();
    void receive();
    void fail(bool alert = false);
    void finishClose();
#endif

    std::shared_ptr<TcpConnection> connection_;
#ifdef HTTP_WITH_SSL
#ifdef HTTP_TLS_SCHANNEL
    std::unique_ptr<SchannelSession> ssl_;
#else
    TlsContext context_;  // what its callbacks point to lives as long as the connection
    static int chooseCertificate(SSL* ssl, void* stream);
    friend TlsContext makeClientTlsContext(const TlsSettings& settings);
    static int keepSession(SSL* ssl, SSL_SESSION* session);
    void linger();
    void dropInput();
    std::function<void(const std::string&)> sessionHook_;
    std::vector<std::string> sessions_;  // new ones, for the hook
    std::function<void(const std::string&)> nameHook_;
    bool certificateChosen_ = false;
    unsigned long failure_ = 0;
    std::unique_ptr<SSL, decltype(&SSL_free)> ssl_{nullptr, SSL_free};
#endif
    // Ciphertext arrives in the loop's own receive buffer and goes straight into
    // the SSL's input BIO, so an idle connection holds no buffer of its own.
    // Plaintext for a read issued without a buffer (see TcpConnection::asyncRead)
    // is decrypted into a buffer per thread, or into fallback_ when a stream
    // pumped from inside a callback finds that one still being consumed.
    std::unique_ptr<unsigned char[]> fallback_;
    std::vector<unsigned char> outgoing_;
    bool readShared_ = false;  // the pending read was issued without a buffer
    unsigned char* readBuffer_ = nullptr;
    size_t readCapacity_ = 0;
    IoCallback readCallback_;
    const unsigned char* writeBuffer_ = nullptr;
    size_t writeLength_ = 0;
    size_t writeOffset_ = 0;
    IoCallback writeCallback_;
    bool receiving_ = false;
    bool sending_ = false;
    bool pumping_ = false;
    bool closed_ = false;
    uint64_t closeTimer_ = 0;
#endif
};

}  // namespace http::internal