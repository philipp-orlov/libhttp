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
#include <sys/socket.h>
#endif

#include <algorithm>
#include <cstring>
#include <map>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>

#include "http/internal/default_roots.hpp"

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
    std::unique_ptr<unsigned char[]> bytes;  // made at the first use: a thread's storage has its pages from the start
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

void lowerCase(std::string& name)
{
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : char(c); });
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

struct AcmeChallenge
{
    TlsContext context;  // read and replaced with std::atomic_load and std::atomic_store
    std::mutex mutex;
    std::map<std::string, TlsContext, std::less<>> names;  // in small letters; under the mutex

    static constexpr unsigned char kProtocol[] = {10, 'a', 'c', 'm', 'e', '-', 't', 'l', 's', '/', '1'};

    static int protocol(SSL*, const unsigned char** output, unsigned char* outputLength, const unsigned char*, unsigned int, void*)
    {
        *output = kProtocol + 1;
        *outputLength = kProtocol[0];
        return SSL_TLSEXT_ERR_OK;
    }
    // Before anything of the hello is acted on: the context decides about the certificate and about ALPN.
    static int hello(SSL* ssl, int*, void* self)
    {
        const unsigned char* data = nullptr;
        size_t size = 0;
        // The authority offers this protocol and no other: a list of one, after the list's length.
        if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_application_layer_protocol_negotiation, &data, &size) == 1 &&
            size == 2 + sizeof kProtocol && std::memcmp(data + 2, kProtocol, sizeof kProtocol) == 0)
            if (const TlsContext context = std::atomic_load(&static_cast<AcmeChallenge*>(self)->context)) {
                SSL_set_SSL_CTX(ssl, context.get());
                return SSL_CLIENT_HELLO_SUCCESS;
            }
        // One name: the list's length, the type 0 (a host's name), the name's length.
        if (SSL_client_hello_get0_ext(ssl, TLSEXT_TYPE_server_name, &data, &size) == 1 && size > 5 && data[2] == 0 &&
            (size_t(data[3]) << 8 | data[4]) == size - 5)
            if (const TlsContext context = static_cast<AcmeChallenge*>(self)->find(std::string(data + 5, data + size)))
                SSL_set_SSL_CTX(ssl, context.get());
        return SSL_CLIENT_HELLO_SUCCESS;
    }
    TlsContext find(std::string name)
    {
        lowerCase(name);
        std::lock_guard<std::mutex> lock(mutex);
        const auto found = names.find(name);
        return found == names.end() ? nullptr : found->second;
    }
};

std::shared_ptr<AcmeChallenge> makeAcmeChallenge() { return std::make_shared<AcmeChallenge>(); }

void setAcmeChallenge(AcmeChallenge& challenge, const std::string& certificatePem, const std::string& privateKeyPem)
{
    TlsContext context;
    if (!certificatePem.empty()) {
        context = makeTlsContextFromPem(certificatePem, privateKeyPem, std::string());
        SSL_CTX_set_alpn_select_cb(context.get(), AcmeChallenge::protocol, nullptr);
    }
    std::atomic_store(&challenge.context, context);
}

void setNamedCertificate(AcmeChallenge& challenge, std::string name, TlsContext context)
{
    lowerCase(name);
    // Else OpenSSL asks the first context's callback, and TlsConfig::names would decide after all.
    if (context)
        SSL_CTX_set_tlsext_servername_callback(context.get(), +[](SSL*, int*, void*) -> int { return SSL_TLSEXT_ERR_OK; });
    std::lock_guard<std::mutex> lock(challenge.mutex);
    if (context)
        challenge.names.insert_or_assign(std::move(name), std::move(context));
    else
        challenge.names.erase(name);
}

TlsContext withAcmeChallenge(const TlsContext& context, std::shared_ptr<AcmeChallenge> challenge)
{
    SSL_CTX_set_client_hello_cb(context.get(), AcmeChallenge::hello, challenge.get());
    return TlsContext(context.get(), [context, challenge](SSL_CTX*) {});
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

namespace {
using Bio = std::unique_ptr<BIO, decltype(&BIO_free)>;
using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;

[[noreturn]] void refuse(const char* what)
{
    // The last error: the first ones are what the library tried before.
    const unsigned long code = ERR_peek_last_error();
    ERR_clear_error();
    if (!code)
        throw std::runtime_error(what);
    char text[256];
    ERR_error_string_n(code, text, sizeof text);
    throw std::runtime_error(text);
}

std::string derOf(X509* certificate)
{
    if (!certificate)
        return {};
    const int size = i2d_X509(certificate, nullptr);
    std::string out(size > 0 ? size_t(size) : 0, '\0');
    unsigned char* at = reinterpret_cast<unsigned char*>(out.data());
    if (size > 0)
        i2d_X509(certificate, &at);
    return out;
}

size_t addAuthorities(X509_STORE* store, const std::string& pem)
{
    Bio in(BIO_new_mem_buf(pem.data(), int(pem.size())), BIO_free);
    size_t added = 0;
    while (in) {
        Certificate next(PEM_read_bio_X509_AUX(in.get(), nullptr, nullptr, nullptr), X509_free);
        if (!next)
            break;
        added += X509_STORE_add_cert(store, next.get()) == 1;
    }
    ERR_clear_error();  // the end of the text reads as an error
    return added;
}

int acceptAny(int, X509_STORE_CTX*)
{
    return 1;
}

/// The name of a verification result, as Node gives it.
const char* verifyName(long result)
{
    switch (result) {
#define HTTP_VERIFY_NAME(name) \
    case X509_V_ERR_##name: return #name;
        HTTP_VERIFY_NAME(UNABLE_TO_GET_ISSUER_CERT)
        HTTP_VERIFY_NAME(UNABLE_TO_GET_CRL)
        HTTP_VERIFY_NAME(UNABLE_TO_DECRYPT_CERT_SIGNATURE)
        HTTP_VERIFY_NAME(UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY)
        HTTP_VERIFY_NAME(CERT_SIGNATURE_FAILURE)
        HTTP_VERIFY_NAME(CERT_NOT_YET_VALID)
        HTTP_VERIFY_NAME(CERT_HAS_EXPIRED)
        HTTP_VERIFY_NAME(DEPTH_ZERO_SELF_SIGNED_CERT)
        HTTP_VERIFY_NAME(SELF_SIGNED_CERT_IN_CHAIN)
        HTTP_VERIFY_NAME(UNABLE_TO_GET_ISSUER_CERT_LOCALLY)
        HTTP_VERIFY_NAME(UNABLE_TO_VERIFY_LEAF_SIGNATURE)
        HTTP_VERIFY_NAME(CERT_CHAIN_TOO_LONG)
        HTTP_VERIFY_NAME(CERT_REVOKED)
        HTTP_VERIFY_NAME(INVALID_CA)
        HTTP_VERIFY_NAME(PATH_LENGTH_EXCEEDED)
        HTTP_VERIFY_NAME(INVALID_PURPOSE)
        HTTP_VERIFY_NAME(CERT_UNTRUSTED)
        HTTP_VERIFY_NAME(CERT_REJECTED)
        HTTP_VERIFY_NAME(HOSTNAME_MISMATCH)
#undef HTTP_VERIFY_NAME
        case X509_V_ERR_IP_ADDRESS_MISMATCH: return "HOSTNAME_MISMATCH";
        default: return "UNSPECIFIED";
    }
}

/// The result of the check of the peer's certificate. A leaf that came alone, its issuer unknown: Node and OpenSSL's
/// own tools end at "unable to verify the first certificate"; a handshake that stops at the first error ends one before.
long verifyResultOf(SSL* ssl)
{
    const long result = SSL_get_verify_result(ssl);
    STACK_OF(X509)* chain = SSL_get_peer_cert_chain(ssl);
    if (result == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY && !SSL_is_server(ssl) && (!chain || sk_X509_num(chain) <= 1))
        return X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE;
    return result;
}

void applySettings(SSL_CTX* context, const TlsSettings& settings)
{
    ERR_clear_error();
    SSL_CTX_set_options(context, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_mode(context, SSL_MODE_RELEASE_BUFFERS);
    if (SSL_CTX_set_min_proto_version(context, settings.minVersion ? settings.minVersion : TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(context, settings.maxVersion) != 1)
        refuse("invalid TLS protocol version");

    if (!settings.ciphers.empty()) {
        std::string older, suites;
        for (size_t at = 0; at <= settings.ciphers.size();) {
            const size_t end = std::min(settings.ciphers.find(':', at), settings.ciphers.size());
            const std::string name = settings.ciphers.substr(at, end - at);
            std::string& list = name.compare(0, 4, "TLS_") == 0 ? suites : older;
            if (!name.empty())
                list += (list.empty() ? "" : ":") + name;
            at = end + 1;
        }
        if ((!suites.empty() && SSL_CTX_set_ciphersuites(context, suites.c_str()) != 1) ||
            (!older.empty() && SSL_CTX_set_cipher_list(context, older.c_str()) != 1))
            refuse("invalid TLS ciphers");
    }

    if (!settings.groups.empty() && SSL_CTX_set1_groups_list(context, settings.groups.c_str()) != 1) {
        ERR_clear_error();
        throw std::runtime_error("Failed to set ECDH curve");
    }

    if (!settings.certificate.empty()) {
        Bio in(BIO_new_mem_buf(settings.certificate.data(), int(settings.certificate.size())), BIO_free);
        Certificate leaf(in ? PEM_read_bio_X509_AUX(in.get(), nullptr, nullptr, nullptr) : nullptr, X509_free);
        if (!leaf || SSL_CTX_use_certificate(context, leaf.get()) != 1)
            refuse("invalid TLS certificate");
        while (X509* next = PEM_read_bio_X509(in.get(), nullptr, nullptr, nullptr)) {
            if (SSL_CTX_add0_chain_cert(context, next) != 1) {
                X509_free(next);
                refuse("invalid TLS certificate");
            }
        }
        ERR_clear_error();
    }
    if (!settings.privateKey.empty()) {
        Bio in(BIO_new_mem_buf(settings.privateKey.data(), int(settings.privateKey.size())), BIO_free);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
            in ? PEM_read_bio_PrivateKey(in.get(), nullptr, nullptr, const_cast<char*>(settings.passphrase.c_str())) : nullptr,
            EVP_PKEY_free);
        if (!key || SSL_CTX_use_PrivateKey(context, key.get()) != 1 ||
            (!settings.certificate.empty() && SSL_CTX_check_private_key(context) != 1))
            refuse("invalid TLS private key");
    }

    X509_STORE* store = SSL_CTX_get_cert_store(context);
    if (settings.verify != TlsSettings::Verify::None) {
        // (A text with no certificate in it: nobody is trusted.)
        if (!settings.ca.empty())
            addAuthorities(store, settings.ca);
        else if (loadDefaultRoots(context) != 1)
            throw std::runtime_error("cannot load the trusted certificates");
    }
    if (!settings.extraCa.empty())
        addAuthorities(store, settings.extraCa);
}

/// The names in the form of the wire: a length before each.
std::string wireProtocols(const std::vector<std::string>& names)
{
    std::string out;
    for (const std::string& name : names) {
        if (name.empty() || name.size() > 255)
            throw std::runtime_error("invalid ALPN protocol name");
        out += char(name.size());
        out += name;
    }
    return out;
}

/// What the callbacks of a server context read; the context's TlsContext keeps it.
struct ServerChoices
{
    std::string protocols;
    std::vector<std::pair<std::string, TlsContext>> names;

    static int protocol(SSL*, const unsigned char** output, unsigned char* outputLength, const unsigned char* input,
                        unsigned int inputLength, void* self)
    {
        const std::string& mine = static_cast<ServerChoices*>(self)->protocols;
        unsigned char* selected = nullptr;
        if (SSL_select_next_proto(&selected, outputLength, reinterpret_cast<const unsigned char*>(mine.data()),
                                  unsigned(mine.size()), input, inputLength) != OPENSSL_NPN_NEGOTIATED)
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        *output = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    static int name(SSL* ssl, int*, void* self)
    {
        const char* asked = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        if (!asked)
            return SSL_TLSEXT_ERR_NOACK;
        std::string host(asked);
        std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : char(c); });
        for (const auto& [pattern, context] : static_cast<ServerChoices*>(self)->names) {
            const size_t dot = host.find('.');
            if (pattern == host || (pattern.compare(0, 2, "*.") == 0 && dot != std::string::npos && dot > 0 &&
                                    host.compare(dot, std::string::npos, pattern, 1, std::string::npos) == 0)) {
                SSL_set_SSL_CTX(ssl, context.get());
                SSL_set_verify(ssl, SSL_CTX_get_verify_mode(context.get()), SSL_CTX_get_verify_callback(context.get()));
                return SSL_TLSEXT_ERR_OK;
            }
        }
        return SSL_TLSEXT_ERR_OK;
    }
};
}  // namespace

TlsContext makeClientTlsContext(const TlsSettings& settings)
{
    TlsContext context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context)
        throw std::runtime_error("cannot create TLS context");
    applySettings(context.get(), settings);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF  // a server that closes without close_notify ends the stream, as plain TCP would
    SSL_CTX_set_options(context.get(), SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    const std::string protocols = wireProtocols(settings.protocols);
    if (!protocols.empty())
        SSL_CTX_set_alpn_protos(context.get(), reinterpret_cast<const unsigned char*>(protocols.data()), unsigned(protocols.size()));
    SSL_CTX_set_verify(context.get(), settings.verify == TlsSettings::Verify::None ? SSL_VERIFY_NONE : SSL_VERIFY_PEER,
                       settings.verify == TlsSettings::Verify::Report ? acceptAny : nullptr);
    SSL_CTX_set_session_cache_mode(context.get(), SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
    SSL_CTX_sess_set_new_cb(context.get(), TlsStream::keepSession);
    return context;
}

TlsContext makeServerTlsContext(const TlsSettings& settings, const std::vector<std::pair<std::string, TlsSettings>>& names)
{
    auto choices = std::make_shared<ServerChoices>();
    TlsContext context(SSL_CTX_new(TLS_server_method()), [choices](SSL_CTX* c) { SSL_CTX_free(c); });
    if (!context)
        throw std::runtime_error("cannot create TLS context");
    applySettings(context.get(), settings);
    static const unsigned char kSessions[] = "http";
    SSL_CTX_set_session_id_context(context.get(), kSessions, sizeof kSessions - 1);
    choices->protocols = wireProtocols(settings.protocols);
    if (!choices->protocols.empty())
        SSL_CTX_set_alpn_select_cb(context.get(), ServerChoices::protocol, choices.get());
    if (settings.verify != TlsSettings::Verify::None) {
        const bool require = settings.verify == TlsSettings::Verify::Require;
        SSL_CTX_set_verify(context.get(), require ? SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT : SSL_VERIFY_PEER,
                           require ? nullptr : acceptAny);
        // The names of the authorities go to the client, which picks its certificate by them.
        Bio in(BIO_new_mem_buf(settings.ca.data(), int(settings.ca.size())), BIO_free);
        while (in) {
            Certificate next(PEM_read_bio_X509(in.get(), nullptr, nullptr, nullptr), X509_free);
            if (!next)
                break;
            SSL_CTX_add_client_CA(context.get(), next.get());
        }
        ERR_clear_error();
    }
    for (const auto& [name, own] : names) {
        std::string lower(name);
        std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return c >= 'A' && c <= 'Z' ? char(c + 32) : char(c); });
        choices->names.emplace_back(std::move(lower), makeServerTlsContext(own));
    }
    if (!choices->names.empty()) {
        SSL_CTX_set_tlsext_servername_callback(context.get(), ServerChoices::name);
        SSL_CTX_set_tlsext_servername_arg(context.get(), choices.get());
    }
    return context;
}

TlsDetails TlsStream::details() const
{
    TlsDetails d;
    SSL* ssl = ssl_.get();
    if (!ssl)
        return d;
    d.version = SSL_get_version(ssl);
    if (const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl)) {
        d.cipher = SSL_CIPHER_get_name(cipher);
        if (const char* standard = SSL_CIPHER_standard_name(cipher))
            d.cipherStandardName = standard;
    }
    d.protocol = std::string(selectedProtocol());
    if (const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name))
        d.serverName = name;
    d.resumed = SSL_session_reused(ssl) == 1;
    d.own = derOf(SSL_get_certificate(ssl));
    X509* leaf = SSL_get0_peer_certificate(ssl);
    long result = verifyResultOf(ssl);
    if (result == X509_V_OK && !leaf)
        result = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT;
    if (result != X509_V_OK) {
        d.verifyCode = verifyName(result);
        d.verifyReason = X509_verify_cert_error_string(result);
    }
    if (leaf) {
        d.peer.push_back(derOf(leaf));
        STACK_OF(X509)* chain = SSL_get0_verified_chain(ssl);
        if (!chain)
            chain = SSL_get_peer_cert_chain(ssl);
        for (int i = 0; chain && i < sk_X509_num(chain); ++i)
            if (X509_cmp(sk_X509_value(chain, i), leaf) != 0)
                d.peer.push_back(derOf(sk_X509_value(chain, i)));
    }
    EVP_PKEY* key = nullptr;
    if (SSL_get_peer_tmp_key(ssl, &key) == 1 && key) {
        char group[64] = {};
        size_t length = 0;
        const int type = EVP_PKEY_get_id(key);
        d.keyType = type == EVP_PKEY_DH ? "DH" : "ECDH";
        if (type != EVP_PKEY_EC && type != EVP_PKEY_DH && OBJ_nid2sn(type))
            d.keyName = OBJ_nid2sn(type);
        else if (EVP_PKEY_get_group_name(key, group, sizeof group, &length) == 1)
            d.keyName = group;
        d.keyBits = EVP_PKEY_get_bits(key);
        EVP_PKEY_free(key);
    }
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    else if (const char* group = SSL_get0_group_name(ssl)) {
        d.keyType = "TLSGroup";  // a hybrid with ML-KEM has no key of one type
        d.keyName = group;
    }
#endif
    return d;
}

std::string TlsStream::failure(unsigned long* code) const
{
    if (code)
        *code = failure_;
    const char* reason = failure_ ? ERR_reason_error_string(failure_) : nullptr;
    if (!reason && ERR_GET_REASON(failure_) == SSL_AD_REASON_OFFSET + SSL_AD_NO_APPLICATION_PROTOCOL)
        reason = "tlsv1 alert no application protocol";  // OpenSSL 3.0 has no text for this alert
    return reason ? std::string(reason) : std::string();
}

void TlsStream::onServerName(std::function<void(const std::string& name)> hook)
{
    if (!ssl_)
        return;
    nameHook_ = std::move(hook);
    SSL_set_cert_cb(ssl_.get(), chooseCertificate, this);
}

int TlsStream::chooseCertificate(SSL* ssl, void* stream)
{
    TlsStream& self = *static_cast<TlsStream*>(stream);
    if (self.nameHook_) {
        const char* name = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
        std::exchange(self.nameHook_, nullptr)(name ? name : "");
    }
    return self.certificateChosen_ ? 1 : -1;  // -1: the handshake waits for useCertificate()
}

int TlsStream::keepSession(SSL* ssl, SSL_SESSION* session)
{
    auto* self = static_cast<TlsStream*>(SSL_get_app_data(ssl));
    if (!self || !self->sessionHook_)
        return 0;
    std::string der(size_t(std::max(i2d_SSL_SESSION(session, nullptr), 0)), '\0');
    auto* at = reinterpret_cast<unsigned char*>(der.data());
    i2d_SSL_SESSION(session, &at);
    self->sessions_.push_back(std::move(der));  // pump() gives them on: the hook could close the stream inside OpenSSL's read
    return 0;
}

void TlsStream::onSession(std::function<void(const std::string& session)> hook)
{
    if (!ssl_)
        return;
    sessionHook_ = std::move(hook);
    SSL_set_app_data(ssl_.get(), this);
}

bool TlsStream::resume(const std::string& session)
{
    const auto* at = reinterpret_cast<const unsigned char*>(session.data());
    std::unique_ptr<SSL_SESSION, decltype(&SSL_SESSION_free)> parsed(d2i_SSL_SESSION(nullptr, &at, long(session.size())), SSL_SESSION_free);
    ERR_clear_error();
    return ssl_ && parsed && SSL_set_session(ssl_.get(), parsed.get()) == 1;
}

void TlsStream::useCertificate(const TlsContext& context)
{
    if (!ssl_ || closed_ || certificateChosen_)
        return;
    if (context) {
        SSL_CTX* from = context.get();
        STACK_OF(X509)* chain = nullptr;
        SSL_CTX_get0_chain_certs(from, &chain);
        X509* leaf = SSL_CTX_get0_certificate(from);
        if (leaf && SSL_use_cert_and_key(ssl_.get(), leaf, SSL_CTX_get0_privatekey(from), chain, 1) != 1) {
            fail();
            return;
        }
        if (SSL_CTX_get_verify_mode(from) != SSL_VERIFY_NONE)
            SSL_set1_verify_cert_store(ssl_.get(), SSL_CTX_get_cert_store(from));
    }
    certificateChosen_ = true;
    pump();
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
        const int loaded = caFile.empty() ? loadDefaultRoots(context.get())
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
    const long result = verifyResultOf(ssl_.get());
    return result == X509_V_OK ? std::string() : std::string(X509_verify_cert_error_string(result));
}

TlsStream::TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext& context, const std::string& serverName,
                     bool checkName)
    : connection_(std::move(connection)), context_(context)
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
    const int set = !checkName ? 1
                    : literal ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_.get()), serverName.c_str())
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
    // The connection holds this callback, and the stream holds the connection. That ends with a close, which the timer
    // makes sure of once the stream's owner is gone: only it holds the stream then, so that a loop that ends lets go.
    std::weak_ptr<TlsStream> weak = weak_from_this();
    std::shared_ptr<TlsStream> held = closed_ ? nullptr : shared_from_this();
    connection_->asyncWrite(outgoing_.data(), static_cast<size_t>(count), [weak, held](IoResult result) {
        const auto self = weak.lock();
        if (!self)
            return;
        self->sending_ = false;
        if (!result.ok) {
            self->fail();
            return;
        }
        if (self->closed_) {
            if (self->failure_ && self->connection_->isOpen())
                self->linger();
            else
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

            } else if (error == SSL_ERROR_WANT_X509_LOOKUP) {
                // onServerName(): useCertificate() goes on from here.
            } else {
                fail(true);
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
                    if (!t_plaintext.bytes)
                        t_plaintext.bytes.reset(new unsigned char[kPlaintextBytes]);
                    target = t_plaintext.bytes.get();
                    fallback_.reset();  // a nested read's, no longer needed
                } else if (readShared_) {
                    if (!fallback_)
                        fallback_.reset(new unsigned char[kPlaintextBytes]);
                    target = fallback_.get();
                }
                ERR_clear_error();
                const int result = SSL_read(ssl_.get(), target,
                                            static_cast<int>(std::min(readCapacity_, kPlaintextBytes)));
                while (!sessions_.empty() && sessionHook_) {
                    const std::string session = std::move(sessions_.front());
                    sessions_.erase(sessions_.begin());
                    const auto hook = sessionHook_;  // the hook may close the stream, which lets go of it
                    hook(session);
                }
                if (closed_)
                    break;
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

void TlsStream::fail(bool alert)
{
    if (alert)
        failure_ = ERR_peek_last_error();
    closed_ = true;
    nameHook_ = {};
    sessionHook_ = {};
    // The peer learns why: OpenSSL has put its alert in the output.
    if (alert && !sending_ && BIO_ctrl_pending(SSL_get_wbio(ssl_.get()))) {
        auto self = shared_from_this();
        closeTimer_ = connection_->loop().addTimer(std::chrono::seconds(1), [self] { self->finishClose(); });
        flush();
    } else {
        finishClose();
    }
    auto read = std::exchange(readCallback_, nullptr);
    auto write = std::exchange(writeCallback_, nullptr);
    if (read)
        read({0, false, 0});

    if (write)
        write({0, false, 0});
}

/// After an alert: a close with bytes of the peer's unread would be a reset, which takes the alert from it. So this side
/// ends its writing and drops what comes until the peer closes, or the timer does.
void TlsStream::linger()
{
    if (!closeTimer_ || receiving_) {
        finishClose();
        return;
    }
#if defined(_WIN32)
    ::shutdown(SOCKET(connection_->nativeHandle()), SD_SEND);
#else
    ::shutdown(connection_->nativeHandle(), SHUT_WR);
#endif
    dropInput();
}

void TlsStream::dropInput()
{
    connection_->asyncRead(nullptr, 0, [weak = weak_from_this()](IoResult result) {
        const auto self = weak.lock();
        if (!self)
            return;
        if (result.ok && result.bytes)
            self->dropInput();
        else
            self->finishClose();
    });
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
    nameHook_ = {};  // the stream can outlive its owner while it closes
    sessionHook_ = {};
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

struct AcmeChallenge
{};
std::shared_ptr<AcmeChallenge> makeAcmeChallenge() { return nullptr; }
void setAcmeChallenge(AcmeChallenge&, const std::string&, const std::string&) {}
void setNamedCertificate(AcmeChallenge&, std::string, TlsContext) {}
TlsContext withAcmeChallenge(const TlsContext& context, std::shared_ptr<AcmeChallenge>) { return context; }

std::string_view TlsStream::selectedProtocol() const
{
    return {};
}

TlsContext makeClientTlsContext(bool, const std::string&, bool)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

TlsContext makeClientTlsContext(const TlsSettings&)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

TlsContext makeServerTlsContext(const TlsSettings&, const std::vector<std::pair<std::string, TlsSettings>>&)
{
    throw std::runtime_error("TLS support not compiled in (built with HTTP_WITH_SSL=OFF)");
}

TlsDetails TlsStream::details() const { return {}; }
std::string TlsStream::failure(unsigned long*) const { return {}; }
void TlsStream::onServerName(std::function<void(const std::string& name)>) {}
void TlsStream::useCertificate(const TlsContext&) {}
void TlsStream::onSession(std::function<void(const std::string& session)>) {}
bool TlsStream::resume(const std::string&) { return false; }

TlsStream::TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext&, const std::string&, bool)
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