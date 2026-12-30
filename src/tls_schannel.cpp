// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// TLS on SChannel, Windows' own (HTTP_TLS_SCHANNEL): the TlsStream of src/tls_stream.cpp with SChannel in place of
// OpenSSL. SchannelSession works as OpenSSL's memory BIOs do: cipher text goes in with putInput and comes out of
// output(); the stream moves it to and from the connection.
//
// - Client: TLS 1.2 or 1.3, SNI and ALPN (h2 when asked, then http/1.1). The peer's certificate is checked here, not by SChannel: the
//   chain against the system's roots (or only those of the caFile), then the host name; the reasons have OpenSSL's
//   words, which the callers map to Node's codes.
// - Server: the certificate and key from PEM. SChannel uses the key in another process (LSASS), so the key is stored
//   in the user's key storage provider under a name of its own while the context lives, and deleted after.
#include "http/internal/tls_stream.hpp"

#if defined(HTTP_TLS_SCHANNEL)

#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ncrypt.h>
#include <security.h>
#include <subauth.h>
#define SCHANNEL_USE_BLACKLISTS
#include <schannel.h>
#include <wincrypt.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace http::internal {

struct SchannelContext
{
    bool server = false;
    bool verifyPeer = false;
    bool http2 = false;                   ///< ALPN offers h2 before http/1.1 (offerHttp2, or a client's http2)
    CredHandle credentials{};
    bool haveCredentials = false;
    HCERTSTORE certificates = nullptr;    ///< server: its chain; client with a caFile: the trusted roots
    PCCERT_CONTEXT leaf = nullptr;        ///< server: its certificate
    HCERTCHAINENGINE engine = nullptr;    ///< client with a caFile: a chain engine that trusts only those roots
    std::wstring keyName;                 ///< server: the stored key, deleted with the context

    ~SchannelContext()
    {
        if (haveCredentials)
            FreeCredentialsHandle(&credentials);
        if (engine)
            CertFreeCertificateChainEngine(engine);
        if (leaf)
            CertFreeCertificateContext(leaf);
        if (certificates)
            CertCloseStore(certificates, 0);
        if (!keyName.empty()) {
            NCRYPT_PROV_HANDLE provider = 0;
            NCRYPT_KEY_HANDLE key = 0;
            if (NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS) {
                if (NCryptOpenKey(provider, &key, keyName.c_str(), 0, 0) == ERROR_SUCCESS)
                    NCryptDeleteKey(key, 0);  // frees the handle too
                NCryptFreeObject(provider);
            }
        }
    }
};

namespace {

constexpr size_t kPlaintextBytes = 16384;
// What outgoing_ keeps once a connection has nothing left to send.
constexpr size_t kRetainedOutgoingBytes = 4096;

// Decrypted bytes handed to a read callback that gave no buffer (as in src/tls_stream.cpp).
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

std::wstring widen(const std::string& s)
{
    if (s.empty())
        return {};
    const int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), nullptr, 0);
    std::wstring w(size_t(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), int(s.size()), &w[0], n);
    return w;
}

bool isAddress(const std::string& host)
{
    in6_addr probe;
    return ::inet_pton(AF_INET, host.c_str(), &probe) == 1 || ::inet_pton(AF_INET6, host.c_str(), &probe) == 1;
}

/// The DER bytes of each PEM block labeled `label` ("CERTIFICATE"), in order.
std::vector<std::string> pemBlocks(const std::string& pem, const std::string& label, std::vector<std::string>* labels = nullptr)
{
    std::vector<std::string> out;
    const std::string begin = "-----BEGIN ";
    size_t at = 0;
    for (;;) {
        const size_t start = pem.find(begin, at);
        if (start == std::string::npos)
            break;
        const size_t labelEnd = pem.find("-----", start + begin.size());
        if (labelEnd == std::string::npos)
            break;
        const std::string found = pem.substr(start + begin.size(), labelEnd - start - begin.size());
        const std::string end = "-----END " + found + "-----";
        const size_t stop = pem.find(end, labelEnd);
        if (stop == std::string::npos)
            break;
        at = stop + end.size();
        if (!label.empty() && found != label)
            continue;
        const std::string block = pem.substr(start, at - start);
        DWORD size = 0;
        if (!CryptStringToBinaryA(block.data(), DWORD(block.size()), CRYPT_STRING_BASE64HEADER, nullptr, &size, nullptr, nullptr))
            continue;
        std::string der(size, '\0');
        if (!CryptStringToBinaryA(block.data(), DWORD(block.size()), CRYPT_STRING_BASE64HEADER,
                                  reinterpret_cast<BYTE*>(&der[0]), &size, nullptr, nullptr))
            continue;
        der.resize(size);
        out.push_back(std::move(der));
        if (labels)
            labels->push_back(found);
    }
    return out;
}

// DER writing, for the PKCS #8 wrapping of a PKCS #1 or SEC 1 key.
std::string derLength(size_t n)
{
    if (n < 128)
        return std::string(1, char(n));
    std::string bytes;
    for (; n; n >>= 8)
        bytes.insert(bytes.begin(), char(n & 0xff));
    return std::string(1, char(0x80 | bytes.size())) + bytes;
}
std::string der(unsigned char tag, const std::string& body) { return std::string(1, char(tag)) + derLength(body.size()) + body; }

/// One DER element at `at` of `in`: its tag, and its body as [start, start + size). False when malformed.
bool derRead(const std::string& in, size_t& at, unsigned char& tag, size_t& start, size_t& size)
{
    if (at + 2 > in.size())
        return false;
    tag = static_cast<unsigned char>(in[at]);
    size_t n = static_cast<unsigned char>(in[at + 1]);
    size_t p = at + 2;
    if (n & 0x80) {
        const size_t count = n & 0x7f;
        if (count == 0 || count > 4 || p + count > in.size())
            return false;
        n = 0;
        for (size_t i = 0; i < count; ++i)
            n = (n << 8) | static_cast<unsigned char>(in[p++]);
    }
    if (p + n > in.size())
        return false;
    start = p;
    size = n;
    at = p + n;
    return true;
}

/// A PKCS #1 RSA key as PKCS #8.
std::string pkcs8OfRsa(const std::string& pkcs1)
{
    static const char kRsaEncryption[] = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";  // OID 1.2.840.113549.1.1.1, NULL
    return der(0x30, std::string("\x02\x01\x00", 3) + der(0x30, std::string(kRsaEncryption, sizeof kRsaEncryption - 1)) +
                         der(0x04, pkcs1));
}

/// A SEC 1 EC key (with its curve) as PKCS #8; empty when the key does not name its curve.
std::string pkcs8OfEc(const std::string& sec1)
{
    size_t at = 0, start = 0, size = 0;
    unsigned char tag = 0;
    if (!derRead(sec1, at, tag, start, size) || tag != 0x30)
        return {};
    std::string curve;
    for (size_t p = start; p < start + size;) {
        size_t s = 0, n = 0;
        if (!derRead(sec1, p, tag, s, n))
            return {};
        if (tag == 0xa0)  // [0] parameters: the curve's OID
            curve = sec1.substr(s, n);
    }
    if (curve.empty())
        return {};
    static const char kEcPublicKey[] = "\x06\x07\x2a\x86\x48\xce\x3d\x02\x01";  // OID 1.2.840.10045.2.1
    return der(0x30, std::string("\x02\x01\x00", 3) + der(0x30, std::string(kEcPublicKey, sizeof kEcPublicKey - 1) + curve) +
                         der(0x04, sec1));
}

/// The public key of an NCrypt key or of a certificate, as a CNG blob without its magic number, to compare them. (The magic
/// number differs for one EC key: a PKCS #8 key is imported for ECDH, the key of a certificate for ECDSA.)
std::string publicBlobOfKey(NCRYPT_KEY_HANDLE key, LPCWSTR type)
{
    DWORD size = 0;
    if (NCryptExportKey(key, 0, type, nullptr, nullptr, 0, &size, 0) != ERROR_SUCCESS)
        return {};
    std::string blob(size, '\0');
    if (NCryptExportKey(key, 0, type, nullptr, reinterpret_cast<PBYTE>(&blob[0]), size, &size, 0) != ERROR_SUCCESS)
        return {};
    blob.resize(size);
    return blob.substr(sizeof(ULONG));
}
std::string publicBlobOfCertificate(PCCERT_CONTEXT certificate, LPCWSTR type)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &certificate->pCertInfo->SubjectPublicKeyInfo, 0, nullptr, &key))
        return {};
    std::string blob;
    ULONG size = 0;
    if (BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, type, nullptr, 0, &size, 0))) {
        blob.resize(size);
        if (!BCRYPT_SUCCESS(BCryptExportKey(key, nullptr, type, reinterpret_cast<PUCHAR>(&blob[0]), size, &size, 0)))
            blob.clear();
        blob.resize(size);
    }
    BCryptDestroyKey(key);
    return blob.empty() ? blob : blob.substr(sizeof(ULONG));
}

[[noreturn]] void badConfiguration() { throw std::runtime_error("invalid TLS certificate or private key configuration"); }

void acquire(SchannelContext& c)
{
    TLS_PARAMETERS parameters{};
    parameters.grbitDisabledProtocols = c.server ? (SP_PROT_SSL3_SERVER | SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER)
                                                 : (SP_PROT_SSL3_CLIENT | SP_PROT_TLS1_0_CLIENT | SP_PROT_TLS1_1_CLIENT);
    SCH_CREDENTIALS credentials{};
    credentials.dwVersion = SCH_CREDENTIALS_VERSION;
    credentials.dwFlags = SCH_USE_STRONG_CRYPTO;
    if (c.server) {
        credentials.cCreds = 1;
        credentials.paCred = &c.leaf;
    } else {
        // The certificate is checked here (verifyPeer), and no client certificate is sent.
        credentials.dwFlags |= SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    }
    credentials.cTlsParameters = 1;
    credentials.pTlsParameters = &parameters;
    TimeStamp expiry;
    const SECURITY_STATUS s =
        AcquireCredentialsHandleW(nullptr, const_cast<LPWSTR>(UNISP_NAME_W), c.server ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND,
                                  nullptr, &credentials, nullptr, nullptr, &c.credentials, &expiry);
    if (s != SEC_E_OK) {
        if (c.server)
            badConfiguration();
        throw std::runtime_error("cannot create TLS context");
    }
    c.haveCredentials = true;
}

std::atomic<unsigned> g_keys{0};

}  // namespace

/// One TLS connection on SChannel, driven as OpenSSL's memory BIOs are.
class SchannelSession
{
public:
    enum Result { Ok, WantRead, Closed, Error };

    SchannelSession(TlsContext context, const std::string& serverName) : context_(std::move(context)), host_(serverName)
    {
        // An address is checked against the certificate's IP entries and not sent as SNI.
        if (!context_->server && !isAddress(serverName))
            target_ = widen(serverName);
    }
    ~SchannelSession()
    {
        if (haveContext_)
            DeleteSecurityContext(&context);
    }

    bool handshakeDone() const { return open_; }
    std::vector<unsigned char>& output() { return out_; }
    void putInput(const unsigned char* data, size_t size) { in_.insert(in_.end(), data, data + size); }
    const std::string& verifyError() const { return verifyError_; }
    bool verifies() const { return !context_->server && context_->verifyPeer; }
    /// The protocol ALPN chose, or empty.
    const std::string& protocol() const { return protocol_; }
    /// The TLS version in OpenSSL's words, or empty before the handshake.
    std::string version()
    {
        SecPkgContext_ConnectionInfo info{};
        if (!open_ || QueryContextAttributesW(&context, SECPKG_ATTR_CONNECTION_INFO, &info) != SEC_E_OK)
            return {};
        return info.dwProtocol & SP_PROT_TLS1_3 ? "TLSv1.3" : info.dwProtocol & SP_PROT_TLS1_2 ? "TLSv1.2" : "";
    }
    /// The organization of the issuer of the peer's certificate, or else its common name.
    std::string issuer()
    {
        PCCERT_CONTEXT remote = nullptr;
        if (!open_ || QueryContextAttributesW(&context, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote) != SEC_E_OK || !remote)
            return {};
        std::string out;
        for (const char* attribute : {szOID_ORGANIZATION_NAME, szOID_COMMON_NAME}) {
            wchar_t name[256] = {};
            CertGetNameStringW(remote, CERT_NAME_ATTR_TYPE, CERT_NAME_ISSUER_FLAG, const_cast<char*>(attribute), name, 256);
            if (!name[0])
                continue;
            char text[768] = {};
            WideCharToMultiByte(CP_UTF8, 0, name, -1, text, sizeof text, nullptr, nullptr);
            out = text;
            break;
        }
        CertFreeCertificateContext(remote);
        return out;
    }
    /// Plain text to read, or a whole record not decrypted yet: read() gives bytes without more input.
    bool pending() const
    {
        if (plainAt_ < plain_.size())
            return true;
        return in_.size() >= 5 && in_.size() >= 5 + ((size_t(in_[3]) << 8) | in_[4]);
    }

    /// Advances the handshake with the bytes in: Ok when it is done, WantRead for more.
    Result handshake()
    {
        for (;;) {
            if (!haveContext_ && context_->server && in_.empty())
                return WantRead;
            if (haveContext_ && in_.empty())
                return WantRead;
            SecBuffer input[3];
            input[0] = {ULONG(in_.size()), SECBUFFER_TOKEN, in_.empty() ? nullptr : in_.data()};
            input[1] = {0, SECBUFFER_EMPTY, nullptr};
            // ALPN in the first call: h2 when the context offers it, then http/1.1.
            unsigned char alpn[sizeof(SEC_APPLICATION_PROTOCOLS) + 32] = {};
            ULONG inputs = 2;
            if (!haveContext_) {
                auto* protocols = reinterpret_cast<SEC_APPLICATION_PROTOCOLS*>(alpn);
                SEC_APPLICATION_PROTOCOL_LIST& list = protocols->ProtocolLists[0];
                list.ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
                static const unsigned char kHttp2AndHttp11[] = {2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
                const unsigned char* names = context_->http2 ? kHttp2AndHttp11 : kHttp2AndHttp11 + 3;
                const unsigned short namesSize = context_->http2 ? sizeof kHttp2AndHttp11 : sizeof kHttp2AndHttp11 - 3;
                list.ProtocolListSize = namesSize;
                std::memcpy(list.ProtocolList, names, namesSize);
                protocols->ProtocolListsSize = ULONG(offsetof(SEC_APPLICATION_PROTOCOL_LIST, ProtocolList) + namesSize);
                const ULONG alpnSize = ULONG(offsetof(SEC_APPLICATION_PROTOCOLS, ProtocolLists) + protocols->ProtocolListsSize);
                if (context_->server || in_.empty()) {
                    // The first client call has no token: the protocols are its only input.
                    input[in_.empty() ? 0 : 2] = {alpnSize, SECBUFFER_APPLICATION_PROTOCOLS, alpn};
                    inputs = in_.empty() ? 1 : 3;
                }
            }
            SecBufferDesc inputDesc{SECBUFFER_VERSION, inputs, input};
            SecBuffer output[2] = {{0, SECBUFFER_TOKEN, nullptr}, {0, SECBUFFER_ALERT, nullptr}};
            SecBufferDesc outputDesc{SECBUFFER_VERSION, 2, output};
            ULONG attributes = 0;
            SECURITY_STATUS s;
            if (context_->server) {
                s = AcceptSecurityContext(&context_->credentials, haveContext_ ? &context : nullptr, &inputDesc,
                                          ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                                              ASC_REQ_EXTENDED_ERROR | ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM,
                                          0, &context, &outputDesc, &attributes, nullptr);
            } else {
                s = InitializeSecurityContextW(&context_->credentials, haveContext_ ? &context : nullptr,
                                               target_.empty() ? nullptr : const_cast<wchar_t*>(target_.c_str()),
                                               ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                                   ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |
                                                   ISC_REQ_USE_SUPPLIED_CREDS | ISC_REQ_MANUAL_CRED_VALIDATION,
                                               0, 0, &inputDesc, 0, &context, &outputDesc, &attributes, nullptr);
            }
            if (s == SEC_E_INCOMPLETE_MESSAGE)
                return WantRead;
            haveContext_ = haveContext_ || s == SEC_E_OK || s == SEC_I_CONTINUE_NEEDED || s == SEC_I_INCOMPLETE_CREDENTIALS;
            for (SecBuffer& b : output)
                if (b.pvBuffer) {
                    if (b.cbBuffer && (b.BufferType == SECBUFFER_TOKEN || FAILED(s)))
                        out_.insert(out_.end(), static_cast<unsigned char*>(b.pvBuffer),
                                    static_cast<unsigned char*>(b.pvBuffer) + b.cbBuffer);
                    FreeContextBuffer(b.pvBuffer);
                }
            if (s != SEC_E_OK && s != SEC_I_CONTINUE_NEEDED && s != SEC_I_INCOMPLETE_CREDENTIALS)
                return Error;
            // The bytes not used stay (SECBUFFER_EXTRA): the next message, or application data after the handshake.
            const ULONG used = inputs >= 2 && input[1].BufferType == SECBUFFER_EXTRA ? ULONG(in_.size()) - input[1].cbBuffer
                                                                                     : ULONG(in_.size());
            if (!in_.empty())
                in_.erase(in_.begin(), in_.begin() + used);
            if (s == SEC_E_OK) {
                if (open_)  // a message after the handshake (a TLS 1.3 session ticket): done with it
                    return Ok;
                if (QueryContextAttributesW(&context, SECPKG_ATTR_STREAM_SIZES, &sizes_) != SEC_E_OK)
                    return Error;
                SecPkgContext_ApplicationProtocol chosen{};
                if (QueryContextAttributesW(&context, SECPKG_ATTR_APPLICATION_PROTOCOL, &chosen) == SEC_E_OK &&
                    chosen.ProtoNegoStatus == SecApplicationProtocolNegotiationStatus_Success)
                    protocol_.assign(reinterpret_cast<const char*>(chosen.ProtocolId), chosen.ProtocolIdSize);
                if (!context_->server && context_->verifyPeer && !verifyPeer())
                    return Error;
                open_ = true;
                return Ok;
            }
            if (s == SEC_I_CONTINUE_NEEDED && in_.empty())
                return WantRead;
        }
    }

    /// Plain text into `buffer`: Ok with `got` bytes, WantRead, Closed at the peer's close_notify, or Error.
    Result read(unsigned char* buffer, size_t capacity, size_t& got)
    {
        for (;;) {
            if (plainAt_ < plain_.size()) {
                got = std::min(capacity, plain_.size() - plainAt_);
                std::memcpy(buffer, plain_.data() + plainAt_, got);
                plainAt_ += got;
                if (plainAt_ == plain_.size()) {
                    plain_.clear();
                    plainAt_ = 0;
                }
                return Ok;
            }
            if (closed_)
                return Closed;
            if (in_.empty())
                return WantRead;
            SecBuffer b[4] = {{ULONG(in_.size()), SECBUFFER_DATA, in_.data()},
                              {0, SECBUFFER_EMPTY, nullptr},
                              {0, SECBUFFER_EMPTY, nullptr},
                              {0, SECBUFFER_EMPTY, nullptr}};
            SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
            const SECURITY_STATUS s = DecryptMessage(&context, &desc, 0, nullptr);
            if (s == SEC_E_INCOMPLETE_MESSAGE)
                return WantRead;
            if (s == SEC_I_CONTEXT_EXPIRED) {
                closed_ = true;
                in_.clear();
                continue;
            }
            if (s != SEC_E_OK && s != SEC_I_RENEGOTIATE)
                return Error;
            size_t extra = 0;
            for (SecBuffer& x : b) {
                if (x.BufferType == SECBUFFER_DATA && x.cbBuffer)
                    plain_.insert(plain_.end(), static_cast<unsigned char*>(x.pvBuffer),
                                  static_cast<unsigned char*>(x.pvBuffer) + x.cbBuffer);
                else if (x.BufferType == SECBUFFER_EXTRA)
                    extra = x.cbBuffer;
            }
            in_.erase(in_.begin(), in_.end() - std::ptrdiff_t(extra));
            if (s == SEC_I_RENEGOTIATE) {
                // A handshake message after the handshake (TLS 1.3: a session ticket or a key update): it goes back
                // through the handshake call. A real renegotiation fails there.
                if (handshake() == Error)
                    return Error;
            }
        }
    }

    /// Encrypts up to one record of `data` into output(); returns the bytes taken (0: failed).
    size_t write(const unsigned char* data, size_t size)
    {
        const size_t n = std::min<size_t>(size, sizes_.cbMaximumMessage);
        const size_t at = out_.size();
        out_.resize(at + sizes_.cbHeader + n + sizes_.cbTrailer);
        unsigned char* p = out_.data() + at;
        std::memcpy(p + sizes_.cbHeader, data, n);
        SecBuffer b[4] = {{sizes_.cbHeader, SECBUFFER_STREAM_HEADER, p},
                          {ULONG(n), SECBUFFER_DATA, p + sizes_.cbHeader},
                          {sizes_.cbTrailer, SECBUFFER_STREAM_TRAILER, p + sizes_.cbHeader + n},
                          {0, SECBUFFER_EMPTY, nullptr}};
        SecBufferDesc desc{SECBUFFER_VERSION, 4, b};
        if (EncryptMessage(&context, 0, &desc, 0) != SEC_E_OK) {
            out_.resize(at);
            return 0;
        }
        out_.resize(at + b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer);
        return n;
    }

    /// Puts this side's close_notify in output().
    void shutdown()
    {
        DWORD type = SCHANNEL_SHUTDOWN;
        SecBuffer control{sizeof type, SECBUFFER_TOKEN, &type};
        SecBufferDesc controlDesc{SECBUFFER_VERSION, 1, &control};
        if (ApplyControlToken(&context, &controlDesc) != SEC_E_OK)
            return;
        SecBuffer output{0, SECBUFFER_TOKEN, nullptr};
        SecBufferDesc outputDesc{SECBUFFER_VERSION, 1, &output};
        ULONG attributes = 0;
        if (context_->server)
            AcceptSecurityContext(&context_->credentials, &context, nullptr,
                                  ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR |
                                      ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM,
                                  0, &context, &outputDesc, &attributes, nullptr);
        else
            InitializeSecurityContextW(&context_->credentials, &context, nullptr,
                                       ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY |
                                           ISC_REQ_EXTENDED_ERROR | ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM,
                                       0, 0, nullptr, 0, &context, &outputDesc, &attributes, nullptr);
        if (output.pvBuffer) {
            out_.insert(out_.end(), static_cast<unsigned char*>(output.pvBuffer),
                        static_cast<unsigned char*>(output.pvBuffer) + output.cbBuffer);
            FreeContextBuffer(output.pvBuffer);
        }
    }

    CtxtHandle context{};

private:
    /// The server's certificate: its chain to a trusted root, then the host name. False with verifyError_ set.
    bool verifyPeer()
    {
        PCCERT_CONTEXT remote = nullptr;
        if (QueryContextAttributesW(&context, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &remote) != SEC_E_OK || !remote) {
            verifyError_ = "unable to get certificate";
            return false;
        }
        LPSTR usage[] = {const_cast<LPSTR>(szOID_PKIX_KP_SERVER_AUTH)};
        CERT_CHAIN_PARA para{};
        para.cbSize = sizeof para;
        para.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
        para.RequestedUsage.Usage.cUsageIdentifier = 1;
        para.RequestedUsage.Usage.rgpszUsageIdentifier = usage;
        PCCERT_CHAIN_CONTEXT chain = nullptr;
        if (!CertGetCertificateChain(context_->engine, remote, nullptr, remote->hCertStore, &para, 0, nullptr, &chain)) {
            CertFreeCertificateContext(remote);
            verifyError_ = "unable to get local issuer certificate";
            return false;
        }
        std::wstring name = widen(host_);
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA extra{};
        extra.cbSize = sizeof extra;
        extra.dwAuthType = AUTHTYPE_SERVER;
        extra.pwszServerName = name.empty() ? nullptr : &name[0];
        CERT_CHAIN_POLICY_PARA policy{};
        policy.cbSize = sizeof policy;
        policy.pvExtraPolicyPara = &extra;
        CERT_CHAIN_POLICY_STATUS status{};
        status.cbSize = sizeof status;
        const bool checked = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status) != FALSE;
        const bool selfSigned = chain->cChain > 0 && chain->rgpChain[0]->cElement == 1 &&
                                (chain->rgpChain[0]->rgpElement[0]->TrustStatus.dwInfoStatus & CERT_TRUST_IS_SELF_SIGNED);
        CertFreeCertificateChain(chain);
        CertFreeCertificateContext(remote);
        if (checked && status.dwError == 0)
            return true;
        // OpenSSL's words for the reason.
        switch (checked ? status.dwError : DWORD(CERT_E_CHAINING)) {
        case DWORD(CERT_E_UNTRUSTEDROOT):
        case DWORD(CERT_E_UNTRUSTEDTESTROOT):
            verifyError_ = selfSigned ? "self-signed certificate" : "self-signed certificate in certificate chain";
            break;
        case DWORD(CERT_E_CHAINING): verifyError_ = "unable to get local issuer certificate"; break;
        case DWORD(CERT_E_EXPIRED): verifyError_ = "certificate has expired"; break;
        case DWORD(CERT_E_CN_NO_MATCH): verifyError_ = isAddress(host_) ? "IP address mismatch" : "hostname mismatch"; break;
        case DWORD(CERT_E_REVOKED): verifyError_ = "certificate revoked"; break;
        case DWORD(CERT_E_WRONG_USAGE): verifyError_ = "unsupported certificate purpose"; break;
        default: verifyError_ = "unable to verify the first certificate"; break;
        }
        return false;
    }

    TlsContext context_;
    std::string host_;
    std::wstring target_;
    bool haveContext_ = false;
    bool open_ = false;
    bool closed_ = false;
    SecPkgContext_StreamSizes sizes_{};
    std::vector<unsigned char> in_;     ///< cipher text not used yet
    std::vector<unsigned char> out_;    ///< cipher text to send
    std::vector<unsigned char> plain_;  ///< plain text not read yet, from plainAt_
    size_t plainAt_ = 0;
    std::string verifyError_;
    std::string protocol_;
};

/// A client context; `ca`: the authorities trusted in place of the system's, in PEM.
static TlsContext clientContext(bool verifyPeer, const std::string& ca, bool http2);

TlsContext makeTlsContextFromPem(const std::string& certificatePem, const std::string& privateKeyPem, const std::string& passphrase)
{
    auto context = std::make_shared<SchannelContext>();
    context->server = true;
    context->certificates = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    if (!context->certificates)
        throw std::runtime_error("cannot create TLS context");
    // The leaf first, then the rest of the chain: SChannel sends what the leaf's store holds.
    for (const std::string& certificate : pemBlocks(certificatePem, "CERTIFICATE")) {
        PCCERT_CONTEXT added = nullptr;
        if (!CertAddEncodedCertificateToStore(context->certificates, X509_ASN_ENCODING,
                                              reinterpret_cast<const BYTE*>(certificate.data()), DWORD(certificate.size()),
                                              CERT_STORE_ADD_ALWAYS, context->leaf ? nullptr : &added))
            badConfiguration();
        if (added)
            context->leaf = added;
    }
    if (!context->leaf)
        badConfiguration();

    // The key, as PKCS #8.
    std::vector<std::string> labels;
    const std::vector<std::string> keys = pemBlocks(privateKeyPem, std::string(), &labels);
    std::string pkcs8;
    bool encrypted = false;
    for (size_t i = 0; i < keys.size() && pkcs8.empty(); ++i) {
        if (labels[i] == "PRIVATE KEY")
            pkcs8 = keys[i];
        else if (labels[i] == "ENCRYPTED PRIVATE KEY")
            pkcs8 = keys[i], encrypted = true;
        else if (labels[i] == "RSA PRIVATE KEY")
            pkcs8 = pkcs8OfRsa(keys[i]);
        else if (labels[i] == "EC PRIVATE KEY")
            pkcs8 = pkcs8OfEc(keys[i]);
    }
    if (pkcs8.empty() || privateKeyPem.find("Proc-Type: 4,ENCRYPTED") != std::string::npos)
        badConfiguration();

    NCRYPT_PROV_HANDLE provider = 0;
    if (NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
        throw std::runtime_error("cannot create TLS context");
    context->keyName = L"libhttp-tls-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()) + L"-" +
                       std::to_wstring(g_keys.fetch_add(1));
    const std::wstring secret = widen(passphrase);
    NCryptBuffer parameters[2] = {
        {ULONG((context->keyName.size() + 1) * sizeof(wchar_t)), NCRYPTBUFFER_PKCS_KEY_NAME, const_cast<wchar_t*>(context->keyName.c_str())},
        {ULONG((secret.size() + 1) * sizeof(wchar_t)), NCRYPTBUFFER_PKCS_SECRET, const_cast<wchar_t*>(secret.c_str())},
    };
    NCryptBufferDesc parameterList{NCRYPTBUFFER_VERSION, encrypted ? 2u : 1u, parameters};
    NCRYPT_KEY_HANDLE key = 0;
    const SECURITY_STATUS imported =
        NCryptImportKey(provider, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, &parameterList, &key, reinterpret_cast<PBYTE>(&pkcs8[0]),
                        DWORD(pkcs8.size()), NCRYPT_OVERWRITE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    SecureZeroMemory(&pkcs8[0], pkcs8.size());
    NCryptFreeObject(provider);
    if (imported != ERROR_SUCCESS) {
        context->keyName.clear();
        badConfiguration();
    }
    // The key must be the certificate's (SSL_CTX_check_private_key).
    wchar_t group[32] = {};
    DWORD groupSize = 0;
    NCryptGetProperty(key, NCRYPT_ALGORITHM_GROUP_PROPERTY, reinterpret_cast<PBYTE>(group), sizeof group, &groupSize, 0);
    const LPCWSTR blobType = std::wcscmp(group, NCRYPT_RSA_ALGORITHM_GROUP) == 0 ? BCRYPT_RSAPUBLIC_BLOB : BCRYPT_ECCPUBLIC_BLOB;
    const std::string mine = publicBlobOfKey(key, blobType);
    NCryptFreeObject(key);
    if (mine.empty() || mine != publicBlobOfCertificate(context->leaf, blobType))
        badConfiguration();

    CRYPT_KEY_PROV_INFO info{};
    info.pwszContainerName = const_cast<wchar_t*>(context->keyName.c_str());
    info.pwszProvName = const_cast<wchar_t*>(MS_KEY_STORAGE_PROVIDER);
    if (!CertSetCertificateContextProperty(context->leaf, CERT_KEY_PROV_INFO_PROP_ID, 0, &info))
        badConfiguration();
    acquire(*context);
    return context;
}

TlsContext makeTlsContext(const std::string& certificate, const std::string& privateKey)
{
    auto read = [](const std::string& path) {
        std::ifstream in(std::filesystem::path(widen(path)), std::ios::binary);
        if (!in)
            badConfiguration();
        std::ostringstream text;
        text << in.rdbuf();
        return text.str();
    };
    return makeTlsContextFromPem(read(certificate), read(privateKey), std::string());
}

void offerHttp2(const TlsContext& context)
{
    if (context)
        context->http2 = true;
}

std::string_view TlsStream::selectedProtocol() const
{
    return ssl_ ? std::string_view(ssl_->protocol()) : std::string_view();
}

TlsContext makeClientTlsContext(bool verifyPeer, const std::string& caFile, bool http2)
{
    std::ostringstream text;
    if (verifyPeer && !caFile.empty()) {
        std::ifstream in(std::filesystem::path(widen(caFile)), std::ios::binary);
        text << in.rdbuf();
        if (text.str().empty())
            throw std::runtime_error("cannot load the trusted certificates");
    }
    return clientContext(verifyPeer, text.str(), http2);
}

TlsContext makeClientTlsContext(const TlsSettings& settings)
{
    if (!settings.certificate.empty() || !settings.privateKey.empty())
        throw std::runtime_error("TLS client certificates are not supported on Windows yet");
    // The check happens inside the handshake: a certificate to report is one to require.
    const bool http2 = std::find(settings.protocols.begin(), settings.protocols.end(), "h2") != settings.protocols.end();
    return clientContext(settings.verify != TlsSettings::Verify::None,
                         settings.ca.empty() ? settings.ca : settings.ca + "\n" + settings.extraCa, http2);
}

struct AcmeChallenge
{};
std::shared_ptr<AcmeChallenge> makeAcmeChallenge() { return nullptr; }
void setAcmeChallenge(AcmeChallenge&, const std::string&, const std::string&) {}
void setNamedCertificate(AcmeChallenge&, std::string, TlsContext) {}
TlsContext withAcmeChallenge(const TlsContext& context, std::shared_ptr<AcmeChallenge>) { return context; }

TlsContext makeServerTlsContext(const TlsSettings& settings, const std::vector<std::pair<std::string, TlsSettings>>& names)
{
    if (settings.verify != TlsSettings::Verify::None)
        throw std::runtime_error("TLS client certificates are not supported on Windows yet");
    if (!names.empty())
        throw std::runtime_error("TLS certificates by server name are not supported on Windows yet");
    TlsContext context = makeTlsContextFromPem(settings.certificate, settings.privateKey, settings.passphrase);
    context->http2 = std::find(settings.protocols.begin(), settings.protocols.end(), "h2") != settings.protocols.end();
    return context;
}

TlsDetails TlsStream::details() const
{
    TlsDetails d;
    if (!ssl_)
        return d;
    d.protocol = std::string(selectedProtocol());
    d.nameChecked = ssl_->verifies();
    if (!d.nameChecked) {
        d.verifyCode = "UNABLE_TO_VERIFY_LEAF_SIGNATURE";
        d.verifyReason = "unable to verify the first certificate";
    }
    return d;
}

std::string TlsStream::failure(unsigned long* code) const
{
    if (code)
        *code = 0;
    return {};
}

void TlsStream::onServerName(std::function<void(const std::string& name)>) {}
void TlsStream::useCertificate(const TlsContext&) {}
void TlsStream::onSession(std::function<void(const std::string& session)>) {}
bool TlsStream::resume(const std::string&) { return false; }

static TlsContext clientContext(bool verifyPeer, const std::string& ca, bool http2)
{
    auto context = std::make_shared<SchannelContext>();
    context->verifyPeer = verifyPeer;
    context->http2 = http2;
    if (verifyPeer && !ca.empty()) {
        // Only these roots are trusted: a chain engine with them as its exclusive roots.
        context->certificates = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
        size_t loaded = 0;
        for (const std::string& certificate : pemBlocks(ca, "CERTIFICATE"))
            loaded += CertAddEncodedCertificateToStore(context->certificates, X509_ASN_ENCODING,
                                                       reinterpret_cast<const BYTE*>(certificate.data()), DWORD(certificate.size()),
                                                       CERT_STORE_ADD_ALWAYS, nullptr)
                          ? 1
                          : 0;
        CERT_CHAIN_ENGINE_CONFIG config{};
        config.cbSize = sizeof config;
        config.hExclusiveRoot = context->certificates;
        if (!loaded || !CertCreateCertificateChainEngine(&config, &context->engine))
            throw std::runtime_error("cannot load the trusted certificates");
    }
    acquire(*context);
    return context;
}

std::string TlsStream::verifyError() const
{
    return ssl_ ? ssl_->verifyError() : std::string();
}

std::string TlsStream::tlsVersion() const { return ssl_ ? ssl_->version() : std::string(); }
std::string TlsStream::peerIssuer() const { return ssl_ ? ssl_->issuer() : std::string(); }

TlsStream::TlsStream(std::shared_ptr<TcpConnection> connection, const TlsContext& context, const std::string& serverName, bool)
    : connection_(std::move(connection))
{
    if (!context)
        return;
    ssl_ = std::make_unique<SchannelSession>(context, serverName);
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

size_t TlsStream::tryWrite(const unsigned char* head, size_t headLength, const unsigned char* body, size_t bodyLength)
{
    if (ssl_ || closed_)
        return 0;
    return connection_->tryWrite(head, headLength, body, bodyLength);
}

bool TlsStream::flush()
{
    if (sending_)
        return false;
    std::vector<unsigned char>& pending = ssl_->output();
    if (pending.empty())
        return true;
    outgoing_.clear();
    outgoing_.swap(pending);
    sending_ = true;
    // The connection holds this callback, and the stream holds the connection. That ends with a close, which the timer
    // makes sure of once the stream's owner is gone: only it holds the stream then, so that a loop that ends lets go.
    std::weak_ptr<TlsStream> weak = weak_from_this();
    std::shared_ptr<TlsStream> held = closed_ ? nullptr : shared_from_this();
    connection_->asyncWrite(outgoing_.data(), outgoing_.size(), [weak, held](IoResult result) {
        const auto self = weak.lock();
        if (!self)
            return;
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
        // Copied in before anything else can run: the loop's buffer is ours only until this callback returns.
        if (!result.ok || !result.bytes) {
            self->fail();
            return;
        }
        self->ssl_->putInput(result.data, result.bytes);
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
        // What a session call that did nothing asks for. True when there is more to do at once.
        const auto settle = [this](SchannelSession::Result result) {
            if (result == SchannelSession::WantRead) {
                flush();
                if (closed_)
                    return false;
                receive();
                return !receiving_;
            }
            if (result == SchannelSession::Closed) {
                auto read = std::move(readCallback_);
                auto write = std::move(writeCallback_);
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
            // The two directions are independent: a socket write in progress holds back encryption, not reading. Both
            // ends can be sending at once, and ends that stop reading then wait for each other for ever.
            const bool writable = flush();
            if (closed_)
                break;

            if (!ssl_->handshakeDone()) {
                if (!writable)
                    break;
                const SchannelSession::Result result = ssl_->handshake();
                if (result != SchannelSession::Ok && !settle(result))
                    break;
                continue;
            }
            bool more = false;
            if (writeCallback_ && writable) {
                if (writeOffset_ == writeLength_) {
                    auto callback = std::move(writeCallback_);
                    callback({writeLength_, true, 0});
                    more = true;
                } else if (const size_t taken = ssl_->write(writeBuffer_ + writeOffset_, writeLength_ - writeOffset_)) {
                    writeOffset_ += taken;
                    more = true;
                } else {
                    fail();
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
                size_t got = 0;
                const SchannelSession::Result result = ssl_->read(target, std::min(readCapacity_, kPlaintextBytes), got);
                if (result == SchannelSession::Ok) {
                    auto callback = std::move(readCallback_);
                    {
                        PlaintextUse use(shared);
                        callback({got, true, 0, target});
                    }
                    more = true;
                } else if (!writeCallback_ || result != SchannelSession::Closed) {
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

// (The alert of a failed handshake is not sent: the peer sees the connection close.)
void TlsStream::fail(bool)
{
    closed_ = true;
    finishClose();
    auto read = std::move(readCallback_);
    auto write = std::move(writeCallback_);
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
    if (!ssl_ || sending_ || !ssl_->handshakeDone()) {
        finishClose();
        return;
    }
    ssl_->shutdown();
    if (ssl_->output().empty()) {
        finishClose();
        return;
    }
    auto self = shared_from_this();
    try {
        closeTimer_ = connection_->loop().addTimer(std::chrono::seconds(1), [self] { self->finishClose(); });
        flush();
    } catch (...) {
        finishClose();
    }
}

TlsClientSession::TlsClientSession(const TlsContext& context, const std::string& serverName)
    : session_(std::make_unique<SchannelSession>(context, serverName))
{
}
TlsClientSession::~TlsClientSession() = default;
TlsClientSession::Result TlsClientSession::handshake() { return Result(session_->handshake()); }
TlsClientSession::Result TlsClientSession::read(unsigned char* buffer, size_t capacity, size_t& got)
{
    return Result(session_->read(buffer, capacity, got));
}
size_t TlsClientSession::write(const unsigned char* data, size_t size) { return session_->write(data, size); }
void TlsClientSession::shutdown() { session_->shutdown(); }
void TlsClientSession::putInput(const unsigned char* data, size_t size) { session_->putInput(data, size); }
std::vector<unsigned char>& TlsClientSession::output() { return session_->output(); }
bool TlsClientSession::pending() const { return session_->pending(); }
const std::string& TlsClientSession::verifyError() const { return session_->verifyError(); }

}  // namespace http::internal

#endif  // HTTP_TLS_SCHANNEL
