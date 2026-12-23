// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <string>
#include <vector>

namespace http {

/// What a TLS context is made of. Certificates and keys are PEM text; an empty member means the default.
struct TlsSettings
{
    std::string certificate;  ///< this side's chain, the leaf first (a client's: sent when the server asks)
    std::string privateKey;
    std::string passphrase;   ///< of an encrypted key
    std::string ca;           ///< the authorities trusted in place of the system's
    std::string extraCa;      ///< authorities trusted beside the others
    std::string ciphers;      ///< OpenSSL's cipher list; names that start with "TLS_" are the suites of TLS 1.3
    std::string groups;       ///< the groups of the key exchange, separated by ':' ("X25519:P-256")
    std::vector<std::string> protocols;  ///< ALPN, the preferred one first; empty: no ALPN
    int minVersion = 0, maxVersion = 0;  ///< as on the wire (0x0303: TLS 1.2); 0: TLS 1.2 or later

    enum class Verify
    {
        None,     ///< the peer's certificate is not checked (a server does not ask for one)
        Report,   ///< checked, and the handshake goes on: TlsStream::details() tells the result
        Require,  ///< a refused certificate (for a server also a missing one) ends the handshake
    };
    Verify verify = Verify::None;
};

/// What a finished handshake settled. (SChannel gives only `protocol`, `verifyCode` and `nameChecked`.)
struct TlsDetails
{
    std::string version;       ///< "TLSv1.3"
    std::string cipher, cipherStandardName;
    std::string protocol;      ///< ALPN's choice, or empty
    std::string serverName;    ///< the name in the client's hello, or empty
    std::string verifyCode;    ///< empty: the peer's certificate is trusted; else as "CERT_HAS_EXPIRED"
    std::string verifyReason;  ///< the same in words
    bool nameChecked = false;  ///< the certificate was compared with the host's name too
    std::vector<std::string> peer;  ///< the peer's certificate and its chain, in DER
    std::string own;                ///< this side's certificate, in DER
    std::string keyType, keyName;   ///< the key exchange: "ECDH", "X25519"
    int keyBits = 0;
    bool resumed = false;
};

}  // namespace http
