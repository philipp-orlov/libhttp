// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <openssl/ssl.h>
#include <openssl/x509.h>

#if defined(__APPLE__)
#include <cstdlib>
#include <unistd.h>
#endif

namespace http::internal {

/// Trusts the certificate authorities of the system. Gives 1 on success, as OpenSSL does.
inline int loadDefaultRoots(SSL_CTX* context)
{
    const int loaded = SSL_CTX_set_default_verify_paths(context);
#if defined(__APPLE__)
    // The file of OpenSSL is in the folder of its package manager. A program with OpenSSL inside also runs on computers that
    // do not have this folder: it would trust nobody. macOS has a file of its own.
    if (loaded == 1 && !std::getenv(X509_get_default_cert_file_env()) && !std::getenv(X509_get_default_cert_dir_env()) &&
        ::access(X509_get_default_cert_file(), R_OK) != 0)
        return SSL_CTX_load_verify_locations(context, "/etc/ssl/cert.pem", nullptr);
#endif
    return loaded;
}

}  // namespace http::internal
