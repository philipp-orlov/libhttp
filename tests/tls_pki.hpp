// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

// A throwaway certificate authority for the TLS tests: a self-signed certificate and key in temp files. The SChannel
// build makes them with CNG and the Windows certificate functions, the others with OpenSSL.

#if defined(HTTP_TLS_SCHANNEL)
#include <unistd.h>  // tests/windows: the Windows headers first
#include <ncrypt.h>
#include <wincrypt.h>
#else
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <unistd.h>
#if defined(_WIN32)
#include <openssl/applink.c>  // OpenSSL's DLL writes to the test's FILE* through this
#endif
#endif

#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <vector>

namespace testsupport {

inline void pkiExpect(bool condition, const char* what)
{
    if (!condition) {
        std::fprintf(stderr, "FAILED: %s\n", what);
        std::_Exit(1);
    }
}

// A self-signed certificate for localhost and 127.0.0.1, written to two temp files.
struct Pki
{
    char certificate[32] = "/tmp/libhttp-wss-cert-XXXXXX";
    char key[32] = "/tmp/libhttp-wss-key-XXXXXX";
    char otherCertificate[32] = "/tmp/libhttp-wss-oth-XXXXXX";
    char otherKey[32] = "/tmp/libhttp-wss-unk-XXXXXX";
    ~Pki()
    {
        unlink(certificate);
        unlink(key);
        unlink(otherCertificate);
        unlink(otherKey);
    }

#if defined(HTTP_TLS_SCHANNEL)
    static std::string base64(const BYTE* data, DWORD size, DWORD format)
    {
        DWORD length = 0;
        pkiExpect(CryptBinaryToStringA(data, size, format, nullptr, &length) != FALSE, "base64 size");
        std::string text(length, '\0');
        pkiExpect(CryptBinaryToStringA(data, size, format, &text[0], &length) != FALSE, "base64");
        text.resize(length);
        return text;
    }

    // `alternativeNames` as OpenSSL takes them: "DNS:localhost,IP:127.0.0.1" (IPv4 only).
    static void write(const char* certPath, const char* keyPath, const char* commonName, const char* alternativeNames)
    {
        // An RSA key that lives in this process only, and that can be exported as PKCS #8.
        NCRYPT_PROV_HANDLE provider = 0;
        NCRYPT_KEY_HANDLE key = 0;
        pkiExpect(NCryptOpenStorageProvider(&provider, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS, "key provider");
        pkiExpect(NCryptCreatePersistedKey(provider, &key, BCRYPT_RSA_ALGORITHM, nullptr, 0, 0) == ERROR_SUCCESS, "keygen setup");
        DWORD bits = 2048;
        DWORD exportPolicy = NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG;
        pkiExpect(NCryptSetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&bits), sizeof bits, 0) == ERROR_SUCCESS &&
                      NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&exportPolicy),
                                        sizeof exportPolicy, 0) == ERROR_SUCCESS &&
                      NCryptFinalizeKey(key, 0) == ERROR_SUCCESS,
                  "keygen");

        const std::wstring subject = L"CN=" + std::wstring(commonName, commonName + std::strlen(commonName));
        DWORD nameSize = 0;
        pkiExpect(CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, nullptr, nullptr, &nameSize, nullptr) != FALSE,
                  "name size");
        std::vector<BYTE> name(nameSize);
        pkiExpect(CertStrToNameW(X509_ASN_ENCODING, subject.c_str(), CERT_X500_NAME_STR, nullptr, name.data(), &nameSize, nullptr) != FALSE,
                  "name");
        CERT_NAME_BLOB nameBlob{nameSize, name.data()};

        // The subject alternative names.
        std::vector<std::wstring> dnsNames;
        std::vector<in_addr> addresses;
        const std::string names = alternativeNames;
        for (size_t at = 0; at < names.size();) {
            size_t end = names.find(',', at);
            if (end == std::string::npos)
                end = names.size();
            const std::string item = names.substr(at, end - at);
            if (item.compare(0, 4, "DNS:") == 0) {
                dnsNames.emplace_back(item.begin() + 4, item.end());
            } else if (item.compare(0, 3, "IP:") == 0) {
                addresses.emplace_back();
                pkiExpect(inet_pton(AF_INET, item.c_str() + 3, &addresses.back()) == 1, "IP in the alternative names");
            }
            at = end + 1;
        }
        std::vector<CERT_ALT_NAME_ENTRY> entries;
        for (std::wstring& dns : dnsNames) {
            entries.emplace_back();
            entries.back().dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
            entries.back().pwszDNSName = &dns[0];
        }
        for (in_addr& address : addresses) {
            entries.emplace_back();
            entries.back().dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
            entries.back().IPAddress = {sizeof address, reinterpret_cast<BYTE*>(&address)};
        }
        CERT_ALT_NAME_INFO alternatives{DWORD(entries.size()), entries.data()};
        BYTE* encoded = nullptr;
        DWORD encodedSize = 0;
        pkiExpect(CryptEncodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alternatives, CRYPT_ENCODE_ALLOC_FLAG, nullptr,
                                      &encoded, &encodedSize) != FALSE,
                  "san");
        CERT_EXTENSION san{const_cast<LPSTR>(szOID_SUBJECT_ALT_NAME2), FALSE, {encodedSize, encoded}};
        CERT_EXTENSIONS extensions{1, &san};

        // Valid from a minute ago for an hour, signed with SHA-256.
        SYSTEMTIME start, end;
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        ULARGE_INTEGER t{{now.dwLowDateTime, now.dwHighDateTime}};
        const ULONGLONG second = 10000000;
        auto toSystemTime = [](ULONGLONG ticks, SYSTEMTIME& out) {
            FILETIME f{DWORD(ticks), DWORD(ticks >> 32)};
            FileTimeToSystemTime(&f, &out);
        };
        toSystemTime(t.QuadPart - 60 * second, start);
        toSystemTime(t.QuadPart + 3600 * second, end);
        CRYPT_ALGORITHM_IDENTIFIER algorithm{const_cast<LPSTR>(szOID_RSA_SHA256RSA), {}};
        PCCERT_CONTEXT certificate = CertCreateSelfSignCertificate(key, &nameBlob, CERT_CREATE_SELFSIGN_NO_KEY_INFO, nullptr,
                                                                   &algorithm, &start, &end, &extensions);
        LocalFree(encoded);
        pkiExpect(certificate != nullptr, "sign");

        DWORD keySize = 0;
        pkiExpect(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr, nullptr, 0, &keySize, 0) == ERROR_SUCCESS, "key size");
        std::vector<BYTE> pkcs8(keySize);
        pkiExpect(NCryptExportKey(key, 0, NCRYPT_PKCS8_PRIVATE_KEY_BLOB, nullptr, pkcs8.data(), keySize, &keySize, 0) == ERROR_SUCCESS,
                  "key export");
        const std::string certificatePem = base64(certificate->pbCertEncoded, certificate->cbCertEncoded, CRYPT_STRING_BASE64HEADER);
        const std::string keyPem = "-----BEGIN PRIVATE KEY-----\n" + base64(pkcs8.data(), keySize, CRYPT_STRING_BASE64) +
                                   "-----END PRIVATE KEY-----\n";
        CertFreeCertificateContext(certificate);
        NCryptFreeObject(key);
        NCryptFreeObject(provider);

        FILE* c = fopen(certPath, "wb");
        FILE* k = fopen(keyPath, "wb");
        pkiExpect(c && k, "temp files");
        pkiExpect(fwrite(certificatePem.data(), 1, certificatePem.size(), c) == certificatePem.size() &&
                      fwrite(keyPem.data(), 1, keyPem.size(), k) == keyPem.size(),
                  "pem");
        fclose(c);
        fclose(k);
    }
#else
    static void write(const char* certPath, const char* keyPath, const char* commonName, const char* alternativeNames)
    {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> generator(EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr), EVP_PKEY_CTX_free);
        pkiExpect(generator && EVP_PKEY_keygen_init(generator.get()) == 1 && EVP_PKEY_CTX_set_rsa_keygen_bits(generator.get(), 2048) == 1, "keygen setup");
        EVP_PKEY* generated = nullptr;
        pkiExpect(EVP_PKEY_keygen(generator.get(), &generated) == 1, "keygen");
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(generated, EVP_PKEY_free);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        X509_set_version(cert.get(), 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60);
        X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
        X509_set_pubkey(cert.get(), pkey.get());
        // OpenSSL 4 gives the certificate's own name only as const: build a name and copy it in.
        std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)> name(X509_NAME_new(), X509_NAME_free);
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(commonName), -1, -1, 0);
        X509_set_subject_name(cert.get(), name.get());
        X509_set_issuer_name(cert.get(), name.get());
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> san(
            X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, const_cast<char*>(alternativeNames)), X509_EXTENSION_free);
        pkiExpect(san != nullptr, "san");
        X509_add_ext(cert.get(), san.get(), -1);
        pkiExpect(X509_sign(cert.get(), pkey.get(), EVP_sha256()) > 0, "sign");
        FILE* c = fopen(certPath, "w");
        FILE* k = fopen(keyPath, "w");
        pkiExpect(c && k, "temp files");
        pkiExpect(PEM_write_X509(c, cert.get()) == 1 && PEM_write_PrivateKey(k, pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1, "pem");
        fclose(c);
        fclose(k);
    }
#endif
    Pki()
    {
        close(mkstemp(certificate));
        close(mkstemp(key));
        close(mkstemp(otherCertificate));
        write(certificate, key, "localhost", "DNS:localhost,IP:127.0.0.1");
        close(mkstemp(otherKey));
        write(otherCertificate, otherKey, "elsewhere", "DNS:elsewhere.example,DNS:*.other.test");
    }
};

}  // namespace testsupport
