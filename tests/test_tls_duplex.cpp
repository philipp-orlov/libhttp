// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// Both ends of a TLS connection send a large message at the same time, and each reads while it sends. A stream that does
// not read while its write waits stops here: neither socket takes more bytes. Then both close, and the loop ends at once.

#include "http/internal/tls_stream.hpp"
#include "http/io_loop.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace {

// A throwaway self-signed certificate for localhost and its key, for this test only.
const char* const kCertificate = R"PEM(-----BEGIN CERTIFICATE-----
MIIDJzCCAg+gAwIBAgIUdy+qWuqMlYvkugWeqHJDaZ/w2ywwDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTEyNzIyNDYwMFoYDzIxMjYx
MTAzMjI0NjAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQChvdYoITTsmN9oSnXgX5Dhi2uJkjGf4vXwjYTLYCHj
gIxHijTiRW4MsOlYm2zMjaAKNz4VXTSIVri+Ug0Gh9Mr4b6/fCRyl5bQ4mv4ZagM
4IY4vZAxEgIEo3RYLTWzgMft/Ozj+wzCogFvjSMaJqNozwwLXCzfauLnonXhxDdq
sbCVo+GhLMnaW/FEmCr5CydHvB4MN3JxVHsa+3PZ8lrAdoLx9CCaBp2OGTHB1I7f
NumAGbFvQt3+Sh6SI/eno+Pul6jWPBCAZUB9lybdTVrl2fXWATvsYFSwOnQ/vPFE
iasq6jlyknkC2PcU+g9v2nYE9+7+3j9EmdE14WmnJ+ybAgMBAAGjbzBtMB0GA1Ud
DgQWBBRbK/VYQAhu5jcMg4VRHnfEuDYkaTAfBgNVHSMEGDAWgBRbK/VYQAhu5jcM
g4VRHnfEuDYkaTAPBgNVHRMBAf8EBTADAQH/MBoGA1UdEQQTMBGCCWxvY2FsaG9z
dIcEfwAAATANBgkqhkiG9w0BAQsFAAOCAQEAMv871wW8EkuayxF5pWWWVbRuYA5u
X+Aj2Mffvw0RuqYvfIxS/4Vp9W87rAJNOKyP7P+o4XFvbnZn1Uf8KTDlFM6E52JE
ZaC7YcL/CRI2r5z/O6iDQplJsoq7u+AykFb+Rc8hIkddZ5XDCc2kcWQVNRMNtHbt
ZLY3Ckh+pojcjzn9LWLtsTBCEXSBk80WlSvhQ+Hmq3R/5dcYhZhGagtDCQmsUefZ
R8yR+n2YwMjSqIxfpDFHa55QdbRDmmHl54JoSPrz8zzL/PDzqtkGi0RSLkbrZVFU
BaFCY7umeYvAwn+o1ca4aOCUnCHF8YTCYeQrb9XDPxJ+ti6gNHk7maaozA==
-----END CERTIFICATE-----
)PEM";
const char* const kKey = R"PEM(-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQChvdYoITTsmN9o
SnXgX5Dhi2uJkjGf4vXwjYTLYCHjgIxHijTiRW4MsOlYm2zMjaAKNz4VXTSIVri+
Ug0Gh9Mr4b6/fCRyl5bQ4mv4ZagM4IY4vZAxEgIEo3RYLTWzgMft/Ozj+wzCogFv
jSMaJqNozwwLXCzfauLnonXhxDdqsbCVo+GhLMnaW/FEmCr5CydHvB4MN3JxVHsa
+3PZ8lrAdoLx9CCaBp2OGTHB1I7fNumAGbFvQt3+Sh6SI/eno+Pul6jWPBCAZUB9
lybdTVrl2fXWATvsYFSwOnQ/vPFEiasq6jlyknkC2PcU+g9v2nYE9+7+3j9EmdE1
4WmnJ+ybAgMBAAECggEACwmyCkYN3xGluW/PcJMFB6dknNxZv6AVCagWxmxWk7iL
mjw/1KtJUdtm6VGeEK2fnOLdPUcBlUZZ0D84PVhanHWI93do41seAz5YgPirCcnu
zwN8yiSA98ER6QyYzBm/SyoGHp7c5ZF5yJuYqCm34Ci1GTdeppacSpOHOPOTlpfS
/6dCxSsVRBo4pmA/w9XCdfb8XpPAiZL6xJ87cmE+5Y/NcMz0yBlxR8b4nFxZBem6
qEaNj2rPJcLwiqeHxu/Ofsgba42eq/XOvpEZLlTiv5fWw/OF3+HRs6U1DoJfFKIG
6aEQxcb/JGs2PY77YvZSacOaPY4KtFLFvqyskLY77QKBgQDMRR/HskX/hCdyT4gm
eq8tv+E/S9+ZFqpt/0paxQe4EcILV7uytoOd8BS3UTuCXOHr3wl/abxlHvt7rapy
Gp9XKHctJeK2AN7lypvS18s547Adhh0a2GbAu0tJcrr7ZGtJ+Yt/YXRBG1XfMk8Y
IOXdcRIF36/4Vz7kMFlGffZ4dQKBgQDKs5TRwmDTtpiBjlqBcNl7cxvnGsX4Po8h
IsoUJxuAYP32Jrf7Hzo59aKxQWgsdkTRGOFiMIwxO+oURuR54ERCrGRp9t1j6Mm2
ZxeeWZaO/mjJeHxHk5PU1r79QUrKoaLxHE60o2BGwzsp7cJoju+1kG8rMeG0mqzb
8Futg2muzwKBgGDo2m7vUO4sUFqXCMzYn4tg4QgagvYqHqkY2Lm/iC33nsuqz821
cTPY1rsxur3aOwSgR+0+yLZgwIaomZiQsM+0zvWIZ8pZF2aFfO/GmQ/ZyY/4NI6r
4/PD56/s0nC573yk+11vaqwIv/Cn+YZE9Ujdf+NxgBadraSsm24qDGiRAoGAX4Zz
+spU4VEq29tfUaMCCwh7PNVEOLIat63yd77aWgzbgjZK/ACCazAUZN6DHnj6A2Rr
St/AIa+vp7ClGb6TzKv7gmiBewUIknpRCiIELw08Cr5KK10kDOjLBwTPH2E/Lct+
V+iqhY6aAi93L9k0pGcVzNBsIrXGArxqKAJHOscCgYAq98uj3idIPdHvEvnks4ZZ
lq24V20IdvMeyXlACFvyV6jFgwah8zhYP4i9/W6Z5XpyhGFYxtlJEZ8ng56mBfUE
tunK6Uhdnq2NJ3bjEyqMYrAIsYZosyHFfXH/IqoUsah3x66oWLbX2vwiPAWgIbg7
sBC4Hi+HvcPBYETmNOUEbw==
-----END PRIVATE KEY-----
)PEM";

constexpr size_t kBytes = 8 * 1024 * 1024;  // far more than the two sockets' buffers hold

void expect(bool condition, const char* what)
{
    if (!condition) {
        std::fprintf(stderr, "FAILED: %s\n", what);
        std::_Exit(1);
    }
}

unsigned char byteAt(size_t offset, unsigned seed) { return static_cast<unsigned char>(offset * 31 + offset / 4096 + seed); }

struct End
{
    std::shared_ptr<http::internal::TlsStream> stream;
    std::vector<unsigned char> outgoing;
    std::array<unsigned char, 16384> incoming{};
    unsigned seed = 0, peerSeed = 0;
    size_t received = 0;
    bool sent = false;
    bool intact = true;
    std::function<void()> read;

    bool done() const { return sent && received == kBytes; }
};

}  // namespace

int main()
{
    int sockets[2];
    expect(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socket pair");
    auto owned = std::make_unique<http::IoLoop>();
    http::IoLoop& loop = *owned;
    End server, client;
    server.stream = std::make_shared<http::internal::TlsStream>(
        std::make_shared<http::TcpConnection>(loop, sockets[0]), http::internal::makeTlsContextFromPem(kCertificate, kKey, ""));
    client.stream = std::make_shared<http::internal::TlsStream>(
        std::make_shared<http::TcpConnection>(loop, sockets[1]), http::internal::makeClientTlsContext(false, ""), "localhost");
    server.seed = client.peerSeed = 1;
    client.seed = server.peerSeed = 2;

    const auto finish = [&] {
        if (server.done() && client.done())
            loop.stop();
    };
    for (End* end : {&server, &client}) {
        end->outgoing.resize(kBytes);
        for (size_t i = 0; i < kBytes; ++i)
            end->outgoing[i] = byteAt(i, end->seed);
        end->read = [end, finish] {
            end->stream->asyncRead(end->incoming.data(), end->incoming.size(), [end, finish](http::IoResult result) {
                expect(result.ok && result.bytes, "the connection stays up");
                for (size_t i = 0; i < result.bytes; ++i)
                    end->intact = end->intact && end->incoming[i] == byteAt(end->received + i, end->peerSeed);
                end->received += result.bytes;
                if (end->received < kBytes)
                    end->read();
                finish();
            });
        };
    }
    loop.post([&] {
        for (End* end : {&server, &client}) {
            end->read();
            end->stream->asyncWrite(end->outgoing.data(), end->outgoing.size(), [end, finish](http::IoResult result) {
                expect(result.ok && result.bytes == kBytes, "the whole message is written");
                end->sent = true;
                finish();
            });
        }
        loop.addTimer(std::chrono::seconds(20), [&] {
            std::fprintf(stderr, "server: sent=%d received=%zu; client: sent=%d received=%zu\n", server.sent, server.received,
                         client.sent, client.received);
            expect(false, "both directions finish (a deadlock otherwise)");
        });
    });
    loop.run();

    expect(server.done() && client.done(), "both directions finish");
    expect(server.intact && client.intact, "the bytes arrive as sent");

    // Streams that close as the loop ends: what they still send, and the timer that waits for it, keep nothing alive.
    const std::weak_ptr<http::internal::TlsStream> closing[] = {server.stream, client.stream};
    for (End* end : {&server, &client}) {
        end->stream->close();
        end->stream.reset();
    }
    owned.reset();
    expect(closing[0].expired() && closing[1].expired(),
           "a loop that ends lets go of the streams that are closing");
    std::puts("ok tls_duplex");
}
