// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HPACK against the examples of RFC 7541 Appendix C, the Huffman code's own invariants, malformed blocks, and
// round trips through the encoder and decoder.

#include "http/internal/hpack.hpp"

#include <cstdio>
#include <random>
#include <string>
#include <utility>
#include <vector>

namespace {

int failures = 0;

void check(bool ok, const char* what)
{
    if (!ok) {
        std::printf("FAIL: %s\n", what);
        ++failures;
    }
}

std::string fromHex(const char* hex)
{
    std::string out;
    int high = -1;
    for (const char* p = hex; *p; ++p) {
        const char c = *p;
        int v = -1;
        if (c >= '0' && c <= '9')
            v = c - '0';
        else if (c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        if (v < 0)
            continue;
        if (high < 0) {
            high = v;
        } else {
            out.push_back(static_cast<char>(high << 4 | v));
            high = -1;
        }
    }
    return out;
}

using Headers = std::vector<std::pair<std::string, std::string>>;

bool decodeInto(http::hpack::Decoder& decoder, const std::string& block, Headers& headers)
{
    std::string storage;
    std::vector<http::hpack::Field> fields;
    if (decoder.decode(reinterpret_cast<const uint8_t*>(block.data()), block.size(), storage, fields, 1 << 20) !=
        http::hpack::Decoder::Result::Ok)
        return false;
    headers.clear();
    for (const auto& f : fields)
        headers.emplace_back(storage.substr(f.nameOffset, f.nameLength), storage.substr(f.valueOffset, f.valueLength));
    return true;
}

void checkSequence(const char* name, size_t tableSize, const std::vector<std::pair<const char*, Headers>>& steps)
{
    http::hpack::Decoder decoder(tableSize);
    for (const auto& step : steps) {
        Headers got;
        const bool ok = decodeInto(decoder, fromHex(step.first), got);
        check(ok && got == step.second, name);
    }
}

}  // namespace

int main()
{
    // C.3: requests without Huffman coding.
    checkSequence("C.3", 4096,
                  {{"828684410f7777772e6578616d706c652e636f6d",
                    {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}}},
                   {"828684be58086e6f2d6361636865",
                    {{":method", "GET"},
                     {":scheme", "http"},
                     {":path", "/"},
                     {":authority", "www.example.com"},
                     {"cache-control", "no-cache"}}},
                   {"828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565",
                    {{":method", "GET"},
                     {":scheme", "https"},
                     {":path", "/index.html"},
                     {":authority", "www.example.com"},
                     {"custom-key", "custom-value"}}}});
    // C.4: the same with Huffman coding.
    checkSequence("C.4", 4096,
                  {{"828684418cf1e3c2e5f23a6ba0ab90f4ff",
                    {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}}},
                   {"828684be5886a8eb10649cbf",
                    {{":method", "GET"},
                     {":scheme", "http"},
                     {":path", "/"},
                     {":authority", "www.example.com"},
                     {"cache-control", "no-cache"}}},
                   {"828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf",
                    {{":method", "GET"},
                     {":scheme", "https"},
                     {":path", "/index.html"},
                     {":authority", "www.example.com"},
                     {"custom-key", "custom-value"}}}});
    // C.6: responses with Huffman coding, a 256-byte table, and evictions.
    checkSequence(
        "C.6", 256,
        {{"488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
          {{":status", "302"},
           {"cache-control", "private"},
           {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
           {"location", "https://www.example.com"}}},
         {"4883640effc1c0bf",
          {{":status", "307"},
           {"cache-control", "private"},
           {"date", "Mon, 21 Oct 2013 20:13:21 GMT"},
           {"location", "https://www.example.com"}}},
         {"88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af2708"
          "7f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
          {{":status", "200"},
           {"cache-control", "private"},
           {"date", "Mon, 21 Oct 2013 20:13:22 GMT"},
           {"location", "https://www.example.com"},
           {"content-encoding", "gzip"},
           {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}}}});

    // Every byte value through the Huffman code and back.
    {
        std::string all;
        for (int c = 0; c < 256; ++c)
            all.push_back(static_cast<char>(c));
        for (size_t start = 0; start < all.size(); ++start) {
            const std::string text = all.substr(start) + all.substr(0, start % 7);
            std::string code;
            http::hpack::huffmanEncode(text, code);
            check(code.size() == http::hpack::huffmanLength(text), "huffman length");
            std::string back;
            check(http::hpack::huffmanDecode(reinterpret_cast<const uint8_t*>(code.data()), code.size(), back) &&
                      back == text,
                  "huffman round trip");
        }
    }
    // Padding: eight or more bits of it, or zeros, are an error; so is EOS itself.
    {
        std::string out;
        const uint8_t eightOnes[] = {0xff};
        check(!http::hpack::huffmanDecode(eightOnes, 1, out), "huffman: a whole byte of padding");
        const uint8_t zeroPadded[] = {0x00};  // '0' is 00000, then 000 of padding
        check(!http::hpack::huffmanDecode(zeroPadded, 1, out), "huffman: padding of zeros");
        const uint8_t eos[] = {0xff, 0xff, 0xff, 0xff};  // 30 ones (EOS) and 2 of padding
        check(!http::hpack::huffmanDecode(eos, 4, out), "huffman: EOS");
        const uint8_t okPadded[] = {0x07};  // '0' (00000) and 111
        out.clear();
        check(http::hpack::huffmanDecode(okPadded, 1, out) && out == "0", "huffman: padding of ones");
    }

    // Malformed blocks.
    {
        const std::vector<std::string> bad = {
            fromHex("80"),                  // index 0
            fromHex("be"),                  // index 62 with an empty dynamic table
            fromHex("3fe21f"),              // a size update above our setting (4096)
            fromHex("82" "20"),             // a size update after a field
            fromHex("410f7777"),            // a literal shorter than its length
            fromHex("ff8080808080808001"),  // an index past 2^32
            fromHex("418cff"),              // a Huffman literal that runs out
        };
        for (const auto& block : bad) {
            http::hpack::Decoder decoder;
            std::string storage;
            std::vector<http::hpack::Field> fields;
            check(decoder.decode(reinterpret_cast<const uint8_t*>(block.data()), block.size(), storage, fields,
                                 1 << 20) == http::hpack::Decoder::Result::Error,
                  "malformed block refused");
        }
    }
    // A list over the limit: decoded (the table keeps up) but reported.
    {
        http::hpack::Decoder decoder;
        const std::string block = fromHex("400a637573746f6d2d6b65790c637573746f6d2d76616c7565");
        std::string storage;
        std::vector<http::hpack::Field> fields;
        check(decoder.decode(reinterpret_cast<const uint8_t*>(block.data()), block.size(), storage, fields, 40) ==
                  http::hpack::Decoder::Result::TooLarge,
              "list size limit");
        const std::string again = fromHex("be");
        check(decoder.decode(reinterpret_cast<const uint8_t*>(again.data()), again.size(), storage, fields, 1 << 20) ==
                  http::hpack::Decoder::Result::Ok,
              "table kept in step past the limit");
    }

    // Encoder to decoder, many blocks through one pair of tables, with the size changing on the way.
    {
        std::mt19937 random(7);
        http::hpack::Encoder encoder;
        http::hpack::Decoder decoder;
        const char* names[] = {"content-type", "server", "X-Custom-Header", "set-cookie", "cache-control",
                               "content-length", "vary", "x-request-id"};
        for (int block = 0; block < 2000; ++block) {
            if (block % 300 == 299)
                encoder.setPeerTableSize(random() % 2 ? 256 : 4096);
            std::string wire;
            encoder.begin(wire);
            const int code = 100 + static_cast<int>(random() % 500);
            encoder.status(wire, code);
            Headers sent{{":status", std::to_string(code)}};
            const int count = static_cast<int>(random() % 8);
            for (int i = 0; i < count; ++i) {
                std::string name = names[random() % 8];
                std::string value(random() % 40, 'v');
                for (char& c : value)
                    c = static_cast<char>(' ' + random() % 95);
                if (random() % 2)
                    value = "text/html; charset=utf-8";
                encoder.header(wire, name, value);
                for (char& c : name)
                    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
                sent.emplace_back(name, value);
            }
            Headers got;
            check(decodeInto(decoder, wire, got) && got == sent, "encoder round trip");
        }
    }

    if (failures)
        return 1;
    std::puts("hpack: ok");
    return 0;
}
