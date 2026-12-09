// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HPACK: arbitrary bytes as header blocks through one decoder (so the dynamic table carries over), arbitrary bytes
// as Huffman code, and the encoder's output read back by a decoder of its own.

#include "http/internal/hpack.hpp"

#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Blocks: a length byte, then that many bytes.
    {
        http::hpack::Decoder decoder;
        std::string storage;
        std::vector<http::hpack::Field> fields;
        size_t at = 0;
        while (at < size) {
            const size_t length = std::min<size_t>(data[at], size - at - 1);
            ++at;
            storage.clear();
            const auto result = decoder.decode(data + at, length, storage, fields, 4096);
            if (result != http::hpack::Decoder::Result::Error) {
                size_t listSize = 0;
                for (const auto& field : fields) {
                    if (size_t(field.nameOffset) + field.nameLength > storage.size() ||
                        size_t(field.valueOffset) + field.valueLength > storage.size())
                        std::abort();
                    listSize += field.nameLength + field.valueLength + 32;
                }
                if (listSize > 4096)
                    std::abort();
            }
            at += length;
        }
    }
    // Huffman: whatever decodes encodes back to the same length or less, and decodes again to the same text.
    {
        std::string text;
        if (http::hpack::huffmanDecode(data, size, text)) {
            std::string code;
            http::hpack::huffmanEncode(text, code);
            std::string again;
            if (code.size() > size || !http::hpack::huffmanDecode(reinterpret_cast<const uint8_t*>(code.data()),
                                                                  code.size(), again) ||
                again != text)
                std::abort();
        }
    }
    // The encoder: fields cut from the input, through a small table so that it evicts.
    {
        http::hpack::Encoder encoder(256);
        http::hpack::Decoder decoder(256);
        std::string wire;
        std::vector<std::pair<std::string, std::string>> sent;
        encoder.begin(wire);
        for (size_t at = 0; at + 2 <= size && sent.size() < 64;) {
            const size_t nameLength = std::min<size_t>(1 + data[at] % 16, size - at - 1);
            const size_t valueLength = std::min<size_t>(data[at + 1] % 48, size - at - 1 - nameLength + 1);
            std::string name(reinterpret_cast<const char*>(data) + at + 1, nameLength);
            for (char& c : name)
                c = static_cast<char>('a' + static_cast<unsigned char>(c) % 26);
            const size_t valueStart = std::min(size, at + 1 + nameLength);
            std::string value(reinterpret_cast<const char*>(data) + valueStart,
                              std::min(valueLength, size - valueStart));
            encoder.header(wire, name, value);
            sent.emplace_back(std::move(name), std::move(value));
            at = valueStart + value.size() + 1;
        }
        std::string storage;
        std::vector<http::hpack::Field> fields;
        if (decoder.decode(reinterpret_cast<const uint8_t*>(wire.data()), wire.size(), storage, fields, 1 << 20) !=
                http::hpack::Decoder::Result::Ok ||
            fields.size() != sent.size())
            std::abort();
        for (size_t i = 0; i < fields.size(); ++i)
            if (storage.compare(fields[i].nameOffset, fields[i].nameLength, sent[i].first) != 0 ||
                storage.compare(fields[i].valueOffset, fields[i].valueLength, sent[i].second) != 0)
                std::abort();
    }
    return 0;
}

std::vector<std::string> fuzzSeeds()
{
    return {
        std::string("\x11\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff\x05\x82\x86\x84\xbe\x58", 24),
        std::string("\x0f\x40\x0a" "custom-key\x0c" "custom-value", 27),
        std::string("\x03\x3f\xe1\x1f", 4),
    };
}
