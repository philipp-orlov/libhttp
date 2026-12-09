// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/internal/hpack.hpp"

#include <algorithm>
#include <cstring>

namespace http::hpack {

namespace {

// RFC 7541 Appendix B: the code and its length in bits, for each byte and EOS (256).
struct Code
{
    uint32_t bits;
    uint8_t length;
};
constexpr Code kCodes[257] = {
    {0x1ff8, 13},     {0x7fffd8, 23},   {0xfffffe2, 28},  {0xfffffe3, 28},  {0xfffffe4, 28},  {0xfffffe5, 28},
    {0xfffffe6, 28},  {0xfffffe7, 28},  {0xfffffe8, 28},  {0xffffea, 24},   {0x3ffffffc, 30}, {0xfffffe9, 28},
    {0xfffffea, 28},  {0x3ffffffd, 30}, {0xfffffeb, 28},  {0xfffffec, 28},  {0xfffffed, 28},  {0xfffffee, 28},
    {0xfffffef, 28},  {0xffffff0, 28},  {0xffffff1, 28},  {0xffffff2, 28},  {0x3ffffffe, 30}, {0xffffff3, 28},
    {0xffffff4, 28},  {0xffffff5, 28},  {0xffffff6, 28},  {0xffffff7, 28},  {0xffffff8, 28},  {0xffffff9, 28},
    {0xffffffa, 28},  {0xffffffb, 28},  {0x14, 6},        {0x3f8, 10},      {0x3f9, 10},      {0xffa, 12},
    {0x1ff9, 13},     {0x15, 6},        {0xf8, 8},        {0x7fa, 11},      {0x3fa, 10},      {0x3fb, 10},
    {0xf9, 8},        {0x7fb, 11},      {0xfa, 8},        {0x16, 6},        {0x17, 6},        {0x18, 6},
    {0x0, 5},         {0x1, 5},         {0x2, 5},         {0x19, 6},        {0x1a, 6},        {0x1b, 6},
    {0x1c, 6},        {0x1d, 6},        {0x1e, 6},        {0x1f, 6},        {0x5c, 7},        {0xfb, 8},
    {0x7ffc, 15},     {0x20, 6},        {0xffb, 12},      {0x3fc, 10},      {0x1ffa, 13},     {0x21, 6},
    {0x5d, 7},        {0x5e, 7},        {0x5f, 7},        {0x60, 7},        {0x61, 7},        {0x62, 7},
    {0x63, 7},        {0x64, 7},        {0x65, 7},        {0x66, 7},        {0x67, 7},        {0x68, 7},
    {0x69, 7},        {0x6a, 7},        {0x6b, 7},        {0x6c, 7},        {0x6d, 7},        {0x6e, 7},
    {0x6f, 7},        {0x70, 7},        {0x71, 7},        {0x72, 7},        {0xfc, 8},        {0x73, 7},
    {0xfd, 8},        {0x1ffb, 13},     {0x7fff0, 19},    {0x1ffc, 13},     {0x3ffc, 14},     {0x22, 6},
    {0x7ffd, 15},     {0x3, 5},         {0x23, 6},        {0x4, 5},         {0x24, 6},        {0x5, 5},
    {0x25, 6},        {0x26, 6},        {0x27, 6},        {0x6, 5},         {0x74, 7},        {0x75, 7},
    {0x28, 6},        {0x29, 6},        {0x2a, 6},        {0x7, 5},         {0x2b, 6},        {0x76, 7},
    {0x2c, 6},        {0x8, 5},         {0x9, 5},         {0x2d, 6},        {0x77, 7},        {0x78, 7},
    {0x79, 7},        {0x7a, 7},        {0x7b, 7},        {0x7ffe, 15},     {0x7fc, 11},      {0x3ffd, 14},
    {0x1ffd, 13},     {0xffffffc, 28},  {0xfffe6, 20},    {0x3fffd2, 22},   {0xfffe7, 20},    {0xfffe8, 20},
    {0x3fffd3, 22},   {0x3fffd4, 22},   {0x3fffd5, 22},   {0x7fffd9, 23},   {0x3fffd6, 22},   {0x7fffda, 23},
    {0x7fffdb, 23},   {0x7fffdc, 23},   {0x7fffdd, 23},   {0x7fffde, 23},   {0xffffeb, 24},   {0x7fffdf, 23},
    {0xffffec, 24},   {0xffffed, 24},   {0x3fffd7, 22},   {0x7fffe0, 23},   {0xffffee, 24},   {0x7fffe1, 23},
    {0x7fffe2, 23},   {0x7fffe3, 23},   {0x7fffe4, 23},   {0x1fffdc, 21},   {0x3fffd8, 22},   {0x7fffe5, 23},
    {0x3fffd9, 22},   {0x7fffe6, 23},   {0x7fffe7, 23},   {0xffffef, 24},   {0x3fffda, 22},   {0x1fffdd, 21},
    {0xfffe9, 20},    {0x3fffdb, 22},   {0x3fffdc, 22},   {0x7fffe8, 23},   {0x7fffe9, 23},   {0x1fffde, 21},
    {0x7fffea, 23},   {0x3fffdd, 22},   {0x3fffde, 22},   {0xfffff0, 24},   {0x1fffdf, 21},   {0x3fffdf, 22},
    {0x7fffeb, 23},   {0x7fffec, 23},   {0x1fffe0, 21},   {0x1fffe1, 21},   {0x3fffe0, 22},   {0x1fffe2, 21},
    {0x7fffed, 23},   {0x3fffe1, 22},   {0x7fffee, 23},   {0x7fffef, 23},   {0xfffea, 20},    {0x3fffe2, 22},
    {0x3fffe3, 22},   {0x3fffe4, 22},   {0x7ffff0, 23},   {0x3fffe5, 22},   {0x3fffe6, 22},   {0x7ffff1, 23},
    {0x3ffffe0, 26},  {0x3ffffe1, 26},  {0xfffeb, 20},    {0x7fff1, 19},    {0x3fffe7, 22},   {0x7ffff2, 23},
    {0x3fffe8, 22},   {0x1ffffec, 25},  {0x3ffffe2, 26},  {0x3ffffe3, 26},  {0x3ffffe4, 26},  {0x7ffffde, 27},
    {0x7ffffdf, 27},  {0x3ffffe5, 26},  {0xfffff1, 24},   {0x1ffffed, 25},  {0x7fff2, 19},    {0x1fffe3, 21},
    {0x3ffffe6, 26},  {0x7ffffe0, 27},  {0x7ffffe1, 27},  {0x3ffffe7, 26},  {0x7ffffe2, 27},  {0xfffff2, 24},
    {0x1fffe4, 21},   {0x1fffe5, 21},   {0x3ffffe8, 26},  {0x3ffffe9, 26},  {0xffffffd, 28},  {0x7ffffe3, 27},
    {0x7ffffe4, 27},  {0x7ffffe5, 27},  {0xfffec, 20},    {0xfffff3, 24},   {0xfffed, 20},    {0x1fffe6, 21},
    {0x3fffe9, 22},   {0x1fffe7, 21},   {0x1fffe8, 21},   {0x7ffff3, 23},   {0x3fffea, 22},   {0x3fffeb, 22},
    {0x1ffffee, 25},  {0x1ffffef, 25},  {0xfffff4, 24},   {0xfffff5, 24},   {0x3ffffea, 26},  {0x7ffff4, 23},
    {0x3ffffeb, 26},  {0x7ffffe6, 27},  {0x3ffffec, 26},  {0x3ffffed, 26},  {0x7ffffe7, 27},  {0x7ffffe8, 27},
    {0x7ffffe9, 27},  {0x7ffffea, 27},  {0x7ffffeb, 27},  {0xffffffe, 28},  {0x7ffffec, 27},  {0x7ffffed, 27},
    {0x7ffffee, 27},  {0x7ffffef, 27},  {0x7fffff0, 27},  {0x3ffffee, 26},  {0x3fffffff, 30},
};

// The decoder walks the code four bits at a time. A state is an inner node of the code tree (0 is the root); each
// (state, nibble) gives the state after it, the byte completed on the way (at most one: no code is shorter than
// five bits), and whether stopping there is allowed: the bits read since the last byte are fewer than eight and all
// ones (RFC 7541 §5.2).
enum : uint8_t
{
    kEmits = 1,
    kAccepts = 2,
    kFails = 4
};
struct Step
{
    uint8_t next;
    uint8_t symbol;
    uint8_t flags;
};
struct DecodeTable
{
    Step steps[256][16];

    DecodeTable()
    {
        // The tree: an inner node has two children, each an inner node (index) or a leaf (256 + symbol).
        int children[256][2];
        uint8_t depth[256] = {};
        bool allOnes[256] = {};
        for (auto& c : children)
            c[0] = c[1] = -1;
        int nodes = 1;
        allOnes[0] = true;
        for (int symbol = 0; symbol < 257; ++symbol) {
            const Code code = kCodes[symbol];
            int node = 0;
            for (int bit = code.length - 1; bit >= 0; --bit) {
                const int b = (code.bits >> bit) & 1;
                if (bit == 0) {
                    children[node][b] = 256 + symbol;
                    break;
                }
                if (children[node][b] < 0) {
                    depth[nodes] = static_cast<uint8_t>(depth[node] + 1);
                    allOnes[nodes] = allOnes[node] && b == 1;
                    children[node][b] = nodes++;
                }
                node = children[node][b];
            }
        }
        for (int state = 0; state < 256; ++state) {
            for (int nibble = 0; nibble < 16; ++nibble) {
                Step step{0, 0, 0};
                int node = state;
                for (int bit = 3; bit >= 0; --bit) {
                    const int child = children[node][(nibble >> bit) & 1];
                    if (child >= 256) {
                        if (child == 256 + 256) {
                            step.flags = kFails;
                            break;
                        }
                        step.flags |= kEmits;
                        step.symbol = static_cast<uint8_t>(child - 256);
                        node = 0;
                    } else {
                        node = child;
                    }
                }
                if (!(step.flags & kFails)) {
                    step.next = static_cast<uint8_t>(node);
                    if (node == 0 || (allOnes[node] && depth[node] <= 7))
                        step.flags |= kAccepts;
                }
                steps[state][nibble] = step;
            }
        }
    }
};

const DecodeTable& decodeTable()
{
    static const DecodeTable table;
    return table;
}

// RFC 7541 Appendix A.
struct StaticEntry
{
    std::string_view name;
    std::string_view value;
};
constexpr StaticEntry kStatic[61] = {
    {":authority", ""},
    {":method", "GET"},
    {":method", "POST"},
    {":path", "/"},
    {":path", "/index.html"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "200"},
    {":status", "204"},
    {":status", "206"},
    {":status", "304"},
    {":status", "400"},
    {":status", "404"},
    {":status", "500"},
    {"accept-charset", ""},
    {"accept-encoding", "gzip, deflate"},
    {"accept-language", ""},
    {"accept-ranges", ""},
    {"accept", ""},
    {"access-control-allow-origin", ""},
    {"age", ""},
    {"allow", ""},
    {"authorization", ""},
    {"cache-control", ""},
    {"content-disposition", ""},
    {"content-encoding", ""},
    {"content-language", ""},
    {"content-length", ""},
    {"content-location", ""},
    {"content-range", ""},
    {"content-type", ""},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"expect", ""},
    {"expires", ""},
    {"from", ""},
    {"host", ""},
    {"if-match", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"if-range", ""},
    {"if-unmodified-since", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"max-forwards", ""},
    {"proxy-authenticate", ""},
    {"proxy-authorization", ""},
    {"range", ""},
    {"referer", ""},
    {"refresh", ""},
    {"retry-after", ""},
    {"server", ""},
    {"set-cookie", ""},
    {"strict-transport-security", ""},
    {"transfer-encoding", ""},
    {"user-agent", ""},
    {"vary", ""},
    {"via", ""},
    {"www-authenticate", ""},
};
constexpr size_t kStaticCount = 61;

// Decodes an integer with an N-bit prefix (RFC 7541 §5.1). False when the input ends first or the value passes
// 2^32 - 1, which no length or index of ours can reach.
bool decodeInteger(const uint8_t*& at, const uint8_t* end, int prefixBits, uint64_t& value)
{
    if (at == end)
        return false;
    const uint8_t mask = static_cast<uint8_t>((1u << prefixBits) - 1);
    value = *at++ & mask;
    if (value < mask)
        return true;
    for (int shift = 0;; shift += 7) {
        if (at == end || shift > 28)
            return false;
        const uint8_t byte = *at++;
        value += uint64_t(byte & 0x7f) << shift;
        if (value > 0xffffffffu)
            return false;
        if (!(byte & 0x80))
            return true;
    }
}

bool decodeString(const uint8_t*& at, const uint8_t* end, std::string& out)
{
    if (at == end)
        return false;
    const bool huffman = (*at & 0x80) != 0;
    uint64_t length = 0;
    if (!decodeInteger(at, end, 7, length) || length > uint64_t(end - at))
        return false;
    const uint8_t* text = at;
    at += length;
    if (huffman)
        return huffmanDecode(text, static_cast<size_t>(length), out);
    out.append(reinterpret_cast<const char*>(text), static_cast<size_t>(length));
    return true;
}

void encodeString(std::string& out, std::string_view text)
{
    const size_t coded = huffmanLength(text);
    if (coded < text.size()) {
        encodeInteger(out, 0x80, 7, coded);
        huffmanEncode(text, out);
    } else {
        encodeInteger(out, 0, 7, text.size());
        out.append(text.data(), text.size());
    }
}

// Headers whose value changes from one response to the next: entering them into the table would only push out
// ones that repeat.
bool changesEveryTime(std::string_view name)
{
    return name == "content-length" || name == "date" || name == "etag" || name == "last-modified" ||
           name == "location" || name == "content-range" || name == "expires" || name == "age";
}

bool isCredential(std::string_view name)
{
    return name == "authorization" || name == "proxy-authorization" || name == "cookie" || name == "set-cookie";
}

}  // namespace

// --- Huffman ---

size_t huffmanLength(std::string_view text)
{
    uint64_t bits = 0;
    for (const char c : text)
        bits += kCodes[static_cast<uint8_t>(c)].length;
    return static_cast<size_t>((bits + 7) / 8);
}

void huffmanEncode(std::string_view text, std::string& out)
{
    uint64_t pending = 0;  // bits not yet written, right-aligned
    int count = 0;
    char chunk[64];
    size_t used = 0;
    for (const char c : text) {
        const Code code = kCodes[static_cast<uint8_t>(c)];
        pending = (pending << code.length) | code.bits;
        count += code.length;
        while (count >= 8) {
            count -= 8;
            chunk[used++] = static_cast<char>(pending >> count);
            if (used == sizeof chunk) {
                out.append(chunk, used);
                used = 0;
            }
        }
        pending &= (uint64_t(1) << count) - 1;
    }
    if (count > 0)  // padded with the start of EOS: ones
        chunk[used++] = static_cast<char>((pending << (8 - count)) | ((1u << (8 - count)) - 1));
    out.append(chunk, used);
}

bool huffmanDecode(const uint8_t* code, size_t length, std::string& out)
{
    const DecodeTable& table = decodeTable();
    uint8_t state = 0;
    uint8_t flags = kAccepts;
    char chunk[64];
    size_t used = 0;
    for (size_t i = 0; i < length; ++i) {
        const uint8_t byte = code[i];
        for (const int nibble : {byte >> 4, byte & 0x0f}) {
            const Step& step = table.steps[state][nibble];
            if (step.flags & kFails)
                return false;
            if (step.flags & kEmits) {
                chunk[used++] = static_cast<char>(step.symbol);
                if (used == sizeof chunk) {
                    out.append(chunk, used);
                    used = 0;
                }
            }
            state = step.next;
            flags = step.flags;
        }
    }
    out.append(chunk, used);
    return (flags & kAccepts) != 0;
}

// --- dynamic table ---

DynamicTable::DynamicTable(size_t capacity)
    : capacity_(capacity),
      maxSize_(capacity),
      bytes_(new char[capacity ? capacity : 1]),
      entries_(new Entry[capacity / 32 + 1]),
      entrySlots_(capacity / 32 + 1)
{}

const DynamicTable::Entry& DynamicTable::entry(size_t index) const
{
    return entries_[(firstEntry_ + count_ - 1 - index) % entrySlots_];
}

void DynamicTable::evictOldest()
{
    const Entry& oldest = entries_[firstEntry_];
    const size_t bytes = oldest.nameLength + oldest.valueLength;
    byteStart_ = (byteStart_ + bytes) % capacity_;
    byteUsed_ -= bytes;
    size_ -= bytes + 32;
    firstEntry_ = (firstEntry_ + 1) % entrySlots_;
    --count_;
}

void DynamicTable::clear()
{
    size_ = byteStart_ = byteUsed_ = firstEntry_ = count_ = 0;
    maxSize_ = capacity_;
}

void DynamicTable::setMaxSize(size_t size)
{
    maxSize_ = std::min(size, capacity_);
    while (size_ > maxSize_)
        evictOldest();
}

void DynamicTable::add(std::string_view name, std::string_view value)
{
    const size_t bytes = name.size() + value.size();
    while (count_ && size_ + bytes + 32 > maxSize_)
        evictOldest();
    if (bytes + 32 > maxSize_)
        return;  // larger than the table: it is left empty
    if (count_ == 0) {
        byteStart_ = 0;
        byteUsed_ = 0;
    }
    // The entries in the table hold fewer bytes than its size, which is at most the capacity: the ring never fills.
    const size_t start = (byteStart_ + byteUsed_) % capacity_;
    size_t at = start;
    for (const std::string_view part : {name, value}) {
        const size_t first = std::min(part.size(), capacity_ - at);
        std::memcpy(bytes_.get() + at, part.data(), first);
        std::memcpy(bytes_.get(), part.data() + first, part.size() - first);
        at = (at + part.size()) % capacity_;
    }
    byteUsed_ += bytes;
    size_ += bytes + 32;
    entries_[(firstEntry_ + count_) % entrySlots_] =
        Entry{static_cast<uint32_t>(start), static_cast<uint32_t>(name.size()), static_cast<uint32_t>(value.size())};
    ++count_;
}

void DynamicTable::copyOut(size_t start, size_t length, std::string& out) const
{
    const size_t first = std::min(length, capacity_ - start);
    out.append(bytes_.get() + start, first);
    out.append(bytes_.get(), length - first);
}

bool DynamicTable::equals(size_t start, std::string_view text) const
{
    const size_t first = std::min(text.size(), capacity_ - start);
    return std::memcmp(bytes_.get() + start, text.data(), first) == 0 &&
           std::memcmp(bytes_.get(), text.data() + first, text.size() - first) == 0;
}

void DynamicTable::appendName(size_t index, std::string& out) const
{
    const Entry& e = entry(index);
    copyOut(e.start, e.nameLength, out);
}

void DynamicTable::appendValue(size_t index, std::string& out) const
{
    const Entry& e = entry(index);
    copyOut((e.start + e.nameLength) % capacity_, e.valueLength, out);
}

bool DynamicTable::nameEquals(size_t index, std::string_view name) const
{
    const Entry& e = entry(index);
    return e.nameLength == name.size() && equals(e.start, name);
}

bool DynamicTable::valueEquals(size_t index, std::string_view value) const
{
    const Entry& e = entry(index);
    return e.valueLength == value.size() && equals((e.start + e.nameLength) % capacity_, value);
}

// --- decoder ---

Decoder::Decoder(size_t maxTableSize) : table_(maxTableSize), settingsTableSize_(maxTableSize) {}

Decoder::Result Decoder::decode(const uint8_t* data, size_t length, std::string& out, std::vector<Field>& fields,
                                size_t maxListSize)
{
    fields.clear();
    const uint8_t* at = data;
    const uint8_t* const end = data + length;
    size_t listSize = 0;
    bool tooLarge = false;
    bool sawField = false;
    while (at < end) {
        const uint8_t first = *at;
        if ((first & 0xe0) == 0x20) {
            // Dynamic table size update: only before the first field (RFC 7541 §4.2), and within our setting.
            uint64_t size = 0;
            if (sawField || !decodeInteger(at, end, 5, size) || size > settingsTableSize_)
                return Result::Error;
            table_.setMaxSize(static_cast<size_t>(size));
            continue;
        }
        sawField = true;
        const size_t fieldStart = out.size();
        Field field{};
        bool index = false;
        if (first & 0x80) {
            // Indexed field.
            uint64_t i = 0;
            if (!decodeInteger(at, end, 7, i) || i == 0 || i > kStaticCount + table_.count())
                return Result::Error;
            field.nameOffset = static_cast<uint32_t>(out.size());
            if (i <= kStaticCount) {
                out.append(kStatic[i - 1].name.data(), kStatic[i - 1].name.size());
                field.nameLength = static_cast<uint32_t>(out.size() - field.nameOffset);
                field.valueOffset = static_cast<uint32_t>(out.size());
                out.append(kStatic[i - 1].value.data(), kStatic[i - 1].value.size());
            } else {
                table_.appendName(i - kStaticCount - 1, out);
                field.nameLength = static_cast<uint32_t>(out.size() - field.nameOffset);
                field.valueOffset = static_cast<uint32_t>(out.size());
                table_.appendValue(i - kStaticCount - 1, out);
            }
        } else {
            // Literal: with incremental indexing (01), without (0000), never indexed (0001).
            index = (first & 0xc0) == 0x40;
            uint64_t i = 0;
            if (!decodeInteger(at, end, index ? 6 : 4, i) || i > kStaticCount + table_.count())
                return Result::Error;
            field.nameOffset = static_cast<uint32_t>(out.size());
            if (i == 0) {
                if (!decodeString(at, end, out))
                    return Result::Error;
            } else if (i <= kStaticCount) {
                out.append(kStatic[i - 1].name.data(), kStatic[i - 1].name.size());
            } else {
                table_.appendName(i - kStaticCount - 1, out);
            }
            field.nameLength = static_cast<uint32_t>(out.size() - field.nameOffset);
            field.valueOffset = static_cast<uint32_t>(out.size());
            if (!decodeString(at, end, out))
                return Result::Error;
        }
        field.valueLength = static_cast<uint32_t>(out.size() - field.valueOffset);
        if (index) {
            table_.add(std::string_view(out).substr(field.nameOffset, field.nameLength),
                       std::string_view(out).substr(field.valueOffset, field.valueLength));
        }
        listSize += field.nameLength + field.valueLength + 32;
        if (listSize > maxListSize || tooLarge) {
            // Decoded to keep the table in step, but not kept.
            tooLarge = true;
            out.resize(fieldStart);
            continue;
        }
        fields.push_back(field);
    }
    return tooLarge ? Result::TooLarge : Result::Ok;
}

// --- encoder ---

void encodeInteger(std::string& out, uint8_t first, int prefixBits, uint64_t value)
{
    const uint64_t mask = (uint64_t(1) << prefixBits) - 1;
    if (value < mask) {
        out.push_back(static_cast<char>(first | value));
        return;
    }
    out.push_back(static_cast<char>(first | mask));
    value -= mask;
    while (value >= 0x80) {
        out.push_back(static_cast<char>((value & 0x7f) | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<char>(value));
}

Encoder::Encoder(size_t capacity) : table_(capacity) {}

void Encoder::setPeerTableSize(size_t size)
{
    size = std::min(size, table_.capacity());
    pendingMinSize_ = std::min(pendingMinSize_, size);
    table_.setMaxSize(size);
}

void Encoder::begin(std::string& out)
{
    if (pendingMinSize_ == SIZE_MAX)
        return;
    // The smallest size first, if it was lowered and raised again since the last block, then the current one.
    if (pendingMinSize_ < table_.maxSize())
        encodeInteger(out, 0x20, 5, pendingMinSize_);
    encodeInteger(out, 0x20, 5, table_.maxSize());
    pendingMinSize_ = SIZE_MAX;
}

void Encoder::status(std::string& out, int code)
{
    switch (code) {
        case 200: out.push_back(static_cast<char>(0x80 | 8)); return;
        case 204: out.push_back(static_cast<char>(0x80 | 9)); return;
        case 206: out.push_back(static_cast<char>(0x80 | 10)); return;
        case 304: out.push_back(static_cast<char>(0x80 | 11)); return;
        case 400: out.push_back(static_cast<char>(0x80 | 12)); return;
        case 404: out.push_back(static_cast<char>(0x80 | 13)); return;
        case 500: out.push_back(static_cast<char>(0x80 | 14)); return;
        default: break;
    }
    char digits[3] = {static_cast<char>('0' + code / 100 % 10), static_cast<char>('0' + code / 10 % 10),
                      static_cast<char>('0' + code % 10)};
    // Literal without indexing, name ":status" (static 8), three raw digits.
    out.push_back(static_cast<char>(0x08));
    out.push_back(3);
    out.append(digits, 3);
}

void Encoder::header(std::string& out, std::string_view name, std::string_view value, bool sensitive)
{
    bool lower = true;
    for (const char c : name)
        lower = lower && !(c >= 'A' && c <= 'Z');
    if (!lower) {
        lowered_.assign(name.data(), name.size());
        for (char& c : lowered_)
            if (c >= 'A' && c <= 'Z')
                c = static_cast<char>(c | 0x20);
        name = lowered_;
    }
    sensitive = sensitive || isCredential(name);
    // The best match: the whole field in the dynamic table, else its name there or in the static table.
    size_t nameIndex = 0;
    for (size_t i = 0; i < kStaticCount && !nameIndex; ++i)
        if (kStatic[i].name == name) {
            if (!sensitive && !kStatic[i].value.empty() && kStatic[i].value == value) {
                encodeInteger(out, 0x80, 7, i + 1);
                return;
            }
            nameIndex = i + 1;
        }
    if (!sensitive) {
        for (size_t i = 0; i < table_.count(); ++i) {
            if (table_.nameEquals(i, name)) {
                if (table_.valueEquals(i, value)) {
                    encodeInteger(out, 0x80, 7, kStaticCount + 1 + i);
                    return;
                }
                if (!nameIndex)
                    nameIndex = kStaticCount + 1 + i;
            }
        }
    }
    const bool index = !sensitive && !changesEveryTime(name) && name.size() + value.size() + 32 <= table_.maxSize() / 2;
    if (sensitive)
        encodeInteger(out, 0x10, 4, nameIndex);
    else if (index)
        encodeInteger(out, 0x40, 6, nameIndex);
    else
        encodeInteger(out, 0x00, 4, nameIndex);
    if (!nameIndex)
        encodeString(out, name);
    encodeString(out, value);
    if (index)
        table_.add(name, value);
}

}  // namespace http::hpack
