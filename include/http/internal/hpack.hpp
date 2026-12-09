// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// HPACK (RFC 7541): the header compression of HTTP/2. Self-contained: the static table, the Huffman code, and a
// dynamic table in storage leased once, so a warm decoder or encoder allocates nothing per header block.
//
// The decoder writes every name and value of a block into one string the caller keeps (HttpRequest::head, say) and
// records where each one is: views into that string stay valid for as long as the string does.
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace http::hpack {

/// The table size both ends start with (SETTINGS_HEADER_TABLE_SIZE).
constexpr size_t kDefaultTableSize = 4096;

/// Appends the Huffman code of `text` to `out`.
void huffmanEncode(std::string_view text, std::string& out);
/// The length of the Huffman code of `text`, in bytes.
size_t huffmanLength(std::string_view text);
/// Appends the decoded `code` to `out`. False for a code that is not valid: the EOS symbol, padding of more than
/// 7 bits, or padding that is not the start of EOS.
bool huffmanDecode(const uint8_t* code, size_t length, std::string& out);

/// The dynamic table: a ring of bytes and a ring of entries, both leased once, for the largest size the table may
/// ever have. Index 0 is the newest entry.
class DynamicTable
{
public:
    explicit DynamicTable(size_t capacity = kDefaultTableSize);

    /// The size the table may use (RFC 7541 §4.2), at most the capacity; evicts entries that no longer fit.
    void setMaxSize(size_t size);
    size_t maxSize() const { return maxSize_; }
    size_t capacity() const { return capacity_; }
    /// The size of the entries (RFC 7541 §4.1: name, value and 32 for each).
    size_t size() const { return size_; }
    size_t count() const { return count_; }

    /// Empties the table and gives it its whole capacity again, keeping the storage.
    void clear();
    /// Adds an entry, evicting old ones. An entry larger than the table empties it (RFC 7541 §4.4).
    void add(std::string_view name, std::string_view value);
    void appendName(size_t index, std::string& out) const;
    void appendValue(size_t index, std::string& out) const;
    bool nameEquals(size_t index, std::string_view name) const;
    bool valueEquals(size_t index, std::string_view value) const;

private:
    struct Entry
    {
        uint32_t start;  ///< offset of the name in the byte ring; the value follows
        uint32_t nameLength;
        uint32_t valueLength;
    };
    const Entry& entry(size_t index) const;
    void evictOldest();
    void copyOut(size_t start, size_t length, std::string& out) const;
    bool equals(size_t start, std::string_view text) const;

    size_t capacity_;
    size_t maxSize_;
    size_t size_ = 0;
    std::unique_ptr<char[]> bytes_;
    size_t byteStart_ = 0;  ///< where the oldest entry's name starts
    size_t byteUsed_ = 0;
    std::unique_ptr<Entry[]> entries_;
    size_t entrySlots_;
    size_t firstEntry_ = 0;  ///< the oldest entry
    size_t count_ = 0;
};

/// Where one header of a decoded block is, in the caller's string.
struct Field
{
    uint32_t nameOffset;
    uint32_t nameLength;
    uint32_t valueOffset;
    uint32_t valueLength;
};

class Decoder
{
public:
    enum class Result
    {
        Ok,
        /// The block is malformed: a connection error of type COMPRESSION_ERROR (RFC 9113 §4.3).
        Error,
        /// The block was decoded, and the table is in step, but its headers are larger than the limit: `fields`
        /// holds the ones that fit.
        TooLarge
    };

    /// `maxTableSize` is our SETTINGS_HEADER_TABLE_SIZE: the most the peer's encoder may use.
    explicit Decoder(size_t maxTableSize = kDefaultTableSize);
    /// Back to the state of a new connection, keeping the table's storage.
    void reset() { table_.clear(); }

    /// Decodes one whole header block (HEADERS and its CONTINUATIONs). The names and values are appended to `out`,
    /// and `fields` is replaced with where they are. `maxListSize` bounds the header list as RFC 9113 counts it
    /// (name, value and 32 for each).
    Result decode(const uint8_t* data, size_t length, std::string& out, std::vector<Field>& fields,
                  size_t maxListSize);

private:
    DynamicTable table_;
    size_t settingsTableSize_;
};

class Encoder
{
public:
    explicit Encoder(size_t capacity = kDefaultTableSize);
    /// Back to the state of a new connection, keeping the table's storage.
    void reset()
    {
        table_.clear();
        pendingMinSize_ = SIZE_MAX;
    }

    /// The peer's SETTINGS_HEADER_TABLE_SIZE. The table never grows past the capacity given at construction; the
    /// next block starts with the size update the peer must see (RFC 7541 §4.2).
    void setPeerTableSize(size_t size);

    /// Starts a header block: writes a pending table size update.
    void begin(std::string& out);
    /// ":status".
    void status(std::string& out, int code);
    /// A header. The name is written in lower case. Values that change from one message to the next, and
    /// credentials, are not entered into the table; `sensitive` marks a field never to be indexed by anyone.
    void header(std::string& out, std::string_view name, std::string_view value, bool sensitive = false);

    size_t tableSize() const { return table_.size(); }

private:
    DynamicTable table_;
    size_t pendingMinSize_ = SIZE_MAX;  ///< the smallest size set since the last block, SIZE_MAX if none
    std::string lowered_;
};

/// Integer representation (RFC 7541 §5.1) with an `prefixBits`-bit prefix; `first` carries the bits above it.
void encodeInteger(std::string& out, uint8_t first, int prefixBits, uint64_t value);

}  // namespace http::hpack
