// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#include "http/dns.hpp"

#include <algorithm>
#include <cctype>

namespace http {

namespace {

std::uint16_t read16(std::string_view m, std::size_t at)
{
    return std::uint16_t((std::uint8_t(m[at]) << 8) | std::uint8_t(m[at + 1]));
}

/// The offset after the name at `at` (labels, or a pointer that ends it); 0 when it runs past the end.
std::size_t skipName(std::string_view m, std::size_t at)
{
    while (at < m.size()) {
        const std::uint8_t length = std::uint8_t(m[at]);
        if (length == 0)
            return at + 1;
        if ((length & 0xC0) == 0xC0)
            return at + 2 <= m.size() ? at + 2 : 0;
        if (length & 0xC0)
            return 0;  // (the reserved label types)
        at += 1 + length;
    }
    return 0;
}

std::string ipv4(std::string_view d)
{
    std::string s;
    for (std::size_t i = 0; i < 4; ++i)
        s += (i ? "." : "") + std::to_string(std::uint8_t(d[i]));
    return s;
}

/// RFC 5952: lower case, no leading zeros, the longest run of two or more zero groups as "::".
std::string ipv6(std::string_view d)
{
    std::uint16_t g[8];
    for (int i = 0; i < 8; ++i)
        g[i] = read16(d, std::size_t(i) * 2);
    int bestAt = -1, bestLength = 1;
    for (int i = 0; i < 8;) {
        int j = i;
        while (j < 8 && g[j] == 0)
            ++j;
        if (j - i > bestLength) {
            bestAt = i;
            bestLength = j - i;
        }
        i = j > i ? j : i + 1;
    }
    static const char* hex = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 8; ++i) {
        if (i == bestAt) {
            s += "::";
            i += bestLength - 1;
            continue;
        }
        if (!s.empty() && s.back() != ':')
            s += ':';
        std::string part;
        for (std::uint16_t v = g[i]; v; v = std::uint16_t(v >> 4))
            part.insert(part.begin(), hex[v & 15]);
        s += part.empty() ? "0" : part;
    }
    return s;
}

}  // namespace

std::string dnsQuery(std::string_view host, int type)
{
    if (!host.empty() && host.back() == '.')
        host.remove_suffix(1);
    if (host.empty() || host.size() > 253)
        return {};
    std::string m = {0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0};  // id 0, RD, one question
    for (std::size_t at = 0; at <= host.size();) {
        const std::size_t end = std::min(host.find('.', at), host.size());
        const std::size_t length = end - at;
        if (length == 0 || length > 63)
            return {};
        m.push_back(char(length));
        for (std::size_t i = at; i < end; ++i)
            m.push_back(char(std::tolower(static_cast<unsigned char>(host[i]))));
        at = end + 1;
    }
    m.push_back(0);
    m.push_back(char(type >> 8));
    m.push_back(char(type & 255));
    m.push_back(0);
    m.push_back(1);  // IN
    return m;
}

std::vector<std::string> dnsAddresses(std::string_view m, int type, std::uint32_t* ttl)
{
    std::vector<std::string> out;
    if (m.size() < 12 || !(std::uint8_t(m[2]) & 0x80) || (std::uint8_t(m[3]) & 0x0F) != 0)
        return out;
    const std::uint16_t questions = read16(m, 4), answers = read16(m, 6);
    std::size_t at = 12;
    for (std::uint16_t i = 0; i < questions; ++i) {
        at = skipName(m, at);
        if (!at || at + 4 > m.size())
            return {};
        at += 4;
    }
    std::uint32_t least = 0;
    for (std::uint16_t i = 0; i < answers; ++i) {
        at = skipName(m, at);
        if (!at || at + 10 > m.size())
            return {};
        const std::uint16_t t = read16(m, at), cls = read16(m, at + 2), length = read16(m, at + 8);
        const std::uint32_t recordTtl = (std::uint32_t(read16(m, at + 4)) << 16) | read16(m, at + 6);
        at += 10;
        if (at + length > m.size())
            return {};
        const std::string_view data = m.substr(at, length);
        at += length;
        if (cls != 1 || t != type)
            continue;
        if (type == kDnsTypeA && length == 4)
            out.push_back(ipv4(data));
        else if (type == kDnsTypeAAAA && length == 16)
            out.push_back(ipv6(data));
        else
            continue;
        least = out.size() == 1 ? recordTtl : std::min(least, recordTtl);
    }
    if (ttl && !out.empty())
        *ttl = least;
    return out;
}

}  // namespace http
