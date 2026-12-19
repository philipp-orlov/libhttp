// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// DNS messages (RFC 1035) for DNS over HTTPS (RFC 8484): the query for the addresses of a name, and the addresses in
// the response. The transport is the caller's: a GET with ?dns=<base64url of the query> and the Accept header
// application/dns-message, or a POST of the query.
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace http {

constexpr int kDnsTypeA = 1;
constexpr int kDnsTypeAAAA = 28;

/// A query for the records of `type` (kDnsTypeA, kDnsTypeAAAA) of `host`: id 0 (as RFC 8484 asks, for caches),
/// recursion desired. Empty when `host` is no valid name (an empty label, a label over 63 bytes, a name over 253).
std::string dnsQuery(std::string_view host, int type);

/// The addresses (numeric text: "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946") of the answer records of
/// `type` in a response, in their order; `ttl` (when not null) gets the least TTL of them, in seconds. Empty when
/// the message is no response, reports an error, has no such record, or is not valid. It never reads past the end.
std::vector<std::string> dnsAddresses(std::string_view response, int type, std::uint32_t* ttl = nullptr);

}  // namespace http
