// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstring>
#include <string>

#include "net/address.hpp"

namespace http::internal {

// The /64 network of an IPv6 address, as text. Any other text stays as it is, also an IPv4 address that a socket for
// both families shows as ::ffff:a.b.c.d: those would all be in one network.
inline std::string ipv6Network(std::string address)
{
    net::IpAddress ip;
    if (!net::IpAddress::parse(address, ip) || !ip.is6() || net::IpAddress::fromMapped(ip.bytes).is4())
        return address;
    std::memset(ip.bytes + 8, 0, 8);
    return ip.text();
}

}  // namespace http::internal
