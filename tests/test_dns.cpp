// Copyright (c) 2026 Philipp Orlov
// SPDX-License-Identifier: Apache-2.0

// DNS messages for DNS over HTTPS (RFC 1035, RFC 8484): the query for the addresses of a name, and the addresses in a
// response, with compressed names, a CNAME before the address, and messages that are not valid.
#include <string>
#include <vector>

#include "http/dns.hpp"
#include "mini_test.hpp"

namespace {

std::string bytes(std::initializer_list<int> list)
{
    std::string s;
    for (int b : list)
        s.push_back(char(b));
    return s;
}

/// A response to the query for example.com of `type`: a CNAME to www.example.com, then the records in `answers`
/// (each: type, ttl, data), all with names that point back into the message.
std::string response(int type, const std::vector<std::tuple<int, std::uint32_t, std::string>>& answers, int rcode = 0)
{
    std::string m = bytes({0, 0, 0x81, 0x80 | rcode, 0, 1, 0, int(answers.size() + 1), 0, 0, 0, 0});
    m += bytes({7}) + "example" + bytes({3}) + "com" + bytes({0, 0, type, 0, 1});  // the question, at 12
    // CNAME: example.com -> www.example.com (www + a pointer to 12)
    m += bytes({0xC0, 12, 0, 5, 0, 1, 0, 0, 0x0E, 0x10, 0, 6, 3}) + "www" + bytes({0xC0, 12});
    const int www = 12 + 17 + 12;  // (the www label of the CNAME data)
    for (const auto& [t, ttl, data] : answers) {
        m += bytes({0xC0, www, 0, t, 0, 1, int(ttl >> 24), int((ttl >> 16) & 255), int((ttl >> 8) & 255), int(ttl & 255), 0, int(data.size())});
        m += data;
    }
    return m;
}

}  // namespace

TEST(queryForTheAddressesOfAName)
{
    CHECK_EQ(http::dnsQuery("example.com", 1),
             bytes({0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7}) + "example" + bytes({3}) + "com" + bytes({0, 0, 1, 0, 1}));
    CHECK_EQ(http::dnsQuery("Example.COM.", 28).size(), std::size_t(12 + 13 + 4));  // (the root dot; any case)
    CHECK(http::dnsQuery("", 1).empty());
    CHECK(http::dnsQuery("a..b", 1).empty());
    CHECK(http::dnsQuery(std::string(64, 'a') + ".com", 1).empty());  // (a label of 64)
    CHECK(http::dnsQuery(std::string(63, 'a') + ".com", 1).size() > 0);
    std::string longName;
    for (int i = 0; i < 64; ++i)
        longName += "abc.";
    CHECK(http::dnsQuery(longName, 1).empty());  // (more than 253)
}

TEST(addressesOfAResponse)
{
    std::uint32_t ttl = 0;
    auto a = http::dnsAddresses(response(1, {{1, 300, bytes({93, 184, 216, 34})}, {1, 60, bytes({10, 0, 0, 1})}}), 1, &ttl);
    CHECK_EQ(a.size(), std::size_t(2));
    if (a.size() == 2) {
        CHECK_EQ(a[0], "93.184.216.34");
        CHECK_EQ(a[1], "10.0.0.1");
    }
    CHECK_EQ(ttl, 60u);  // (the least, the CNAME's 3600 not counted)
    auto six = http::dnsAddresses(response(28, {{28, 30, bytes({0x26, 0x06, 0x28, 0, 2, 0x20, 0, 1, 2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46})}}), 28, &ttl);
    CHECK_EQ(six.size(), std::size_t(1));
    if (!six.empty())
        CHECK_EQ(six[0], "2606:2800:220:1:248:1893:25c8:1946");
    // Records of the other type, and an A record of a wrong length, give nothing.
    CHECK(http::dnsAddresses(response(1, {{28, 30, std::string(16, '\x01')}}), 1).empty());
    CHECK(http::dnsAddresses(response(1, {{1, 30, bytes({1, 2, 3})}}), 1).empty());
    // An error (NXDOMAIN), a cut message, a pointer to itself, nothing at all.
    CHECK(http::dnsAddresses(response(1, {{1, 300, bytes({1, 2, 3, 4})}}, 3), 1).empty());
    const std::string full = response(1, {{1, 300, bytes({1, 2, 3, 4})}});
    for (std::size_t n = 0; n < full.size(); ++n)
        CHECK(http::dnsAddresses(full.substr(0, n), 1).empty());
    std::string loop = bytes({0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4});
    CHECK_EQ(http::dnsAddresses(loop, 1).size(), std::size_t(1));  // (the name is skipped, not followed: no loop)
    CHECK(http::dnsAddresses("", 1).empty());
    // A response that is not one (the QR bit is 0).
    std::string query = full;
    query[2] = 0x01;
    CHECK(http::dnsAddresses(query, 1).empty());
}

int main() { return tst::runAll("dns"); }
