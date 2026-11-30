//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2026 Perimeter 81 Ltd.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

// Tests for ClientCreds in dynamic password mode.

#include "test_common.hpp"

#include <stdexcept>
#include <string>

#include <openvpn/client/clicreds.hpp>

using namespace openvpn;

namespace {

ClientCreds::Ptr make_creds(ClientCreds::DynamicPasswordProvider provider)
{
    ClientCreds::Ptr creds(new ClientCreds());
    creds->set_username("user");
    creds->set_dynamic_password_provider(std::move(provider));
    return creds;
}

} // namespace

TEST(DynamicPassword, DisabledByDefault)
{
    ClientCreds creds;
    EXPECT_FALSE(creds.dynamic_password_enabled());
    std::string out = "stale";
    EXPECT_FALSE(creds.fetch_dynamic_password(out));
    EXPECT_TRUE(out.empty());
}

TEST(DynamicPassword, FreshValueWithIncreasingAttempt)
{
    int calls = 0;
    auto creds = make_creds([&calls](int attempt, std::string &pw)
                            {
                                ++calls;
                                EXPECT_EQ(attempt, calls);
                                pw = "proof-" + std::to_string(attempt);
                                return true; });

    EXPECT_TRUE(creds->dynamic_password_enabled());
    EXPECT_EQ(creds->auth_info(), "DynamicPassword");

    std::string out;
    ASSERT_TRUE(creds->fetch_dynamic_password(out));
    EXPECT_EQ(out, "proof-1");
    ASSERT_TRUE(creds->fetch_dynamic_password(out));
    EXPECT_EQ(out, "proof-2");
    EXPECT_EQ(calls, 2);
    // never cached in the creds object
    EXPECT_FALSE(creds->password_defined());
}

TEST(DynamicPassword, ProviderReplacesStaticPassword)
{
    ClientCreds::Ptr creds(new ClientCreds());
    creds->set_password("static");
    creds->set_dynamic_password_provider([](int, std::string &pw)
                                         { pw = "fresh"; return true; });
    EXPECT_FALSE(creds->password_defined());
    std::string out;
    ASSERT_TRUE(creds->fetch_dynamic_password(out));
    EXPECT_EQ(out, "fresh");
}

TEST(DynamicPassword, ProviderReturnsFalse)
{
    auto creds = make_creds([](int, std::string &pw)
                            { pw = "ignored"; return false; });
    std::string out;
    EXPECT_FALSE(creds->fetch_dynamic_password(out));
    EXPECT_TRUE(out.empty());
}

TEST(DynamicPassword, ProviderReturnsEmpty)
{
    auto creds = make_creds([](int, std::string &pw)
                            { pw.clear(); return true; });
    std::string out;
    EXPECT_FALSE(creds->fetch_dynamic_password(out));
    EXPECT_TRUE(out.empty());
}

TEST(DynamicPassword, ProviderThrows)
{
    auto creds = make_creds([](int, std::string &pw) -> bool
                            { pw = "partial"; throw std::runtime_error("boom"); });
    std::string out;
    EXPECT_FALSE(creds->fetch_dynamic_password(out));
    EXPECT_TRUE(out.empty());
}

TEST(DynamicPassword, NoFallbackAfterFailure)
{
    int attempt_seen = 0;
    auto creds = make_creds([&attempt_seen](int attempt, std::string &pw)
                            {
                                attempt_seen = attempt;
                                if (attempt == 1)
                                {
                                    pw = "first";
                                    return true;
                                }
                                return false; });
    std::string out;
    ASSERT_TRUE(creds->fetch_dynamic_password(out));
    EXPECT_FALSE(creds->fetch_dynamic_password(out));
    EXPECT_TRUE(out.empty());
    EXPECT_EQ(attempt_seen, 2);
}

TEST(DynamicPassword, ServerAuthTokenIgnored)
{
    auto creds = make_creds([](int, std::string &pw)
                            { pw = "fresh"; return true; });
    creds->set_session_id("user", "server-token");
    EXPECT_FALSE(creds->session_id_defined());
    EXPECT_EQ(creds->auth_info(), "DynamicPassword");
}

TEST(DynamicPassword, PurgeKeepsUsername)
{
    auto creds = make_creds([](int, std::string &pw)
                            { pw = "fresh"; return true; });
    creds->purge_user_pass();
    EXPECT_EQ(creds->get_username(), "user");

    ClientCreds plain;
    plain.set_username("user");
    plain.purge_user_pass();
    EXPECT_FALSE(plain.username_defined());
}
