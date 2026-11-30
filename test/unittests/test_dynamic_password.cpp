//    OpenVPN -- An application to securely tunnel IP networks
//               over a single port, with support for SSL/TLS-based
//               session authentication and key exchange,
//               packet encryption, packet authentication, and
//               packet compression.
//
//    Copyright (C) 2026 Check Point Software Technologies Ltd.
//
//    SPDX-License-Identifier: MPL-2.0 OR AGPL-3.0-only WITH openvpn3-openssl-exception
//

#include "test_common.hpp"

#include <stdexcept>
#include <string>

/* if initproces.hpp is not included, mingw/windows compilation fails with
 * weird stack struct creation related errors in OpenSSL */
#include <openvpn/init/initprocess.hpp>
#include <openvpn/time/asiotimer.hpp>

#include <client/ovpncli.hpp>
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

std::string fetch_failure(ClientCreds &creds, std::string &reason)
{
    testLog->startCollecting();
    std::string out = "stale";
    EXPECT_FALSE(creds.fetch_dynamic_password(out, reason));
    EXPECT_TRUE(out.empty());
    return testLog->stopCollecting();
}

class DynamicPasswordClient : public ClientAPI::OpenVPNClient
{
  public:
    bool dynamic_password_enabled() override
    {
        return true;
    }
    void get_dynamic_password(ClientAPI::DynamicPasswordRequest &req) override
    {
        req.set_password("fresh");
    }
    bool pause_on_connection_timeout() override
    {
        return false;
    }
    void event(const ClientAPI::Event &) override
    {
    }
    void acc_event(const ClientAPI::AppCustomControlMessageEvent &) override
    {
    }
    void log(const ClientAPI::LogInfo &) override
    {
    }
    void external_pki_cert_request(ClientAPI::ExternalPKICertRequest &) override
    {
    }
    void external_pki_sign_request(ClientAPI::ExternalPKISignRequest &) override
    {
    }
};

const std::string base_profile = "client\n"
                                 "dev tun\n"
                                 "proto udp\n"
                                 "remote vpn.example.invalid 1194\n"
                                 "<ca>\n"
                                 "-----BEGIN CERTIFICATE-----\n"
                                 "MIIBETCBuAIJAImY2B4ODlQuMAoGCCqGSM49BAMCMBExDzANBgNVBAMMBnNlcnZl\n"
                                 "cjAeFw0yMjA4MzAxNTA3NDJaFw0zMjA4MjcxNTA3NDJaMBExDzANBgNVBAMMBnNl\n"
                                 "cnZlcjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDwU0GWKxTxYXP/L448OlaQr\n"
                                 "fhF2p83eg/55LJB7Aiq7xckQImGa3w2heo01hFQXQ/4mK3wsLZr7ZZl7IDC4hhMw\n"
                                 "CgYIKoZIzj0EAwIDSAAwRQIhAKDmwivsD4qjRtbaXmUNc3src6oFOCus32ZRZw0p\n"
                                 "Oz9zAiBZ47YdsJ985ID5COg1+nCKk+0d7jWjICbPcODHyzH4fg==\n"
                                 "-----END CERTIFICATE-----\n"
                                 "</ca>\n";

// connect() is expected to fail before any network activity
ClientAPI::Status connect_with(const std::string &profile_extra, const ClientAPI::ProvideCreds *creds = nullptr)
{
    DynamicPasswordClient client;
    ClientAPI::Config config;
    config.content = base_profile + profile_extra;
    config.disableClientCert = true;
    config.dco = false;
    config.connTimeout = 5; // bounds the test if the check does not stop connect()

    ClientAPI::Status status;
    const ClientAPI::EvalConfig eval = client.eval_config(config);
    if (eval.error)
    {
        status.error = true;
        status.message = "eval_config: " + eval.message;
        return status;
    }
    if (creds)
    {
        status = client.provide_creds(*creds);
        if (status.error)
            return status;
    }
    return client.connect();
}

} // namespace

TEST(DynamicPassword, DisabledByDefault)
{
    ClientCreds creds;
    EXPECT_FALSE(creds.dynamic_password_enabled());
    std::string out = "stale";
    std::string reason;
    EXPECT_FALSE(creds.fetch_dynamic_password(out, reason));
    EXPECT_TRUE(out.empty());
    EXPECT_EQ(reason, "no provider");
}

TEST(DynamicPassword, FreshValueWithIncreasingAttempt)
{
    int calls = 0;
    auto creds = make_creds([&calls](int attempt, std::string &pw, std::string &)
                            {
                                ++calls;
                                EXPECT_EQ(attempt, calls);
                                pw = "proof-" + std::to_string(attempt);
                                return true; });

    EXPECT_TRUE(creds->dynamic_password_enabled());
    EXPECT_EQ(creds->auth_info(), "DynamicPassword");

    std::string out;
    std::string reason;
    ASSERT_TRUE(creds->fetch_dynamic_password(out, reason));
    EXPECT_EQ(out, "proof-1");
    ASSERT_TRUE(creds->fetch_dynamic_password(out, reason));
    EXPECT_EQ(out, "proof-2");
    EXPECT_TRUE(reason.empty());
    EXPECT_EQ(calls, 2);
    // never cached in the creds object
    EXPECT_FALSE(creds->password_defined());
}

TEST(DynamicPassword, ProviderReplacesStaticPassword)
{
    ClientCreds::Ptr creds(new ClientCreds());
    creds->set_password("static");
    creds->set_dynamic_password_provider([](int, std::string &pw, std::string &)
                                         { pw = "fresh"; return true; });
    EXPECT_FALSE(creds->password_defined());
    std::string out;
    std::string reason;
    ASSERT_TRUE(creds->fetch_dynamic_password(out, reason));
    EXPECT_EQ(out, "fresh");
}

TEST(DynamicPassword, ProviderReturnsFalse)
{
    auto creds = make_creds([](int, std::string &pw, std::string &error)
                            { pw = "ignored"; error = "token expired"; return false; });
    std::string reason;
    const std::string log = fetch_failure(*creds, reason);
    EXPECT_EQ(reason, "token expired");
    EXPECT_NE(log.find("Dynamic password #1 unavailable: token expired"), std::string::npos) << log;
    EXPECT_EQ(log.find("ignored"), std::string::npos) << log;

    auto silent = make_creds([](int, std::string &, std::string &)
                             { return false; });
    fetch_failure(*silent, reason);
    EXPECT_EQ(reason, "provider returned an error");
}

TEST(DynamicPassword, ProviderReturnsEmpty)
{
    auto creds = make_creds([](int, std::string &pw, std::string &)
                            { pw.clear(); return true; });
    std::string reason;
    fetch_failure(*creds, reason);
    EXPECT_EQ(reason, "provider returned an empty password");
}

TEST(DynamicPassword, ProviderThrows)
{
    auto creds = make_creds([](int, std::string &pw, std::string &) -> bool
                            { pw = "partial"; throw std::runtime_error("boom"); });
    std::string reason;
    const std::string log = fetch_failure(*creds, reason);
    EXPECT_EQ(reason, "provider threw: boom");
    EXPECT_EQ(log.find("partial"), std::string::npos) << log;

    auto unknown = make_creds([](int, std::string &, std::string &) -> bool
                              { throw 42; });
    fetch_failure(*unknown, reason);
    EXPECT_EQ(reason, "provider threw an unknown exception");
}

TEST(DynamicPassword, NoFallbackAfterFailure)
{
    int attempt_seen = 0;
    auto creds = make_creds([&attempt_seen](int attempt, std::string &pw, std::string &)
                            {
                                attempt_seen = attempt;
                                if (attempt == 1)
                                {
                                    pw = "first";
                                    return true;
                                }
                                return false; });
    std::string out;
    std::string reason;
    ASSERT_TRUE(creds->fetch_dynamic_password(out, reason));
    fetch_failure(*creds, reason);
    EXPECT_EQ(attempt_seen, 2);
}

TEST(DynamicPassword, ServerAuthTokenIgnored)
{
    auto creds = make_creds([](int, std::string &pw, std::string &)
                            { pw = "fresh"; return true; });
    creds->set_session_id("user", "server-token");
    EXPECT_FALSE(creds->session_id_defined());
    EXPECT_EQ(creds->auth_info(), "DynamicPassword");
}

TEST(DynamicPassword, PurgeKeepsUsername)
{
    auto creds = make_creds([](int, std::string &pw, std::string &)
                            { pw = "fresh"; return true; });
    creds->purge_user_pass();
    EXPECT_EQ(creds->get_username(), "user");

    ClientCreds plain;
    plain.set_username("user");
    plain.purge_user_pass();
    EXPECT_FALSE(plain.username_defined());
}

TEST(DynamicPassword, ConnectRejectsEmbeddedPassword)
{
    const ClientAPI::Status status = connect_with("<auth-user-pass>\nuser\nsecret\n</auth-user-pass>\n");
    EXPECT_TRUE(status.error);
    EXPECT_EQ(status.message, "Dynamic password requires auth-user-pass in the profile, without an embedded password");
}

TEST(DynamicPassword, ConnectRejectsMissingAuthUserPass)
{
    const ClientAPI::Status status = connect_with("");
    EXPECT_TRUE(status.error);
    EXPECT_EQ(status.message, "Dynamic password requires auth-user-pass in the profile, without an embedded password");
}

TEST(DynamicPassword, ConnectRejectsStaticChallenge)
{
    const ClientAPI::Status status = connect_with("auth-user-pass\nstatic-challenge \"Enter PIN\" 1\n");
    EXPECT_TRUE(status.error);
    EXPECT_EQ(status.message, "Dynamic password is not supported with static or dynamic challenge/response");
}

TEST(DynamicPassword, ConnectRejectsChallengeResponse)
{
    ClientAPI::ProvideCreds creds;
    creds.username = "user";
    creds.response = "123456";
    const ClientAPI::Status status = connect_with("auth-user-pass\n", &creds);
    EXPECT_TRUE(status.error);
    EXPECT_EQ(status.message, "Dynamic password is not supported with static or dynamic challenge/response");
}