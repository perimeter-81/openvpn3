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

#include <string>
#include <vector>

// before tuncli.hpp, so that ClientEvent::InfoJSON is defined
#include <openvpn/common/jsonlib.hpp>
#include <openvpn/tun/win/client/tuncli.hpp>

using namespace openvpn;

#if defined(HAVE_JSON)

namespace {

class EventParent : public TunClientParent
{
  public:
    void tun_recv(BufferAllocated &) override
    {
    }
    void tun_error(const openvpn::Error::Type, const std::string &) override
    {
    }
    void tun_pre_tun_config() override
    {
    }
    void tun_pre_route_config() override
    {
    }
    void tun_connected() override
    {
    }
    void tun_event(ClientEvent::Base::Ptr ev) override
    {
        events.push_back(std::move(ev));
    }

    std::vector<ClientEvent::Base::Ptr> events;
};

const OptionList pushed = OptionList::parse_from_csv_static("ifconfig 10.8.0.2 255.255.255.0,"
                                                            "topology subnet,"
                                                            "route-gateway 10.8.0.1,"
                                                            "route 10.9.0.0 255.255.0.0",
                                                            nullptr);

const ClientEvent::InfoJSON *capture_event(const EventParent &parent)
{
    if (parent.events.size() != 1)
        return nullptr;
    const auto *ev = dynamic_cast<const ClientEvent::InfoJSON *>(parent.events.front().get());
    if (!ev || ev->msg_type != "TUN_BUILDER_CAPTURE")
        return nullptr;
    return ev;
}

} // namespace

#ifndef OPENVPN_WIN_SKIP_ADAPTER_CONFIG
TEST(TunWin, CaptureEventDisabledByDefault)
{
    TunWin::ClientConfig::Ptr config = TunWin::ClientConfig::new_obj();
    EventParent parent;
    config->send_tun_builder_capture_event(parent, TunBuilderCapture());
    config->send_tun_builder_capture_event(parent, IP::Addr::from_string("192.0.2.1"), pushed);
    EXPECT_TRUE(parent.events.empty());
}
#else
TEST(TunWin, CaptureEventAlwaysSentWhenAdapterConfigSkipped)
{
    TunWin::ClientConfig::Ptr config = TunWin::ClientConfig::new_obj();
    EventParent parent;
    config->send_tun_builder_capture_event(parent, TunBuilderCapture());
    EXPECT_NE(capture_event(parent), nullptr);
}
#endif

TEST(TunWin, CaptureEventSent)
{
    TunWin::ClientConfig::Ptr config = TunWin::ClientConfig::new_obj();
    config->generate_tun_builder_capture_event = true;

    TunBuilderCapture po;
    po.tun_builder_add_address("10.8.0.2", 24, "10.8.0.1", false, false);
    EventParent parent;
    config->send_tun_builder_capture_event(parent, po);

    const ClientEvent::InfoJSON *ev = capture_event(parent);
    ASSERT_TRUE(ev);
    EXPECT_EQ(ev->jdata, po.to_json());
}

// a reused persisted adapter has no capture, the settings are rebuilt from the pushed options
TEST(TunWin, CaptureEventRebuiltFromPushedOptions)
{
    TunWin::ClientConfig::Ptr config = TunWin::ClientConfig::new_obj();
    config->generate_tun_builder_capture_event = true;
    EventParent parent;
    config->send_tun_builder_capture_event(parent, IP::Addr::from_string("192.0.2.1"), pushed);

    const ClientEvent::InfoJSON *ev = capture_event(parent);
    ASSERT_TRUE(ev);
    TunBuilderCapture::Ptr po = TunBuilderCapture::from_json(ev->jdata);
    const TunBuilderCapture::RouteAddress *local4 = po->vpn_ipv4();
    ASSERT_TRUE(local4);
    EXPECT_EQ(local4->address, "10.8.0.2");
    EXPECT_EQ(local4->prefix_length, 24);
    EXPECT_EQ(local4->gateway, "10.8.0.1");
    ASSERT_EQ(po->add_routes.size(), 1);
    EXPECT_EQ(po->add_routes[0].address, "10.9.0.0");
    EXPECT_EQ(po->add_routes[0].prefix_length, 16);
    EXPECT_EQ(po->remote_address.address, "192.0.2.1");
}

#endif
