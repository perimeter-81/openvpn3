# Perimeter 81 fork of OpenVPN 3

This repository is a fork of [OpenVPN 3](https://github.com/OpenVPN/openvpn3).
It contains the upstream source plus a small set of changes that Perimeter 81
needs in its client. Everything else is unchanged upstream code.

The license is the same as upstream (see [LICENSE.md](LICENSE.md)). The modified
files are listed below, so the source of everything we ship stays public.

## Branches

| Branch                             | Contents                                                        |
|------------------------------------|-----------------------------------------------------------------|
| `master`, `released`, `hotfix/*`   | Unmodified upstream branches (see [VersionNumbering.md](VersionNumbering.md)) |
| `p81/<version>`                    | Upstream tag `release/<version>` plus the changes listed below  |

`p81/3.11.8` is based on upstream tag `release/3.11.8`.

This fork creates no tags of its own. The `release/*` tags are upstream's.

## Changes

### 1. Dynamic password callback

Lets an application supply a fresh password for every authentication instead of
a static one.

```cpp
class MyClient : public openvpn::ClientAPI::OpenVPNClient
{
    bool dynamic_password_enabled() override
    {
        return true;
    }

    // attempt is 1-based; return false (or an empty password) to stop the session
    bool get_dynamic_password(int attempt, std::string &password) override
    {
        password = make_one_time_password();
        return true;
    }
};
```

When enabled:

- the password is requested on every authentication: initial connection,
  reconnects and TLS renegotiations;
- the password is never cached, and server-pushed auth-tokens are ignored;
- the username is kept when credentials are purged;
- if the callback returns false, returns an empty password or throws, the
  session stops with a fatal `NEED_CREDS` error ("dynamic password unavailable").

Disabled by default; without it the behavior is unchanged.

Files: `client/ovpncli.hpp`, `client/ovpncli.cpp`, `openvpn/client/clicreds.hpp`,
`openvpn/client/cliproto.hpp`, `test/unittests/test_dynamic_password.cpp`,
`test/unittests/CMakeLists.txt`.

### 2. TUN_BUILDER_CAPTURE event on Windows

`ClientAPI::Config::generateTunBuilderCaptureEvent` now also works on Windows
with TAP-Windows6 and Wintun (upstream implements it only on Linux). After the
adapter is set up, an `INFO_JSON` event named `TUN_BUILDER_CAPTURE` is sent with
all network settings pushed by the server. Off by default.

Files: `client/ovpncli.hpp`, `openvpn/client/cliopt.hpp`,
`openvpn/tun/win/client/clientconfig.hpp`, `openvpn/tun/win/client/tuncli.hpp`.

### 3. Build option `OPENVPN_WIN_SKIP_ADAPTER_CONFIG`

A compile-time option for applications that configure the Windows adapter
themselves. When the library is built with `-DOPENVPN_WIN_SKIP_ADAPTER_CONFIG`,
OpenVPN 3 does **not** set the adapter address, MTU, routes, DNS, NRPT, WFP,
WINS or proxy settings. Only the TAP-Windows6 driver itself is configured
(media status and topology), because the driver needs the VPN address to frame
packets.

The application is then responsible for everything OpenVPN 3 would normally do,
typically using the `TUN_BUILDER_CAPTURE` event, including:

- the adapter address and MTU;
- the pushed routes, plus the bypass route to the VPN server when the default
  route goes through the tunnel;
- DNS settings and DNS leak protection.

The option applies to TAP-Windows6 and Wintun only. It has no effect with
ovpn-dco-win, or when the command agent (`OPENVPN_COMMAND_AGENT`) configures the
adapter. Without the define the behavior is unchanged.

Files: `openvpn/tun/win/client/tunsetup.hpp`.

## Tests

The dynamic password tests are part of the upstream `coreUnitTests` target.
Build as described in [README.md](README.md), then run:

    coreUnitTests --gtest_filter=DynamicPassword.*

This fork has no CI of its own; build and test locally.

## Moving to a new upstream release

1. Create `p81/<new-version>` from upstream tag `release/<new-version>`.
2. Cherry-pick the fork commits from the previous `p81/*` branch and resolve
   any conflicts.
3. Build and run `coreUnitTests`.

## Issues and contributions

This fork is not open to contributions. Report problems with OpenVPN 3 itself to
the [upstream project](https://github.com/OpenVPN/openvpn3).
