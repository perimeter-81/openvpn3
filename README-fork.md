# Check Point fork of OpenVPN 3

This repository is a fork of [OpenVPN 3](https://github.com/OpenVPN/openvpn3).
It contains the upstream source plus a small set of changes that Check Point
needs in its client. Everything else is unchanged upstream code.

The license is the same as upstream (see [LICENSE.md](LICENSE.md)). The modified
files are listed below, so the source of everything we ship stays public.

## Branches

| Branch                             | Contents                                                        |
|------------------------------------|-----------------------------------------------------------------|
| `master`, `released`, `hotfix/*`   | Unmodified upstream branches (see [VersionNumbering.md](VersionNumbering.md)) |
| `chkp/<version>`                   | Upstream tag `release/<version>` plus the changes listed below  |
| `feature/<name>`, `fix/<name>`     | Work in progress, merged into a `chkp/<version>` branch by pull request |

`chkp/3.11.9` is based on upstream tag `release/3.11.9`.

## Tags

Builds are tagged `chkp/<version>-r<N>` on the `chkp/<version>` branch, for
example `chkp/3.11.8-r1`. `N` starts at 1 and increases with every tagged
change on that branch. The `release/*` tags are upstream's.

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

    // call req.set_error(text) instead to stop the session
    void get_dynamic_password(openvpn::ClientAPI::DynamicPasswordRequest &req) override
    {
        req.set_password(make_one_time_password());
    }
};
```

When enabled:

- the password is requested on every authentication: initial connection,
  reconnects and TLS renegotiations;
- the password is never cached, and server-pushed auth-tokens are ignored;
- the username is kept when credentials are purged;
- if the callback calls `set_error()`, leaves the password empty or throws, the
  session stops with a fatal `NEED_CREDS` error ("dynamic password unavailable:
  <reason>"), and the reason is logged (the password never is);
- `connect()` fails unless the profile has `auth-user-pass` without an embedded
  password; other profiles never ask for a password;
- challenge/response is not supported: `connect()` fails if the profile has
  `static-challenge` or a challenge response was provided, and a server dynamic
  challenge (`CRV1`) ends the session with `AUTH_FAILED` instead of a
  `DYNAMIC_CHALLENGE` event.

Disabled by default; without it the behavior is unchanged.

Files: `client/ovpncli.hpp`, `client/ovpncli.cpp`, `client/ovpncli.i`, `openvpn/client/clicreds.hpp`,
`openvpn/client/cliopt.hpp`, `openvpn/client/cliproto.hpp`, `openvpn/client/cliconnect.hpp`,
`test/unittests/test_dynamic_password.cpp`, `test/unittests/test_proto.cpp`, `test/unittests/CMakeLists.txt`.

### 2. TUN_BUILDER_CAPTURE event on Windows

`ClientAPI::Config::generateTunBuilderCaptureEvent` now also works on Windows
with TAP-Windows6 and Wintun (upstream implements it only on Linux). After the
adapter is set up, or a persisted adapter is reused, an `INFO_JSON` event named
`TUN_BUILDER_CAPTURE` is sent with all network settings pushed by the server.
Off by default.

The event does not name the adapter. When the `CONNECTED` event arrives, call
`connection_info()` and read `vpnInterfaceIndex` (TAP-Windows6 and Wintun);
`-1` means the index is unknown.

Files: `client/ovpncli.hpp`, `client/ovpncli.cpp`, `openvpn/client/cliopt.hpp`,
`openvpn/tun/win/client/clientconfig.hpp`, `openvpn/tun/win/client/tuncli.hpp`,
`openvpn/tun/win/client/wintun.hpp`, `test/unittests/test_tun_win.cpp`,
`test/unittests/CMakeLists.txt`.

### 3. Build option `OPENVPN_WIN_SKIP_ADAPTER_CONFIG`

A compile-time option for applications that configure the Windows adapter
themselves. When the library is built with `-DOPENVPN_WIN_SKIP_ADAPTER_CONFIG`,
OpenVPN 3 does **not** set the adapter address, MTU, routes, DNS, NRPT, WFP,
WINS or proxy settings. Only the TAP-Windows6 driver itself is configured
(media status and topology), because the driver needs the VPN address to frame
packets.

The application is then responsible for everything OpenVPN 3 would normally do,
using the `TUN_BUILDER_CAPTURE` event for the settings and
`connection_info().vpnInterfaceIndex` for the adapter, including:

- the adapter address and MTU;
- the pushed routes, plus the bypass route to the VPN server when the default
  route goes through the tunnel;
- DNS settings and DNS leak protection.

In this mode the `TUN_BUILDER_CAPTURE` event is always sent, whatever the value
of `generateTunBuilderCaptureEvent`, and the library must be built with JSON
support (`HAVE_JSONCPP`); otherwise the build fails.

The option supports TAP-Windows6 and Wintun. With ovpn-dco-win `connect()`
fails (set `ClientAPI::Config::dco` to false). When the command agent
(`OPENVPN_COMMAND_AGENT`) configures the adapter, the agent must be built with
the option too. Without the define the behavior is unchanged.

Files: `client/ovpncli.hpp`, `client/ovpncli.cpp`, `openvpn/tun/win/client/clientconfig.hpp`,
`openvpn/tun/win/client/tunsetup.hpp`.

### 4. Key agreement in the TLS handshake log (upstream backport)

Upstream commit `4bc3dd2633`, cherry-picked from upstream `master` because no
release contains it yet. With OpenSSL 3.0 or newer, the handshake log line
names the negotiated group, for example
`TLS Handshake: ..., key-agreement: X25519MLKEM768`, so it shows whether a
post-quantum group was used. The line now starts with `TLS Handshake:` instead
of `SSL Handshake:`. Drop this commit once an upstream release includes it.

Files: `openvpn/openssl/compat.hpp`, `openvpn/openssl/ssl/sslctx.hpp`,
`openvpn/ssl/proto.hpp`.

## Tests

The fork tests are part of the upstream `coreUnitTests` target.
Build as described in [README.md](README.md), then run:

    coreUnitTests --gtest_filter=DynamicPassword.*:proto.client_auth_dynamic_password*:TunWin.*

The `TunWin` tests are built on Windows only. No build defines
`OPENVPN_WIN_SKIP_ADAPTER_CONFIG`, so after changing code under that define,
build the `ovpncli` test client once with it.

This fork has no CI of its own; build and test locally.

## Moving to a new upstream release

1. Create `chkp/<new-version>` from upstream tag `release/<new-version>`.
2. Cherry-pick the fork commits from the previous `chkp/*` branch and resolve
   any conflicts.
3. Build and run `coreUnitTests`.
4. Tag the result `chkp/<new-version>-r1`.

## Issues and contributions

This fork is not open to contributions. Report problems with OpenVPN 3 itself to
the [upstream project](https://github.com/OpenVPN/openvpn3).
