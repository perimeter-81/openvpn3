# Check Point fork of OpenVPN 3

This repository is a fork of [OpenVPN 3](https://github.com/OpenVPN/openvpn3).
It contains the upstream source plus a small set of Windows-only changes that
Check Point needs in its client. Everything else is unchanged upstream code.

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
example `chkp/3.11.9-r1`. `N` starts at 1 and increases with every tagged
change on that branch. The `release/*` tags are upstream's.

## Changes

### 1. TUN_BUILDER_CAPTURE event on Windows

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

### 2. Build option `OPENVPN_WIN_SKIP_ADAPTER_CONFIG`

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

## Tests

The fork tests are part of the upstream `coreUnitTests` target.
Build as described in [README.md](README.md), then run:

    coreUnitTests --gtest_filter=TunWin.*

The `TunWin` tests are built on Windows only, like the changes. No build defines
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
