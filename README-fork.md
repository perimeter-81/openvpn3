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
| `<type>/P81-<id>-<name>`           | Work in progress for Jira issue `P81-<id>`, merged into a `chkp/<version>` branch by pull request. `<type>` is `story`, `task` or `bugfix` |

`chkp/3.11.9` is based on upstream tag `release/3.11.9`.

## Tags

Builds are tagged `chkp/<version>-r<N>` on the `chkp/<version>` branch, for
example `chkp/3.11.8-r1`. `N` starts at 1 and increases with every tagged
change on that branch. The `release/*` tags are upstream's.

## Changes

Authentication uses stock OpenVPN 3. The dynamic password callback carried on
`chkp/3.11.8` was dropped in 3.11.9.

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

### 3. Key agreement in the TLS handshake log (upstream backport)

Upstream commit `4bc3dd2633`, cherry-picked from upstream `master` because no
release contains it yet. With OpenSSL 3.0 or newer, the handshake log line
names the negotiated group, for example
`TLS Handshake: ..., key-agreement: X25519MLKEM768`, so it shows whether a
post-quantum group was used. The line now starts with `TLS Handshake:` instead
of `SSL Handshake:`. Drop this commit once an upstream release includes it.

Files: `openvpn/openssl/compat.hpp`, `openvpn/openssl/ssl/sslctx.hpp`,
`openvpn/ssl/proto.hpp`.

### 4. `disableRenegotiation`: no TLS renegotiation

`ClientAPI::Config::disableRenegotiation` makes the client never renegotiate,
for servers that run a one-time challenge per connection and would challenge
again on every renegotiation. Off by default. When on:

- there is no renegotiation timer and no timed key expiry, whatever `reneg-sec`
  says (stock OpenVPN 3 treats `reneg-sec 0` as 7 days);
- a server soft reset (`CONTROL_SOFT_RESET_V1`) is refused and the session ends;
- reaching a key limit (packet ID nearing wrap, the AEAD usage limit or the
  data limit) ends the session instead of renegotiating.

The application then gets a fatal `CLIENT_HALT` event with info
`RENEG_DISABLED`, followed by `DISCONNECTED`. The client does not reconnect;
the application decides about a new connection.

The server must not renegotiate either: `reneg-sec 0`, no `reneg-bytes` or
`reneg-pkts`, and AEAD data ciphers only. With default settings, `reneg-sec 0`
is enough. Otherwise a server renegotiation ends the connection.

The built-in key limits can still end a long session on either side: the
packet ID nearing wrap (about 4.28 billion packets on one key) and the
AES-GCM usage limit. Epoch data keys (OpenVPN 2.7 or later on both ends)
rotate the data keys without renegotiating, which effectively removes both.

Files: `client/ovpncli.hpp`, `openvpn/client/cliopt.hpp`,
`openvpn/client/cliproto.hpp`, `openvpn/error/error.hpp`,
`openvpn/ssl/proto.hpp`, `test/unittests/test_proto.cpp`.

## Tests

The fork tests are part of the upstream `coreUnitTests` target.
Build as described in [README.md](README.md), then run:

    coreUnitTests --gtest_filter=TunWin.*:*RenegotiationDisabled*:proto.reneg_disable*:proto.client_halts*:proto.client_reconnects*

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
