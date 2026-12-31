![Lotsman](docs/images/lotsman.webp)

# Adaptive HTTPS routing for OpenWrt and Linux

[![Latest tag](https://img.shields.io/github/v/tag/Maxim-szh/Lotsman?sort=semver&label=tag)](https://github.com/Maxim-szh/Lotsman/tags)
[![License](https://img.shields.io/github/license/Maxim-szh/Lotsman)](LICENSE)
[![Tests](https://github.com/Maxim-szh/Lotsman/actions/workflows/tests.yml/badge.svg)](https://github.com/Maxim-szh/Lotsman/actions/workflows/tests.yml)

[Русский](README.md) · **English** · [Contributing](CONTRIBUTING.md#english) · [Security](SECURITY.md)

Lotsman compares the direct route and a backup for each new HTTPS destination. It works with an existing Linux tunnel interface or a local SOCKS5 endpoint. The controller does not need Podkop, a particular VPN provider or a custom DNS service.

## How it works

Lotsman uses a direct connection by default and selects a route independently for each hostname. When a service has several IP addresses, Lotsman checks them in parallel and prefers a reachable address.

If a direct connection fails, Lotsman checks the same service over the backup path while testing two independent control sites. This helps distinguish a problem reaching one service from a wider connectivity issue. A single timeout or HTTP error is insufficient to trigger a switch.

When repeated checks confirm the failure and the backup path works, Lotsman selects that path for the hostname for five minutes. A background check can extend the decision to seven days or revoke it. Established connections keep their original route.

[Algorithm and limitations](docs/controller.md)

## Local trial

Build with Go 1.26 or newer. Choose two independent, directly reachable HTTPS control hosts. Set DIRECT_ONLY to a comma-separated list of sensitive services and tunnel endpoints. The example assumes an existing SOCKS5 server on loopback.

```sh
go test ./...
go build -trimpath -buildvcs=false -o ./bin/lotsman ./cmd/lotsman
./bin/lotsman -listen 127.0.0.1:18082 -socks 127.0.0.1:1080 \
  -control-a "${CONTROL_A:?}" -control-b "${CONTROL_B:?}" \
  -direct-only "${DIRECT_ONLY:?}"
```

From another terminal, try a public test site with `curl --proxy http://127.0.0.1:18082 --noproxy '' https://example.org/`. Stop with Ctrl+C. Local processes can access the proxy. Use `-vpn-interface tun0` instead of `-socks` for a configured Linux device. The default route must remain direct.

## OpenWrt

The optional procd service is disabled by default. Configure a single backup in [UCI](openwrt/root/etc/config/lotsmanctl). The controller view provides aggregate counters, profile preview, direct-only mode and per-host diagnostics. History is off by default. Domain hashes can be guessed, so keep the state directory private.

Linux TPROXY requires manual policy routing and nftables for a single test client. The optional lease only protects deployments using the [dedicated set](openwrt/lotsman.nft). It expires within six seconds of the last refresh. Existing connections may break. Do not expose the listener. Test in isolation and remove interception before uninstalling. See the [Russian deployment notes](openwrt/README.md).

## Limits and licence

The controller supports HTTPS over TCP/IPv4 on port 443. An experimental OpenWrt 25.12 APK targets aarch64_cortex-a53. Check /etc/apk/arch before testing. Do not install over a manual deployment.

Optional checks are disabled by default. Use `-site-pair` for independent apex and www checks. With `-discover-assets`, the controller fetches a public root page after confirmation and checks up to three related hosts. External hosts require an exact entry in `-cdn-hosts`. With `-verify-cuts`, repeated interruptions can trigger separate root GETs to compare a truncated response against a complete one. No browser cookies or paths are copied.

The experimental `-quic-dedicated` option requires a guarded TPROXY client and operator-verified dedicated IPv4 addresses. It rejects selected new QUIC Initial packets to encourage TCP retry. Never use a shared CDN address. Some applications will not retry.

QUIC forwarding, IPv6, plain HTTP and recovery of established encrypted streams are outside this version. Some clients hide the target name or reuse an existing connection. The controller cannot identify the contents of encrypted responses. [MIT](LICENSE).

## v0.4.0-beta

The controller rechecks rotating CDN addresses, verifies interrupted HTML transfers and exports metrics over a local socket. [Configuration and limitations (Russian)](docs/controller.md).

[Experimental HTTP/3 forwarding](docs/native-pilot.md) requires confirmed, dedicated IPv4 destinations. [Changelog](CHANGELOG.md).
