![Lotsman](docs/images/lotsman.webp)

# Adaptive HTTPS routing for OpenWrt and Linux

[![Latest tag](https://img.shields.io/github/v/tag/Maxim-szh/Lotsman?sort=semver&label=tag)](https://github.com/Maxim-szh/Lotsman/tags)
[![License](https://img.shields.io/github/license/Maxim-szh/Lotsman)](LICENSE)
[![Tests](https://github.com/Maxim-szh/Lotsman/actions/workflows/tests.yml/badge.svg)](https://github.com/Maxim-szh/Lotsman/actions/workflows/tests.yml)

[Русский](README.md) · **English** · [Contributing](CONTRIBUTING.md#english) · [Security](SECURITY.md)

Lotsman compares the direct route and a backup for each new HTTPS destination. It works with an existing Linux tunnel interface or a local SOCKS5 endpoint. The controller does not need Podkop, a particular VPN provider or a custom DNS service.

> [!IMPORTANT]
> This is the `v0.2.0-beta` development branch. [v0.1.5-beta](https://github.com/Maxim-szh/Lotsman/releases/tag/v0.1.5-beta) predates the new controller UI and adaptive checks. TCP/IPv4 port 443 only. There is no installable OpenWrt package yet.

## How route selection works

```mermaid
flowchart TD
    A["CONNECT / TPROXY"] --> B{"POLICY"}
    B -->|DIRECT| D["Direct TCP"]
    B -->|AUTO| C{"Direct TLS"}
    C -->|OK| D
    C -->|Uncertain| D
    C -->|Repeated failure| E{"2 controls + backup TLS"}
    E -->|2 successful rounds| F["VPN interface / SOCKS5"]
    E -->|Failed check| D
```

A redirect from example.org to www.example.org creates a separate decision when the browser opens another connection. An address that completes a valid TLS handshake takes priority. By default all direct addresses must fail before TLS completes. A mix of resets, TCP timeouts and stalled handshakes is one failure category. Unknown errors or certificate failures veto a switch. Two comparison rounds must each pass both independent controls and the backup TLS check.

Two matching rounds enable a five-minute backup route. Different pre-TLS network failures allow one tie-break round. Every round must pass both controls and the backup check. After switching, an independent confirmation runs in the background. A match extends the decision to seven days. A mismatch revokes it. With `-history`, confirmed decisions can survive a restart for the same address set and route configuration. New addresses require fresh evidence. A browser challenge or a slow page is insufficient evidence. No TLS interception certificate or replay of client requests is involved.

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

Optional checks are disabled by default. Use `-site-pair` for independent apex and www checks. With `-discover-assets`, the controller fetches a public root page after confirmation and checks up to three related hosts. External hosts require an exact entry in `-cdn-hosts`. With `-verify-cuts`, repeated interruptions can trigger separate root GETs to compare a truncated response against a complete one. No browser cookies or paths are copied.

The experimental `-quic-dedicated` option requires a guarded TPROXY client and operator-verified dedicated IPv4 addresses. It rejects selected new QUIC Initial packets to encourage TCP retry. Never use a shared CDN address. Some applications will not retry.

QUIC forwarding, IPv6, plain HTTP and recovery of established encrypted streams are outside this version. Some clients hide the target name or reuse an existing connection. The controller cannot identify the contents of encrypted responses. [MIT](LICENSE).
