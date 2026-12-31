#!/bin/sh
# Exercise procd command assembly without starting services or creating host files.
set -eu
. ./root/etc/init.d/lotsmanctl
config_load() { test "$1" = lotsmanctl; }
config_get() {
 case "$2.$3" in
 main.local_dns) export "$1=${shared:-0}" ;;
 dns.enabled) export "$1=$dns_on" ;;
 main.combined_dns|main.services|main.nft_lease|main.quic_relay|main.feed_watch) export "$1=${joint:-0}" ;;
 main.client) export "$1=${target:-}" ;;
 main.embedded_dns) export "$1=${embedded:-0}" ;;
 main.enabled) export "$1=$main_on" ;;
 dns.port) export "$1=$test_port" ;;
 dns.mode) export "$1=$test_mode" ;;
 main.direct_file) export "$1=/etc/lotsmanctl/direct" ;;
 main.socks_extra) export "$1=127.0.0.1:1081" ;;
 *) export "$1=${4:-}" ;;
 esac
}
config_get_bool() { config_get "$@"; }
mkdir() { :; }
procd_open_instance() { printf 'instance %s\n' "${1:-controller}"; }
procd_set_param() { printf '%s\n' "$*"; }
procd_append_param() { printf '%s\n' "$*"; }
procd_close_instance() { :; }
dns_on=0 main_on=0 test_mode=real test_port=15353
test -z "$(start_service)"
dns_on=1
args=$(start_service)
echo "$args" | grep -Fxq 'command /usr/bin/lotsman resolver -dir /etc/lotsmanctl/dns -port 15353'
echo "$args" | grep -Fxq 'command -real'
if echo "$args" | grep -Eq 'controller|-fake';then exit 1;fi
for test_port in 53 054 65536 abc;do
 if start_service >/dev/null;then exit 1;fi
done
main_on=1 test_port=15353 test_mode=fake
args=$(start_service)
echo "$args" | grep -Fxq 'command -fake 127.0.0.1:5354'
echo "$args" | grep -Fxq 'command -socks-extra 127.0.0.1:1081'
test "$(echo "$args"|grep -Fc 'command -direct-file /etc/lotsmanctl/direct')" = 2
dns_on=0 embedded=1
args=$(start_service)
echo "$args"|grep -Fxq 'command -embedded-dns /etc/lotsmanctl/dns'
if echo "$args"|grep -q 'instance resolver';then exit 1;fi
echo 'PASS procd instances, opt-in, DNS ports, shared exclusions and SOCKS5'
joint=1 target=10.0.0.2
args=$(start_service)
echo "$args"|grep -Fxq 'command -combined-dns -quic-alias-dns 127.0.0.1:15353 -alias-plan /etc/lotsmanctl/aliases.json'
echo "$args"|grep -Fxq 'command /usr/bin/lotsman feed watch'
dns_on=1
if start_service >/dev/null;then exit 1;fi
dns_on=0 test_port=53
if start_service >/dev/null;then exit 1;fi
echo 'PASS combined DNS and isolated feed watcher'
joint=0 target="" shared=1 test_port=15353
args=$(start_service)
echo "$args"|grep -Fxq 'command -local-dns 127.0.0.1:15353'
dns_on=1
if start_service >/dev/null;then exit 1;fi
dns_on=0 joint=1
if start_service >/dev/null;then exit 1;fi
echo 'PASS shared local DNS and CONNECT'
. ./root/etc/init.d/lotsman-transport
test -z "$(start_service)"
echo 'PASS separate transport disabled by default'
