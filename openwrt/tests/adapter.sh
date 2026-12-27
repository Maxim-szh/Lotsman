#!/bin/sh
# Exercise the packaged RPC in a private fixture without touching the host.
set -eu
umask 077
lab=$(mktemp -d)
trap 'rm -rf "$lab"' EXIT
cp root/etc/lotsman/lotsman-limits "$lab/"
sed "s|/etc/lotsman|$lab|g;s|/tmp/lotsman|$lab|g" root/usr/libexec/rpcd/luci.lotsman >"$lab/rpc"
sed "s|/tmp/lotsman|$lab|g" root/etc/lotsman/lotsman-stats >"$lab/stats"
cd "$lab"
printf '%s\n' static.example.org >domains
cp domains active
touch enabled
sh rpc list | jq -e 'has("set_limits") and has("status")' >/dev/null
echo '{"options":"6:10:1:2:1"}' | sh rpc call set_limits | jq -e '.saved' >/dev/null
if echo '{"options":"1:10:1:2:1"}' | sh rpc call set_limits >/dev/null;then exit 1;fi
echo '{"profile":"careful"}' | sh rpc call set_profile | jq -e '.saved' >/dev/null
. ./lotsman-limits
limits_read
limits_adapt 3000
test "$lm_connect $lm_stall" = '8 12'
limits_adapt 200
test "$lm_connect $lm_stall" = '6 10'
sh stats confirmed reset
sh stats applied none "$(($(date +%s)-5))"
sh rpc call status | jq -e '.synced==1 and .rules==1 and .profile==2 and .options=="6:10:1:2:1" and ([.history[][5]]|add)==1 and (tostring|contains("example.org")|not)' >/dev/null
echo 'PASS settings, counters and privacy'
