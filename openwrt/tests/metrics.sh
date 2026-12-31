#!/bin/sh
set -eu
tmp=$(mktemp -d)
trap 'rm -f "$tmp/run" "$tmp/fake";rmdir "$tmp"' EXIT
sed "s|/usr/bin/lotsman|$tmp/fake|" root/usr/libexec/lotsman-metrics >"$tmp/run"
cat >"$tmp/fake" <<'STUB'
#!/bin/sh
if [ "$1" = feed ];then exit 1;fi
echo 'lotsman_exits_configured 6'
if test "${BAD:-0}" = 1;then echo 'private.example.invalid';fi
STUB
chmod 700 "$tmp/fake"
test "$(sh "$tmp/run")" = 'lotsman_controller_metrics_up 1
lotsman_exits_configured 6
lotsman_feed_metrics_up 0'
test "$(BAD=1 sh "$tmp/run")" = 'lotsman_controller_metrics_up 0
lotsman_feed_metrics_up 0'
echo 'PASS offline source and non-numeric rejection'
