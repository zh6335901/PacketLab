#!/usr/bin/env bash
set -euo pipefail

language=$1
output="artifacts/evidence/$language"
mkdir -p "$output"
case "$language" in
  zh-Hans) locale=zh_CN ;;
  en-US) locale=en_US ;;
  *) exit 2 ;;
esac
LANG="$locale.UTF-8" LC_ALL="$locale.UTF-8" artifacts/publish/PacketLab.Desktop \
  "$PWD/tests/TestData/Pcap/arp-little.pcap" -AppleLanguages "($language)" -AppleLocale "$locale" \
  >"$output/application.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
if ! "$RUNNER_TEMP/verify-window" "$pid" "$language" "$output"; then
  for log in "$output/application.log" "$output"/*.txt; do
    if [[ -f "$log" ]]; then cat "$log"; fi
  done
  exit 1
fi
