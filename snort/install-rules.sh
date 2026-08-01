#!/usr/bin/env bash
set -euo pipefail

URL="https://www.snort.org/downloads/community/snort3-community-rules.tar.gz"

tmp=$(mktemp -d)
trap "rm -rf '$tmp'" EXIT

echo "Downloading Snort 3 Community Rules..."

curl -L "$URL" -o "$tmp/rules.tar.gz"

echo "Extracting..."

tar -xzf "$tmp/rules.tar.gz" -C "$tmp"

RULEFILE=$(find "$tmp" -name "snort3-community.rules" | head -n1)

if [ -z "$RULEFILE" ]; then
    echo "ERROR: Couldn't find snort3-community.rules"
    exit 1
fi

cp "$RULEFILE" ./snort3-community.rules

echo
echo "Installed:"
ls -lh snort3-community.rules