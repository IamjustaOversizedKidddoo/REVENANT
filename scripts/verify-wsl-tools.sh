#!/usr/bin/env bash
export PATH="$PATH:/root/go/bin"
ls -la /root/go/bin/
echo "=== versions ==="
for b in katana subfinder httpx nuclei jsluice; do
  echo "-- $b --"
  "/root/go/bin/$b" -version 2>&1 | head -3
done
echo "-- ffuf --"
/root/go/bin/ffuf -V 2>&1 | head -3
