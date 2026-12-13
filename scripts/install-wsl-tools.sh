#!/usr/bin/env bash
# REVENANT — installs the Go-based recon/web tools inside WSL (Ubuntu) so they run
# under REVENANT_RUNNER=wsl instead of as native Windows binaries that Defender flags.
set -e

export PATH="$PATH:$(go env GOPATH)/bin:/root/go/bin"

echo "== Installing ProjectDiscovery + web tools into WSL Go bin =="
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/ffuf/ffuf/v2@latest
go install -v github.com/BishopFox/jsluice/cmd/jsluice@latest

echo "== Installed binaries =="
ls -la "$(go env GOPATH)/bin" 2>/dev/null || ls -la /root/go/bin
echo "Done."
