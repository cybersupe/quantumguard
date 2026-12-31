#!/bin/sh
# Builds the collector package into collector/dist: Linux, Windows and Docker, with checksums and a list of parts (SBOM).
# The same source gives the same files, so anyone can compare.   sh collector/build.sh [--docker]
set -eu
cd "$(dirname "$0")"
rm -rf dist && mkdir -p dist
export CGO_ENABLED=0 GOFLAGS="-trimpath -buildvcs=false"
version=$(sed -n 's/^var Version = "\(.*\)"/\1/p' cmd/collector/main.go)
for target in linux/amd64 linux/arm64 windows/amd64; do
  os=${target%/*}; arch=${target#*/}; end=""; [ $os = windows ] && end=.exe
  GOOS=$os GOARCH=$arch go build -ldflags="-s -w -buildid=" -o "dist/quantumguard-collector-$os-$arch$end" ./cmd/collector
done
GOOS=linux GOARCH=amd64 go build -ldflags="-s -w -buildid=" -o dist/quantumguard-gateway-linux-amd64 ./cmd/gateway
cp package/* dist/
cat > dist/sbom.json <<J
{"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {"component": {"type": "application", "name": "quantumguard-collector", "version": "$version"}},
 "components": [{"type": "framework", "name": "Go standard library", "version": "$(go version | cut -d' ' -f3 | sed 's/go//')"}]}
J
if [ "${1:-}" = --docker ]; then
  mkdir dist/image && cp Dockerfile dist/image/ && cp dist/quantumguard-collector-linux-amd64 dist/image/quantumguard-collector
  cp "${CA_FILE:-/etc/ssl/certs/ca-certificates.crt}" dist/image/ca-certificates.crt
  docker build -q -t "quantumguard/collector:$version" -t quantumguard/collector:latest dist/image
  docker save quantumguard/collector:latest -o dist/quantumguard-collector-docker.tar
  rm -r dist/image
fi
(cd dist && find . -type f ! -name SHA256SUMS -printf '%P\n' | LC_ALL=C sort | xargs sha256sum | sed 's/ \*/  /' > SHA256SUMS)
echo "Version $version in collector/dist"; cat dist/SHA256SUMS
