#!/bin/sh
# Builds the live demo: Sentinel's engine as WebAssembly for docs/demo.html.
#
#   sh scripts/build-demo.sh            (needs Docker)
#
# Writes docs/demo/sentinel.wasm.gz and docs/demo/wasm_exec.js. The Core
# Rule Set is fetched at the same pinned commit as the Docker image.
set -eu
cd "$(git rev-parse --show-toplevel)"
CRS_VERSION=$(sed -n 's/^ARG CRS_VERSION=//p' gateway/Dockerfile)
CRS_COMMIT=$(sed -n 's/^ARG CRS_COMMIT=//p' gateway/Dockerfile)
GO_IMAGE=$(sed -n 's/^FROM \(golang:[^ ]*\)-alpine.*/\1-bookworm/p' gateway/Dockerfile)
VERSION=$(sed -n 's/^var Version = "\(.*\)"/\1/p' gateway/cmd/sentinel/main.go)
mkdir -p docs/demo
MSYS_NO_PATHCONV=1 docker run --rm -v "$PWD:/src" -w /src/gateway "$GO_IMAGE" sh -ec "
  rm -rf cmd/demo/crs && git clone -q --depth 1 --branch $CRS_VERSION https://github.com/coreruleset/coreruleset.git /tmp/crs
  test \"\$(git -C /tmp/crs rev-parse HEAD)\" = $CRS_COMMIT
  mkdir -p cmd/demo/crs && cp /tmp/crs/rules/REQUEST-9*.conf /tmp/crs/rules/*.data cmd/demo/crs/
  GOOS=js GOARCH=wasm go build -mod=vendor -trimpath -ldflags='-s -w -X main.Version=$VERSION' -o /tmp/sentinel.wasm ./cmd/demo
  rm -rf cmd/demo/crs
  gzip -9 -c /tmp/sentinel.wasm > ../docs/demo/sentinel.wasm.gz
  cp \"\$(go env GOROOT)/lib/wasm/wasm_exec.js\" ../docs/demo/wasm_exec.js
  ls -l /tmp/sentinel.wasm ../docs/demo/
"
