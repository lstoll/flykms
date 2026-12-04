#!/bin/sh
# Regenerates protobuf/connect code. Installs pinned tools into .bin.
set -eu
cd "$(dirname "$0")"
export GOBIN="$PWD/.bin"
go install github.com/bufbuild/buf/cmd/buf@v1.76.0
go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.12
go install connectrpc.com/connect/v2/cmd/protoc-gen-connect-go@v2.0.2
.bin/buf lint
.bin/buf generate
