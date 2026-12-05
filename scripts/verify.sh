#!/usr/bin/env bash
set -euo pipefail

unformatted="$(gofmt -l cmd internal tests)"
if [[ -n "${unformatted}" ]]; then
  echo "The following files need gofmt:"
  echo "${unformatted}"
  exit 1
fi

go vet ./...
go test -count=1 ./...
go build ./...
