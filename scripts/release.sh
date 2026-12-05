#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.0.0-rc1}"
COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
BUILD_DATE="${DATE:-2026-12-05T00:00:00Z}"
GOOS_VAL="$(go env GOOS)"
GOARCH_VAL="$(go env GOARCH)"
DIST_DIR="dist"
BIN_NAME="mantis-${VERSION}-${GOOS_VAL}-${GOARCH_VAL}"

rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}"

CGO_ENABLED=0 go build -trimpath \
  -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${BUILD_DATE}" \
  -o "${DIST_DIR}/${BIN_NAME}" \
  ./cmd/mantis

cp configs/config.example.yaml "${DIST_DIR}/config.example.yaml"
cp schemas/mantis-forensic-report-v1.xsd "${DIST_DIR}/mantis-forensic-report-v1.xsd"

go list -m -json all > "${DIST_DIR}/sbom-modules.json"

(
  cd "${DIST_DIR}"
  sha256sum "${BIN_NAME}" config.example.yaml mantis-forensic-report-v1.xsd sbom-modules.json > SHA256SUMS
  sha256sum -c SHA256SUMS
)
