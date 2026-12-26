#!/usr/bin/env bash
set -euo pipefail

# Offline air-gapped SHA-256 verifying installer for bastion-vm v1.0.0
BUNDLE_DIR="${1:-./build}"
MANIFEST="${2:-${BUNDLE_DIR}/SHA256SUMS}"
PREFIX="${3:-/usr/local/bin}"

sha_check() {
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$BUNDLE_DIR" && sha256sum -c "$MANIFEST")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$BUNDLE_DIR" && shasum -a 256 -c "$MANIFEST")
  else
    echo "ERROR: sha256sum/shasum not found" >&2
    exit 1
  fi
}

if [ ! -d "$BUNDLE_DIR" ]; then
  echo "ERROR: bundle directory missing: $BUNDLE_DIR" >&2
  exit 1
fi
if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: manifest missing: $MANIFEST" >&2
  exit 1
fi

echo "Verifying SHA-256 integrity of bastion-vm v1.0.0 air-gapped bundle..."
sha_check

install -d -m 0755 "$PREFIX"
for bin in bastion-vm bastion-proxy; do
  if [ -f "${BUNDLE_DIR}/${bin}" ]; then
    install -m 0755 "${BUNDLE_DIR}/${bin}" "${PREFIX}/${bin}"
  fi
done

echo "bastion-vm v1.0.0 installed cleanly into ${PREFIX} (air-gapped verified)."
