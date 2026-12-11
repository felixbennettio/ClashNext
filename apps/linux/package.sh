#!/usr/bin/env bash
# Build a deterministic payload from an already built binary and resolved graph.
set -euo pipefail
: "${SOURCE_DATE_EPOCH:?Set to the source commit timestamp}"
: "${SIGN_KEY:?External RSA private key required}" "${SIGN_CERT:?Matching self-signed PEM certificate required}"
if [[ $# != 3 ]]; then
  echo 'Usage: package.sh BINARY THIRD_PARTY.txt OUTPUT_DIRECTORY' >&2
  exit 2
fi
src=$(cd "$(dirname "$0")" && pwd)
key=$(realpath "$SIGN_KEY")
cert=$(realpath "$SIGN_CERT")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name=clashnext-linux-x86_64
payload="$stage/$name"
mkdir -p "$payload" "$3"
install -m755 "$1" "$payload/clashnext-linux"
install -m644 "$src/clashnext.png" "$payload/clashnext.png"
install -m644 "$src"/{clashnext.service,default.yaml,README.md,Cargo.lock} "$src"/../../LICENSE-{APACHE,MIT} "$payload"
install -m644 "$2" "$payload/THIRD_PARTY.txt"
cd "$3"
tar --sort=name --format=gnu --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner \
  --mode='u+rwX,go+rX,go-w' -C "$stage" -cf - "$name" | gzip -n -9 > "$name.tar.gz"
# Re-encode only the public certificate; never copy a caller-supplied key bundle.
openssl x509 -in "$cert" -out signer.pem
sha256sum "$name.tar.gz" signer.pem > SHA256SUMS
openssl dgst -sha256 -sign "$key" -out SHA256SUMS.sig SHA256SUMS
openssl dgst -sha256 -verify <(openssl x509 -in signer.pem -pubkey -noout) -signature SHA256SUMS.sig SHA256SUMS
