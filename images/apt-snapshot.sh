#!/bin/bash
# Install only from the pinned, signed archive metadata. This script also runs on the lab VM.
set -euo pipefail
timestamp=${APT_SNAPSHOT:?}
[[ "$timestamp" =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
chmod 0755 "$work"
mkdir "$work/lists"
printf '%s\n' \
  'Types: deb' "URIs: https://snapshot.ubuntu.com/ubuntu/$timestamp/" \
  'Suites: noble noble-updates noble-security' 'Components: main universe' \
  'Architectures: amd64' 'Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg' \
  'Check-Valid-Until: no' > "$work/ubuntu.sources"
options=(
  -o "Dir::Etc::sourcelist=$work/ubuntu.sources"
  -o Dir::Etc::sourceparts=-
  -o "Dir::State::lists=$work/lists"
  -o "Acquire::https::CaInfo=${APT_CA:-/etc/ssl/certs/ca-certificates.crt}"
  -o Acquire::Retries=2
  -o Acquire::https::Timeout=30
)
apt-get "${options[@]}" -o APT::Update::Error-Mode=any update
for suite in noble noble-updates noble-security; do
  case "$suite" in
    noble) expected=${APT_NOBLE_SHA256:?} ;;
    noble-updates) expected=${APT_UPDATES_SHA256:?} ;;
    noble-security) expected=${APT_SECURITY_SHA256:?} ;;
  esac
  files=("$work/lists/"*"_dists_${suite}_InRelease")
  [[ ${#files[@]} -eq 1 && -f "${files[0]}" ]]
  printf '%s  %s\n' "$expected" "${files[0]}" | sha256sum --check -
done
DEBIAN_FRONTEND=noninteractive apt-get "${options[@]}" install -y --no-install-recommends "$@"
