#!/bin/bash
# Build a CoolDeck image from a pristine Armbian (Debian trixie, arm64) raw image.
# Usage: prepare-image.sh INPUT.img OUTPUT_DIRECTORY
# INPUT is only read. OUTPUT_DIRECTORY must not exist; it receives image.img and
# enrollment/ (the private QR record). Each output belongs to ONE board: flashing
# it to several boards clones their identity. Run again for every board.
set -euo pipefail
umask 077
[[ $# == 2 ]] || { echo "usage: $0 INPUT.img OUTPUT_DIRECTORY" >&2; exit 2; }
repo=$(cd "$(dirname "$0")/../.." && pwd)
input=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[[ -f $input ]] || { echo "input image not found" >&2; exit 2; }
mkdir "$2"
output=$(cd "$2" && pwd)
docker run --rm --privileged --platform linux/arm64 \
  -v "$repo:/src:ro" -v "$input:/input.img:ro" -v "$output:/out" \
  ghcr.io/astral-sh/uv@sha256:0b87012c8205662b20c0bd21ac93d06455e7b1d44a2c9a07ff41c02c397ce7c8 \
  bash /src/deploy/image/build-in-container.sh
chmod 700 "$output/enrollment"
chmod 600 "$output"/enrollment/*
