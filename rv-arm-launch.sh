#!/bin/sh
# Called by the adapter via an absolute path, as one of five root-owned links.
set -eu
case "${0##*/}" in rv-core|rv-pack|rv-indexpack|rv-blobstream|rv-deltastream) ;; *) exit 126;; esac
case "$0" in /*) ;; *) echo "Absolute adapter path required" >&2; exit 126;; esac
exec "${0%/*}/guest/qemu-x86_64" "${0%/*}/guest/${0##*/}" "$@"
