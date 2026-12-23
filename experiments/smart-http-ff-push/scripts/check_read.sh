#!/bin/sh
set -eu
test "$#" -eq 1
read=$(realpath -- "$1")
(cd "$read" &&
  echo '23774dca1a5d42a15b74e6e366c5744164e2e55da43c36a8cee1532d251dbd6a  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
  sha256sum --strict --check --status SOURCE-FILES.sha256 &&
  test "$(find . -type f | wc -l)" -eq 40 &&
  test -z "$(find . -type l -print -quit)"
)
