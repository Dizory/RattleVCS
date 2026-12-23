#!/bin/sh
set -eu
test "$#" -eq 1
read=$(realpath -- "$1")
(cd "$read" &&
  echo 'e11878afb193e87ee5c426b0386d1fd144e8f0a766ce6e3b6eeefefcf4f8f756  SOURCE-FILES.sha256' | sha256sum --strict -c - &&
  sha256sum --strict --check --status SOURCE-FILES.sha256 &&
  test "$(find . -type f | wc -l)" -eq 41 &&
  test -z "$(find . -type l -print -quit)"
)
