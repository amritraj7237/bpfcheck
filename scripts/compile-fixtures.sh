#!/usr/bin/env bash
set -euo pipefail

out=${1:-build/fixtures}
mkdir -p "$out"
for source in testdata/c/*.c; do
  name=$(basename "$source" .c)
  "${BPFCHECK_CLANG:-clang}" -O2 -g -target bpf -c "$source" -o "$out/$name.o"
done
