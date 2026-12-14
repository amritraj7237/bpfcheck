#!/usr/bin/env bash
set -euo pipefail

out=${1:-build/upstream}
mkdir -p "$out/cilium" "$out/libbpf"
go mod download github.com/cilium/ebpf
module_dir=$(go list -m -f '{{.Dir}}' github.com/cilium/ebpf)
for name in loader_nobtf-el constants-el fwd_decl-el; do
  cp "$module_dir/testdata/$name.elf" "$out/cilium/"
done

bootstrap_commit=ac021d82163db8e29374e31befd6cac013f562f9
for name in minimal minimal_legacy; do
  curl --fail --silent --show-error --location \
    "https://raw.githubusercontent.com/libbpf/libbpf-bootstrap/$bootstrap_commit/examples/c/$name.bpf.c" \
    -o "$out/libbpf/$name.bpf.c"
  "${BPFCHECK_CLANG:-clang}" -O2 -g -target bpf -I"/usr/include/$(uname -m)-linux-gnu" \
    -c "$out/libbpf/$name.bpf.c" -o "$out/libbpf/$name.bpf.o"
done
