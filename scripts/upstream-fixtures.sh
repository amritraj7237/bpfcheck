#!/usr/bin/env bash
set -euo pipefail

out=${1:-build/upstream}
mkdir -p "$out/cilium" "$out/libbpf"
out=$(cd "$out" && pwd)
go mod download github.com/cilium/ebpf
module_dir=$(go list -m -f '{{.Dir}}' github.com/cilium/ebpf)

while IFS= read -r -d '' object; do
  relative=${object#"$module_dir/testdata/"}
  mkdir -p "$(dirname "$out/cilium/$relative")"
  cp "$object" "$out/cilium/$relative"
done < <(find "$module_dir/testdata" -type f \( -name '*.elf' -o -name '*.o' \) -print0 | sort -z)

bootstrap_commit=ac021d82163db8e29374e31befd6cac013f562f9
libbpf_commit=dcaac95035044ff7e59bcaa2da4b9ae7f0a78a97
vmlinux_commit=991dd4b8dfd8c9d62ce8999521b24f61d9b7fc52
sources="$out/.sources"

fetch() {
  local project=$1 revision=$2 destination=$3
  mkdir -p "$destination"
  curl --fail --silent --show-error --location --retry 3 \
    "https://codeload.github.com/libbpf/$project/tar.gz/$revision" |
    tar -xz -C "$destination" --strip-components=1
}

fetch libbpf-bootstrap "$bootstrap_commit" "$sources/bootstrap"
fetch libbpf "$libbpf_commit" "$sources/libbpf"
fetch vmlinux.h "$vmlinux_commit" "$sources/vmlinux"
mkdir -p "$sources/include/bpf"
cp "$sources/libbpf/src/"*.h "$sources/include/bpf/"

while IFS= read -r -d '' source; do
  relative=${source#"$sources/bootstrap/examples/"}
  object="$out/libbpf/${relative%.c}.o"
  mkdir -p "$(dirname "$object")"
  "${BPFCHECK_CLANG:-clang}" -O2 -g -target bpfel -D__TARGET_ARCH_x86 \
    -I"$sources/include" -I"$sources/vmlinux/include/x86" -I"/usr/include/$(uname -m)-linux-gnu" \
    -c "$source" -o "$object"
done < <(find "$sources/bootstrap/examples" -name '*.bpf.c' -print0 | sort -z)
