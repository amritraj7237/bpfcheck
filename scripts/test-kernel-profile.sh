#!/usr/bin/env bash
set -euo pipefail

profile=$1
image=$2
work="$PWD/build/vm-$profile"
root="$work/rootfs"
mkdir -p "$root"/{bin,boot,dev,proc,sys,fixtures,upstream}

registry=https://ghcr.io
repository=cilium/ci-kernels
token=$(curl -fsSL "$registry/token?service=ghcr.io&scope=repository:$repository:pull" | jq -er .token)
auth=(-H "Authorization: Bearer $token")
formats='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
manifest=$(curl -fsSL "$registry/v2/$repository/manifests/$image" "${auth[@]}" -H "Accept: $formats")
if jq -e '.manifests' >/dev/null <<< "$manifest"; then
  digest=$(jq -er '.manifests[] | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest' <<< "$manifest")
  manifest=$(curl -fsSL "$registry/v2/$repository/manifests/$digest" "${auth[@]}" -H "Accept: $formats")
fi
while IFS= read -r digest; do
  curl -fsSL --retry 3 "$registry/v2/$repository/blobs/$digest" "${auth[@]}" -o "$work/layer.tar.gz"
  tar -tf "$work/layer.tar.gz" > "$work/layer-files"
  if grep -Fxq boot/vmlinuz "$work/layer-files"; then
    tar -xOf "$work/layer.tar.gz" boot/vmlinuz > "$work/vmlinuz"
  fi
  while IFS= read -r entry; do
    case "$entry" in
      boot/config|"boot/config-$image")
        tar -xOf "$work/layer.tar.gz" -- "$entry" > "$root/boot/pinned-config"
        ;;
      bpf_testmod.ko|*/bpf_testmod.ko)
        tar -xOf "$work/layer.tar.gz" -- "$entry" > "$root/boot/bpf_testmod.ko"
        ;;
    esac
  done < "$work/layer-files"
done < <(jq -er '.layers[].digest' <<< "$manifest")
test -s "$work/vmlinuz"

cp "$(command -v busybox)" "$root/bin/busybox"
cp build/fixtures/*.o "$root/fixtures/"
if [[ -d build/upstream/cilium && -d build/upstream/libbpf ]]; then
  cp -a build/upstream/{cilium,libbpf} "$root/upstream/"
fi
CGO_ENABLED=0 go test -c -o "$root/diff.test" ./diff
printf '%s\n' "$profile" > "$root/profile"

cat > "$root/init" <<'EOF'
#!/bin/busybox sh
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
exec </dev/console >/dev/console 2>&1
if [ -s /boot/pinned-config ] && [ ! -s /proc/config.gz ]; then
  release=$(/bin/busybox uname -r)
  /bin/busybox cp /boot/pinned-config "/boot/config-$release"
fi
if [ -s /boot/bpf_testmod.ko ]; then
  /bin/busybox insmod /boot/bpf_testmod.ko || printf '%s\n' 'The pinned BPF test module could not be loaded.'
fi

export BPFCHECK_REAL_KERNEL=1
export BPFCHECK_REQUIRE_PROFILE=1
export BPFCHECK_KERNEL_PROFILE=$(/bin/busybox cat /profile)
export BPFCHECK_GOLDEN_OBJECTS=/fixtures
if [ -d /upstream/cilium ] && [ -d /upstream/libbpf ]; then
  export BPFCHECK_CILIUM_OBJECTS=/upstream/cilium
  export BPFCHECK_LIBBPF_OBJECTS=/upstream/libbpf
fi
export BPFCHECK_DIFF_REPORT=/profile-report.json
/diff.test -test.v
status=$?
printf '%s\n' "$status" > /profile-exit
/bin/busybox sync
/bin/busybox poweroff -f
EOF
chmod +x "$root/init"

timeout 150s qemu-system-x86_64 -accel tcg -cpu max -smp 2 -m 512 -no-reboot \
  -display none -serial stdio -monitor none -kernel "$work/vmlinuz" \
  -fsdev "local,id=rootfs,path=$root,security_model=none,multidevs=remap" \
  -device virtio-9p-pci,fsdev=rootfs,mount_tag=/dev/root \
  -append 'console=ttyS0 root=/dev/root rootfstype=9p rootflags=trans=virtio,version=9p2000.L,cache=none rw init=/init panic=3 loglevel=4'

test -s "$root/profile-report.json"
cp "$root/profile-report.json" "build/profile-$profile.json"
test -f "$root/profile-exit"
test "$(cat "$root/profile-exit")" = "0"
