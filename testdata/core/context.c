#define SEC(name) __attribute__((section(name), used))

struct xdp_md {
    unsigned int data, data_end, data_meta, ingress_ifindex;
} __attribute__((preserve_access_index));

SEC("xdp") int read_context(struct xdp_md *ctx) {
    return __builtin_preserve_access_index(ctx->ingress_ifindex) ? 2 : 1;
}

char bpf_license[] SEC("license") = "Dual BSD/GPL";
