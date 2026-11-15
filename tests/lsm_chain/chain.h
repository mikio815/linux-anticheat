#include <linux/bpf.h>

#define SEC(n) __attribute__((section(n), used))
#define MAGIC_DENY  0x7ffff001u
#define MAGIC_ALLOW 0x7ffff002u

char LICENSE[] SEC("license") = "GPL";
