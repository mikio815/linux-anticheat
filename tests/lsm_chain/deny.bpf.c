#include "chain.h"

SEC("lsm/bpf")
int chain_deny(unsigned long long *ctx)
{
	int cmd = (int)ctx[0];
	union bpf_attr *attr = (union bpf_attr *)ctx[1];

	if (cmd == BPF_MAP_GET_NEXT_ID && attr->start_id == MAGIC_DENY)
		return -18; /* -EXDEV: returned by nothing else */
	return 0;
}
