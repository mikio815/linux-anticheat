#include "chain.h"

unsigned long long ran_on_deny;
unsigned long long ran_on_allow;
unsigned long long saw_nonzero;

/* RET_IDX is bpf_lsm_bpf's arg count, passed in by run.sh from the kernel's BTF. */
SEC("lsm/bpf")
int chain_observe(unsigned long long *ctx)
{
	int cmd = (int)ctx[0];
	union bpf_attr *attr = (union bpf_attr *)ctx[1];
	long ret = (long)ctx[RET_IDX];
	unsigned int id;

	if (cmd != BPF_MAP_GET_NEXT_ID)
		return 0;
	id = attr->start_id;
	if (id != MAGIC_DENY && id != MAGIC_ALLOW)
		return 0;

	__sync_fetch_and_add(id == MAGIC_DENY ? &ran_on_deny : &ran_on_allow, 1);

	if (ret != 0) {
		__sync_fetch_and_add(&saw_nonzero, 1);
		return -74; /* -EBADMSG */
	}
	return id == MAGIC_DENY ? -76 /* -ENOTUNIQ */ : 0;
}
