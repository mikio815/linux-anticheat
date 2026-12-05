// SPDX-License-Identifier: GPL-2.0
/*
 * Keep the anti-cheat's bpf_link objects alive after the loader/daemon goes
 * away, and notice a link whose program or attach type was changed.
 *
 * The link holds a reference to its bpf_prog, and the program holds its maps.
 * Without this, closing the last userspace fd (or unpinning) detaches the
 * hooks. Once .text is sealed they cannot be re-attached.
 */

#include <linux/bpf.h>
#include <linux/idr.h>
#include <linux/kernel.h>
#include <linux/rcupdate.h>
#include <linux/string.h>

#include "anticheat.h"

#define AC_MAX_HELD_LINKS 16

struct held_link {
	struct bpf_link *link;
	struct bpf_prog *prog;
	enum bpf_attach_type attach_type;
	u32 id;
	char name[BPF_OBJ_NAME_LEN];
};

static struct held_link held[AC_MAX_HELD_LINKS];
static unsigned int held_count;
static struct idr *link_idr_ptr;

/*
 * bpf_prog_aux->name is truncated to BPF_OBJ_NAME_LEN - 1. These are the
 * kernel-side names of the anti-cheat programs. Keep in step with
 * ebpf/src/lsm_*.rs and sched_exec.rs.
 */
static const char *const our_names[] = {
	"ptrace_access_c",
	"ptrace_traceme",
	"file_mprotect",
	"mmap_file",
	"task_kill",
	"bpf_map_fd",
	"bpf_prog_fd",
	"bpf_hook",
	"sched_process_e",
};

static bool is_our_name(const char *name)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(our_names); i++)
		if (!strncmp(name, our_names[i], strlen(our_names[i])))
			return true;
	return false;
}

bool ac_is_our_prog_name(const char *name)
{
	return is_our_name(name);
}

static int link_cb(int id, void *p, void *data)
{
	struct bpf_link *link = p;
	struct held_link *h;
	unsigned int i;

	if (!link || !link->prog || !link->prog->aux)
		return 0;
	if (!is_our_name(link->prog->aux->name))
		return 0;

	for (i = 0; i < held_count; i++)
		if (held[i].link == link)
			return 0;

	if (held_count >= AC_MAX_HELD_LINKS) {
		pr_warn_ratelimited("anticheat: link hold table full\n");
		return 0;
	}

	h = &held[held_count];
	h->link = bpf_link_inc_not_zero(link);
	if (!h->link)
		return 0;

	h->prog = link->prog;
	h->attach_type = link->attach_type;
	h->id = id;
	strscpy(h->name, link->prog->aux->name, sizeof(h->name));
	held_count++;

	pr_info("anticheat: holding link id=%d prog=%s\n", id, h->name);
	return 0;
}

int ac_link_hold_init(void)
{
	unsigned long addr = kallsyms_lookup_name_fn("link_idr");

	if (!addr) {
		pr_warn("anticheat: link_idr not found\n");
		return -ENOENT;
	}

	link_idr_ptr = (struct idr *)addr;
	held_count = 0;

	rcu_read_lock();
	idr_for_each(link_idr_ptr, link_cb, NULL);
	rcu_read_unlock();

	pr_info("anticheat: held %u links\n", held_count);
	if (!held_count)
		pr_warn("anticheat: no anti-cheat links found; load eBPF first\n");

	return 0;
}

bool ac_link_hold_ready(void)
{
	return held_count >= ARRAY_SIZE(our_names);
}

void ac_link_check(void)
{
	unsigned int i;

	for (i = 0; i < held_count; i++) {
		if (held[i].link->prog != held[i].prog)
			pr_warn("anticheat: link id=%u (%s) prog changed\n",
				held[i].id, held[i].name);
		if (held[i].link->attach_type != held[i].attach_type)
			pr_warn("anticheat: link id=%u (%s) attach_type changed\n",
				held[i].id, held[i].name);
	}
}

void ac_link_hold_exit(void)
{
	unsigned int i;

	for (i = 0; i < held_count; i++)
		bpf_link_put(held[i].link);
	held_count = 0;
}
