// SPDX-License-Identifier: GPL-2.0
/*
 * Test harness only: create nine raw-tracepoint bpf_link objects named like
 * the anti-cheat programs, so the KM's link guard sees "all hooks held" and
 * exercises Tier 1 (bpf_lsm_* page collection).
 *
 * This is NOT the real eBPF loader. It does not attach LSM programs and it
 * must not be used in production: the KM guard currently trusts the program
 * names, not the attach type/hook identity.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))

/* Must match kernel/link_hold.c's our_names[] (truncated to 15 chars). */
static const char *const prog_names[] = {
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

static const char *const tracepoints[] = {
	"sched_switch",
	"sched_process_exec",
	"sched_process_fork",
	"sched_process_exit",
	"sys_enter",
	"sys_exit",
	"irq_handler_entry",
	"irq_handler_exit",
	"softirq_entry",
};

static int
bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr)
{
	return syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int
load_prog(const char *name)
{
	struct bpf_insn insns[] = {
		{ .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0,
		  .imm = 0 },
		{ .code = BPF_JMP | BPF_EXIT },
	};
	char log[4096] = {};
	union bpf_attr attr;
	int fd;

	memset(&attr, 0, sizeof(attr));
	attr.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
	attr.insn_cnt = ARRAY_SIZE(insns);
	attr.insns = (uint64_t)(uintptr_t)insns;
	attr.license = (uint64_t)(uintptr_t)"GPL";
	attr.log_buf = (uint64_t)(uintptr_t)log;
	attr.log_size = sizeof(log);
	attr.log_level = 1;
	memcpy(attr.prog_name, name, strnlen(name, BPF_OBJ_NAME_LEN - 1));

	fd = bpf_sys(BPF_PROG_LOAD, &attr);
	if (fd < 0)
		fprintf(stderr, "link_stub: prog %s: %s\n%s\n", name,
			strerror(errno), log);
	return fd;
}

int
main(void)
{
	int prog_fds[ARRAY_SIZE(prog_names)] = {};
	int link_fds[ARRAY_SIZE(prog_names)] = {};
	unsigned int i, links = 0;

	for (i = 0; i < ARRAY_SIZE(prog_names); i++) {
		union bpf_attr attr;
		int fd;

		prog_fds[i] = load_prog(prog_names[i]);
		if (prog_fds[i] < 0)
			continue;

		memset(&attr, 0, sizeof(attr));
		attr.raw_tracepoint.name = (uint64_t)(uintptr_t)tracepoints[i];
		attr.raw_tracepoint.prog_fd = prog_fds[i];
		fd = bpf_sys(BPF_RAW_TRACEPOINT_OPEN, &attr);
		if (fd < 0) {
			fprintf(stderr, "link_stub: tp %s: %s\n",
				tracepoints[i], strerror(errno));
			continue;
		}
		link_fds[i] = fd;
		links++;
	}

	fprintf(stderr, "link_stub: %u links ready\n", links);
	(void)link_fds; /* keep the link fds open; do not close them */
	for (;;)
		pause();
	return 0;
}
