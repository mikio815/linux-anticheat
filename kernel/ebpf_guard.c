// SPDX-License-Identifier: GPL-2.0
/*
 * eBPF guard: watches the anti-cheat's own BPF programs from outside eBPF,
 * because a BPF program cannot attest to its own integrity.
 *
 * Walking prog_idr directly (rather than going through
 * bpf(BPF_PROG_GET_NEXT_ID)) is the point: the syscall path is what an attacker
 * would tamper with, so the guard reads the kernel's own structure instead.
 */
#include <crypto/sha2.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/idr.h>
#include <linux/jiffies.h>
#include <linux/kallsyms.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/workqueue.h>

#include "anticheat.h"

static unsigned int scan_interval_sec = 5;
/* Load-time only. No sysfs node: a writable one let root stop the scans
 * without a trace, and a read-only one is chmod-able by root. */
module_param(scan_interval_sec, uint, 0);
MODULE_PARM_DESC(scan_interval_sec, "mean seconds between integrity scans (0 disables)");

/*
 * The interval is randomized around the mean rather than fixed. A fixed period
 * hands an attacker a predictable window: tamper, cheat, restore, all between
 * two scans, and nothing is ever seen. Windows' PatchGuard randomizes its own
 * check timing for the same reason.
 *
 * Returns a delay in [mean/2, mean/2 + mean), i.e. mean/2 .. 3*mean/2 - 1.
 */
static unsigned long next_scan_delay(void)
{
	unsigned int mean = scan_interval_sec;
	unsigned int half = mean / 2;
	unsigned int span = mean ? mean : 1;

	return msecs_to_jiffies((half + get_random_u32_below(span)) * 1000);
}

static struct idr *prog_idr_ptr;

/*
 * The entry of each LSM shim is the first link in the chain that reaches our
 * programs, and it is the cheapest one to break: security_ptrace_access_check()
 * calls bpf_lsm_ptrace_access_check(), whose body is the "return 0" the
 * LSM_HOOK macro generates, and whose fentry site was patched into a jump to
 * the trampoline when the program attached. Writing the five-byte nop back is
 * exactly what detaching does, and it removes the hook completely -- while the
 * program stays in prog_idr, at the same address, hashing the same. Watching
 * the JIT image alone therefore misses the easiest attack there is.
 *
 * Nine bytes: endbr64 plus the five-byte patch site. That is the whole of what
 * decides whether the hook runs, and it stays inside the shim, so the window
 * can never spill into a neighbouring function whose own fentry site is being
 * patched for unrelated reasons.
 */
#define SHIM_WINDOW 9

struct shim_rec {
	const char *name;
	unsigned long addr;
	bool attached;
	u8 bytes[SHIM_WINDOW];
};

/*
 * Kept in step by hand with the #[lsm(hook = ...)] list in ebpf/src/lsm_*.rs. The
 * alternative was to walk trampoline_key_table and read tr->ip, which needs no
 * list -- but its size lives in kernel/bpf/trampoline.c rather than a header,
 * so it would have to be copied here as a bare 1024 and would silently start
 * missing trampolines if that ever changed. A name that goes stale is the
 * failure this module can actually notice and complain about; a table size that
 * goes stale is not.
 */
static struct shim_rec shims[] = {
	{ .name = "bpf_lsm_ptrace_access_check" },
	{ .name = "bpf_lsm_ptrace_traceme" },
	{ .name = "bpf_lsm_file_mprotect" },
	{ .name = "bpf_lsm_mmap_file" },
	{ .name = "bpf_lsm_bpf" },
	{ .name = "bpf_lsm_bpf_map" },
	{ .name = "bpf_lsm_bpf_prog" },
	{ .name = "bpf_lsm_task_kill" },
};

unsigned int
ac_lsm_shim_count(void)
{
	return sizeof(shims) / sizeof(shims[0]);
}

const char *
ac_lsm_shim_name(unsigned int i)
{
	if (i >= sizeof(shims) / sizeof(shims[0]))
		return NULL;
	return shims[i].name;
}

/* An attached shim reaches its trampoline by a call or a jump; a detached one
 * is all nop. Used only to tell those two apart in a report -- the comparison
 * itself is a memcmp and decodes nothing. */
static bool has_branch(const u8 *p)
{
	unsigned int i;

	for (i = 0; i + 5 <= SHIM_WINDOW; i++)
		if (p[i] == 0xe8 || p[i] == 0xe9)
			return true;
	return false;
}

static void baseline_shims(void)
{
	unsigned int i, missing = 0, unattached = 0;

	for (i = 0; i < ARRAY_SIZE(shims); i++) {
		struct shim_rec *sh = &shims[i];

		sh->addr = kallsyms_lookup_name_fn(sh->name);
		if (!sh->addr) {
			missing++;
			pr_err("anticheat: %s not found\n", sh->name);
			continue;
		}

		memcpy(sh->bytes, (void *)sh->addr, SHIM_WINDOW);
		sh->attached = has_branch(sh->bytes);
		if (!sh->attached)
			unattached++;

		pr_info("anticheat: %-30s %px %*phN %s\n", sh->name,
			(void *)sh->addr, SHIM_WINDOW, sh->bytes,
			sh->attached ? "attached" : "NOT ATTACHED");
	}

	if (missing)
		pr_warn("anticheat: %u LSM shim(s) could not be resolved -- the name list is stale and those hooks are unguarded\n",
			missing);

	/*
	 * Baselining a hook that was never attached guards nothing: it records
	 * "detached" as the good state and stays quiet forever. The eBPF
	 * programs have to be loaded before this module.
	 */
	if (unattached)
		pr_warn("anticheat: %u LSM hook(s) were already unattached at baseline -- load the eBPF programs first or they are guarded as absent\n",
			unattached);
}

/* Reports unhooked and redirected separately: one is the hook being removed,
 * the other is it being pointed somewhere else. */
static unsigned int check_shims(void)
{
	unsigned int i, bad = 0;

	for (i = 0; i < ARRAY_SIZE(shims); i++) {
		struct shim_rec *sh = &shims[i];
		const u8 *now;

		if (!sh->addr)
			continue;

		now = (const u8 *)sh->addr;
		if (!memcmp(now, sh->bytes, SHIM_WINDOW))
			continue;

		bad++;
		pr_warn("anticheat: %s %s: %*phN -> %*phN\n", sh->name,
			sh->attached && !has_branch(now) ? "UNHOOKED" : "entry redirected",
			SHIM_WINDOW, sh->bytes, SHIM_WINDOW, now);
	}

	return bad;
}

/*
 * The guard must not have a small, fixed table that root can fill to push the
 * anti-cheat's own programs out of the scan. The arrays grow to the number of
 * programs/regions actually present, with a hard cap so a flood cannot make the
 * module allocate without bound. On overflow the baseline is left untouched and
 * the scan is skipped rather than reporting a false "gone".
 */
#define MAX_RECS_HARD 4096
#define REC_SLACK 64

struct prog_rec {
	u32 id;
	u32 type;
	u32 jited_len;
	unsigned long func;
	unsigned long vpage;	/* virtual page the JIT image starts in */
	char name[BPF_OBJ_NAME_LEN];
	u8 tag[BPF_TAG_SIZE];	/* the kernel's own id for the bytecode, as bpftool prints it */
	u8 hash[SHA256_DIGEST_SIZE];
	bool hashed;
};

/*
 * Grown to fit the walk. The callback still never allocates: the count is
 * taken first, the buffer is sized outside RCU, and the fill pass runs under
 * RCU.
 */
static struct prog_rec *recs;
static unsigned int rec_count;
static unsigned int rec_cap;

/* Baseline captured at init, compared against on every later scan. */
static struct prog_rec *baseline;
static unsigned int baseline_count;
static unsigned int baseline_cap;

struct scan_state {
	unsigned int total;
	unsigned int jited;
	unsigned int recorded;
	unsigned int capacity;
	bool overflow;
	bool baselining;	/* first walk: there is nothing to check against yet */
};

static void *grow_buf(void *old, unsigned int *cap, unsigned int need,
		      size_t size, unsigned int hard)
{
	unsigned int newcap;
	void *p;

	if (need <= *cap)
		return old;
	if (need > hard)
		return NULL;

	newcap = *cap ? *cap : 64;
	while (newcap < need)
		newcap *= 2;
	if (newcap > hard)
		newcap = hard;

	p = kvmalloc_array(newcap, size, GFP_KERNEL);
	if (!p)
		return NULL;

	if (old) {
		memcpy(p, old, (size_t)*cap * size);
		kvfree(old);
	}

	*cap = newcap;
	return p;
}

static int reserve_recs(unsigned int need)
{
	struct prog_rec *p;

	if (need <= rec_cap)
		return 0;
	if (need > MAX_RECS_HARD) {
		pr_err_once("anticheat: more than %u BPF programs; scan skipped\n",
			    MAX_RECS_HARD);
		return -EOVERFLOW;
	}

	p = grow_buf(recs, &rec_cap, need, sizeof(*recs), MAX_RECS_HARD);
	if (!p)
		return -ENOMEM;
	recs = p;
	return 0;
}

static int reserve_baseline(unsigned int need)
{
	struct prog_rec *p;

	if (need <= baseline_cap)
		return 0;
	if (need > MAX_RECS_HARD) {
		pr_err_once("anticheat: baseline for %u BPF programs; new ones are not folded in\n",
			    MAX_RECS_HARD);
		return -EOVERFLOW;
	}

	p = grow_buf(baseline, &baseline_cap, need, sizeof(*baseline),
		     MAX_RECS_HARD);
	if (!p)
		return -ENOMEM;
	baseline = p;
	return 0;
}

/*
 * bpf_func and jited_len are read out of a struct that an attacker with kernel
 * write has already had the chance to edit, and they are then used as the base
 * and length of a read. Trusting them turns the guard into a way to crash the
 * machine instead of a way to report: point bpf_func just below an unmapped
 * page, or inflate jited_len, and the scan faults rather than saying anything.
 * So a range is read only when the baseline says it is the same range as
 * before. Anything else is reported by address and never dereferenced.
 *
 * A program that appeared after the baseline was taken therefore never gets
 * hashed. That is deliberate: it is not one of the programs being guarded, and
 * compare_with_baseline() ignores it anyway.
 */
static bool range_is_baselined(const struct prog_rec *r)
{
	unsigned int i;

	for (i = 0; i < baseline_count; i++)
		if (baseline[i].id == r->id)
			return baseline[i].func == r->func &&
			       baseline[i].jited_len == r->jited_len;
	return false;
}

/*
 * The JIT image is hashed in place, under RCU. That is safe because
 * crypto/sha2.h's sha256() is documented "Context: Any context" -- it is the
 * lib/crypto implementation, not the crypto_shash API, so there is no tfm to
 * allocate and nothing that sleeps.
 *
 * Hashing here rather than copying the bytes out and hashing later matters:
 * the program must stay alive while its JIT image is read, and RCU is what
 * guarantees that.
 */
static int collect_prog(int id, void *p, void *data)
{
	struct bpf_prog *prog = p;
	struct scan_state *st = data;
	struct prog_rec *r;

	if (!prog)
		return 0;

	st->total++;
	if (!prog->jited || !prog->bpf_func || !prog->jited_len)
		return 0;
	st->jited++;

	if (st->recorded >= st->capacity) {
		st->overflow = true;
		return 0;
	}

	r = &recs[st->recorded++];
	r->id = prog->aux ? prog->aux->id : 0;
	r->type = prog->type;
	r->jited_len = prog->jited_len;
	memcpy(r->tag, prog->tag, sizeof(r->tag));
	r->func = (unsigned long)prog->bpf_func;
	r->vpage = r->func >> PAGE_SHIFT;
	if (prog->aux)
		memcpy(r->name, prog->aux->name, sizeof(r->name));
	else
		strscpy(r->name, "?", sizeof(r->name));

	if (st->baselining || range_is_baselined(r)) {
		sha256((const u8 *)prog->bpf_func, prog->jited_len, r->hash);
		r->hashed = true;
	}

	return 0;
}

struct count_state {
	unsigned int n;
};

static int count_prog_cb(int id, void *p, void *data)
{
	struct count_state *c = data;

	c->n++;
	return 0;
}

static int count_progs(unsigned int *out)
{
	struct count_state c = {};

	rcu_read_lock();
	idr_for_each(prog_idr_ptr, count_prog_cb, &c);
	rcu_read_unlock();
	*out = c.n;
	return 0;
}

static int walk_progs(struct scan_state *st)
{
	unsigned int attempt;

	if (!prog_idr_ptr)
		return -EINVAL;

	for (attempt = 0; attempt < 3; attempt++) {
		unsigned int count, need;
		int ret;

		ret = count_progs(&count);
		if (ret)
			return ret;

		need = count + REC_SLACK;
		ret = reserve_recs(need);
		if (ret)
			return ret;

		memset(recs, 0, (size_t)rec_cap * sizeof(*recs));
		st->total = 0;
		st->jited = 0;
		st->recorded = 0;
		st->capacity = rec_cap;
		st->overflow = false;

		/*
		 * idr_for_each() may run concurrently with idr_alloc()/idr_remove() as
		 * long as the caller holds the RCU read lock, and bpf_prog teardown goes
		 * through call_rcu, so a program seen during the walk stays valid for it.
		 */
		rcu_read_lock();
		idr_for_each(prog_idr_ptr, collect_prog, st);
		rcu_read_unlock();

		if (!st->overflow) {
			rec_count = st->recorded;
			return 0;
		}
	}

	pr_err("anticheat: BPF program set kept growing during the walk; scan skipped\n");
	return -EAGAIN;
}

/*
 * Report pages holding more than one JIT image. Since 5.18 the x86_64 JIT packs
 * programs into shared pages (bpf_prog_pack) and writes them through text_poke,
 * so a page generally does not belong to one program. That decides whether
 * per-program page protection -- physmap exclusion here, or page sealing from
 * the hypervisor later -- is possible at all.
 */
static void report_page_sharing(void)
{
	unsigned int i, j, shared_pages = 0;

	for (i = 0; i < rec_count; i++) {
		unsigned int on_page = 0;
		bool first = true;

		for (j = 0; j < i; j++)
			if (recs[j].vpage == recs[i].vpage) {
				first = false;
				break;
			}
		if (!first)
			continue;

		for (j = 0; j < rec_count; j++)
			if (recs[j].vpage == recs[i].vpage)
				on_page++;

		if (on_page < 2)
			continue;

		shared_pages++;
		pr_info("anticheat: page %lx holds %u JIT images:\n",
			recs[i].vpage, on_page);
		for (j = 0; j < rec_count; j++)
			if (recs[j].vpage == recs[i].vpage)
				pr_info("anticheat:   id=%-5u %-16s len=%u\n",
					recs[j].id, recs[j].name,
					recs[j].jited_len);
	}

	if (shared_pages)
		pr_warn("anticheat: %u page(s) shared between programs -- per-program page protection is not possible as-is\n",
			shared_pages);
}

/*
 * Compare the current scan against the baseline. Reports three distinct things,
 * because they mean different things to a server correlating the reports:
 * a changed hash is tampering, a moved bpf_func is a redirected program, and a
 * missing id is a program that went away.
 */
/*
 * Every piece of executable code BPF generates registers a bpf_ksym: the JIT
 * image of each program, but also each trampoline and each dispatcher. The list
 * is what /proc/kallsyms reads to produce its bpf_prog_* and bpf_trampoline_*
 * entries.
 *
 * Walking it is what closes the gap the program hashes leave open. An LSM
 * program is not reached through prog->bpf_func at all: the shim's fentry site
 * jumps to a trampoline, and the trampoline calls the program at an address
 * baked in when it was generated. That trampoline sits in the same
 * bpf_prog_pack memory as the programs, so rewriting the call inside it costs
 * an attacker exactly what rewriting a JIT image costs -- and hashing only the
 * programs left a way around that was no more expensive than the way through.
 *
 * The list also carries exact bounds, so nothing here has to work out how long
 * a trampoline is. start and end are the kernel's own bookkeeping.
 */
#define MAX_KSYMS_HARD 4096
#define KSYM_SLACK 64

/*
 * A region is skipped rather than hashed if it claims to be bigger than this.
 * end is a field an attacker can write, and a scan that faults reports nothing.
 */
#define MAX_KSYM_LEN (1u << 20)

struct ksym_rec {
	unsigned long start;
	unsigned long end;
	char name[KSYM_NAME_LEN];
	bool prog;
	bool hashed;
	u8 hash[SHA256_DIGEST_SIZE];
};

static struct list_head *bpf_kallsyms_ptr;

static struct ksym_rec *ksyms;
static unsigned int ksym_count;
static unsigned int ksym_cap;

static struct ksym_rec *ksym_baseline;
static unsigned int ksym_baseline_count;
static unsigned int ksym_baseline_cap;

static int reserve_ksyms(unsigned int need)
{
	struct ksym_rec *p;

	if (need <= ksym_cap)
		return 0;
	if (need > MAX_KSYMS_HARD) {
		pr_err_once("anticheat: more than %u BPF code regions; scan skipped\n",
			    MAX_KSYMS_HARD);
		return -EOVERFLOW;
	}

	p = grow_buf(ksyms, &ksym_cap, need, sizeof(*ksyms), MAX_KSYMS_HARD);
	if (!p)
		return -ENOMEM;
	ksyms = p;
	return 0;
}

static int reserve_ksym_baseline(unsigned int need)
{
	struct ksym_rec *p;

	if (need <= ksym_baseline_cap)
		return 0;
	if (need > MAX_KSYMS_HARD) {
		pr_err_once("anticheat: baseline for %u BPF code regions; new ones are not folded in\n",
			    MAX_KSYMS_HARD);
		return -EOVERFLOW;
	}

	p = grow_buf(ksym_baseline, &ksym_baseline_cap, need, sizeof(*ksym_baseline),
		     MAX_KSYMS_HARD);
	if (!p)
		return -ENOMEM;
	ksym_baseline = p;
	return 0;
}

/*
 * start alone does not identify a region. bpf_prog_pack hands freed slots back
 * to its allocator, so a trampoline that goes away and a different one that
 * takes its place share an address -- matching on that alone compares the new
 * region against the old one's hash and reports a change in a region that no
 * longer exists, while the disappearance and the arrival both go unmentioned.
 * The name (bpf_trampoline_<key>) is what tells them apart.
 */
static struct ksym_rec *find_ksym(struct ksym_rec *arr, unsigned int n,
				  const struct ksym_rec *want)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (arr[i].start == want->start &&
		    !strcmp(arr[i].name, want->name))
			return &arr[i];
	return NULL;
}

/* Same rule as the program walk: a range is only read when the baseline says it
 * is the range it was. See range_is_baselined(). */
static bool ksym_range_is_baselined(const struct ksym_rec *r)
{
	unsigned int i;

	for (i = 0; i < ksym_baseline_count; i++)
		if (ksym_baseline[i].start == r->start &&
		    !strcmp(ksym_baseline[i].name, r->name))
			return ksym_baseline[i].end == r->end;
	return false;
}

/*
 * Programs are left to the prog_idr walk, which hashes the same bytes and can
 * name the program by id. Hashing them here too would cost a second pass over
 * every JIT image and report each tampering twice.
 *
 * The exception this creates: a program with subprograms registers a ksym per
 * subprogram, while the prog_idr walk hashes only bpf_func..+jited_len. None of
 * the anti-cheat's programs have subprograms, so nothing is uncovered today.
 */
static unsigned int count_ksyms(void)
{
	struct bpf_ksym *ksym;
	unsigned int n = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(ksym, bpf_kallsyms_ptr, lnode)
		n++;
	rcu_read_unlock();
	return n;
}

static int walk_ksyms(bool baselining)
{
	struct bpf_ksym *ksym;
	unsigned int attempt;

	if (!bpf_kallsyms_ptr)
		return -EINVAL;

	for (attempt = 0; attempt < 3; attempt++) {
		unsigned int n = 0;
		bool overflow = false;
		int ret;

		ret = reserve_ksyms(count_ksyms() + KSYM_SLACK);
		if (ret)
			return ret;

		memset(ksyms, 0, (size_t)ksym_cap * sizeof(*ksyms));

		rcu_read_lock();
		list_for_each_entry_rcu(ksym, bpf_kallsyms_ptr, lnode) {
			struct ksym_rec *r;
			unsigned long len;

			if (n >= ksym_cap) {
				overflow = true;
				break;
			}

			r = &ksyms[n++];
			r->start = ksym->start;
			r->end = ksym->end;
			r->prog = ksym->prog;
			strscpy(r->name, ksym->name, sizeof(r->name));

			if (r->prog)
				continue;

			len = r->end - r->start;
			if (r->end <= r->start || len > MAX_KSYM_LEN)
				continue;

			if (baselining || ksym_range_is_baselined(r)) {
				sha256((const u8 *)r->start, len, r->hash);
				r->hashed = true;
			}
		}
		rcu_read_unlock();

		if (!overflow) {
			ksym_count = n;
			return 0;
		}
	}

	pr_err("anticheat: BPF code region set kept growing during the walk; scan skipped\n");
	return -EAGAIN;
}

static unsigned int compare_ksyms(void)
{
	unsigned int i, bad = 0, kept = 0;

	for (i = 0; i < ksym_baseline_count; i++) {
		struct ksym_rec *b = &ksym_baseline[i];
		struct ksym_rec *cur;

		/* Programs are the prog_idr walk's job. They are recorded so the
		 * two views can be reconciled, never compared here, so carrying
		 * them in the baseline only consumes slots. */
		if (b->prog)
			continue;

		cur = find_ksym(ksyms, ksym_count, b);
		if (!cur) {
			bad++;
			pr_warn("anticheat: %s (%px) is gone\n", b->name,
				(void *)b->start);
			continue; /* dropped: reported once, and it cannot return */
		}

		if (cur->end != b->end) {
			bad++;
			pr_warn("anticheat: %s length %lu -> %lu\n", b->name,
				b->end - b->start, cur->end - cur->start);
		} else if (!b->hashed) {
			/* Folded in by the pass below, which runs outside the RCU
			 * section and so cannot hash anything itself. The first scan
			 * that finds the range still where it was establishes the
			 * baseline hash; comparing before that would report every
			 * newly seen region as changed forever. */
			if (cur->hashed) {
				memcpy(b->hash, cur->hash, SHA256_DIGEST_SIZE);
				b->hashed = true;
			}
		} else if (cur->hashed &&
			   memcmp(cur->hash, b->hash, SHA256_DIGEST_SIZE) != 0) {
			bad++;
			pr_warn("anticheat: %s CODE CHANGED\n", b->name);
		}

		ksym_baseline[kept++] = *b;
	}
	ksym_baseline_count = kept;

	/*
	 * Regions that were not there when the baseline was taken -- a trampoline
	 * generated by an attach after this module loaded, say. Without this they
	 * are walked and hashed on every scan and then thrown away, so their bytes
	 * are never compared against anything and rewriting one goes unreported.
	 *
	 * Reported once and folded in, the same as the program pass, so ordinary
	 * attach churn does not repeat every few seconds.
	 */
	for (i = 0; i < ksym_count; i++) {
		struct ksym_rec *cur = &ksyms[i];
		int ret;

		if (cur->prog)
			continue;
		if (find_ksym(ksym_baseline, ksym_baseline_count, cur))
			continue;

		bad++;
		pr_warn("anticheat: new BPF code region %s (%px-%px)\n",
			cur->name, (void *)cur->start, (void *)cur->end);

		ret = reserve_ksym_baseline(ksym_baseline_count + 1);
		if (ret) {
			pr_err_once("anticheat: could not fold in a new BPF code region\n");
			continue;
		}
		ksym_baseline[ksym_baseline_count++] = *cur;
	}

	return bad;
}

static int baseline_ksyms(void)
{
	unsigned long addr = kallsyms_lookup_name_fn("bpf_kallsyms");
	unsigned int i, tramps = 0;
	int ret;

	if (!addr) {
		pr_err("anticheat: bpf_kallsyms not found -- trampolines are unguarded\n");
		return -ENOENT;
	}
	bpf_kallsyms_ptr = (struct list_head *)addr;

	ret = walk_ksyms(true);
	if (ret)
		return ret;

	for (i = 0; i < ksym_count; i++) {
		if (ksyms[i].prog)
			continue;
		tramps++;
		pr_info("anticheat: %-44s %px-%px %*phN\n", ksyms[i].name,
			(void *)ksyms[i].start, (void *)ksyms[i].end,
			8, ksyms[i].hash);
	}

	ret = reserve_ksym_baseline(ksym_count ? ksym_count : 1);
	if (ret)
		return ret;

	if (ksym_count)
		memcpy(ksym_baseline, ksyms, (size_t)ksym_count * sizeof(*ksyms));
	ksym_baseline_count = ksym_count;

	pr_info("anticheat: %u BPF code regions, %u non-program (trampolines/dispatchers) baselined\n",
		ksym_count, tramps);
	return 0;
}

/*
 * Return the JIT and trampoline/dispatcher pages that belong to the
 * anti-cheat, for the Tier 1 seal. Refuse to return anything if a program
 * that is not ours is JITed: bpf_prog_pack shares pages between programs, so
 * sealing the page would also freeze a foreign program's code (and its
 * allocator free space).
 */
unsigned int
ac_guard_va_ranges(struct ac_va_seal_range *out, unsigned int max)
{
	unsigned int i, n = 0;

	for (i = 0; i < baseline_count; i++)
		if (!ac_is_our_prog_name(baseline[i].name))
			return 0;

	for (i = 0; i < baseline_count && n < max; i++) {
		if (!baseline[i].func || !baseline[i].jited_len)
			continue;
		out[n].start = baseline[i].func;
		out[n].end = baseline[i].func + baseline[i].jited_len;
		out[n].kind = AC_REGION_BPF_JIT;
		n++;
	}

	for (i = 0; i < ksym_baseline_count && n < max; i++) {
		if (ksym_baseline[i].prog)
			continue;
		if (ksym_baseline[i].end <= ksym_baseline[i].start)
			continue;
		out[n].start = ksym_baseline[i].start;
		out[n].end = ksym_baseline[i].end;
		out[n].kind = AC_REGION_BPF_TRAMP;
		n++;
	}
	return n;
}

static void compare_with_baseline(s64 scan_us)
{
	unsigned int i, j;
	unsigned int changed = 0, moved = 0, gone = 0, appeared = 0;
	unsigned int kept = 0;
	unsigned int hooks = check_shims();
	unsigned int tramps;

	walk_ksyms(false);
	tramps = compare_ksyms();

	for (i = 0; i < baseline_count; i++) {
		struct prog_rec *b = &baseline[i];
		struct prog_rec *cur = NULL;

		for (j = 0; j < rec_count; j++)
			if (recs[j].id == b->id) {
				cur = &recs[j];
				break;
			}

		if (!cur) {
			/*
			 * Reported once and then dropped. Keeping a tombstone
			 * instead made baseline_count a number that only ever
			 * grew: systemd loads a program per service start, so
			 * after some tens of restarts the array was full of
			 * entries for programs that no longer exist and the
			 * new-program pass below silently stopped running.
			 * An id that is gone cannot match again.
			 */
			gone++;
			pr_warn("anticheat: prog id=%u (%s) is gone\n",
				b->id, b->name);
			continue;
		}

		if (cur->func != b->func) {
			moved++;
			pr_warn("anticheat: prog id=%u (%s) bpf_func moved %px -> %px\n",
				b->id, b->name, (void *)b->func,
				(void *)cur->func);
		}

		if (cur->jited_len != b->jited_len) {
			changed++;
			pr_warn("anticheat: prog id=%u (%s) jited_len %u -> %u\n",
				b->id, b->name, b->jited_len, cur->jited_len);
		} else if (!b->hashed) {
			/* Folded in by the new-program pass below, which runs outside
			 * the RCU section and so cannot hash anything itself. The first
			 * scan that finds the range still where it was establishes the
			 * baseline hash; comparing before that would flag every newly
			 * seen program as changed forever. */
			if (cur->hashed) {
				memcpy(b->hash, cur->hash, SHA256_DIGEST_SIZE);
				b->hashed = true;
			}
		} else if (cur->hashed &&
			   memcmp(cur->hash, b->hash, SHA256_DIGEST_SIZE) != 0) {
			changed++;
			pr_warn("anticheat: prog id=%u (%s) JIT CODE CHANGED\n",
				b->id, b->name);
		}

		baseline[kept++] = *b;
	}
	baseline_count = kept;

	/*
	 * Programs that were not loaded when the baseline was taken. Watching what
	 * gets loaded is the whole of what commercial anti-cheats manage against an
	 * attacker who already has kernel access -- none of them stop the reads
	 * themselves, they enumerate the code that arrived and let a server decide.
	 * On Windows that means digging through PiDDBCacheTable and MmUnloadedDrivers
	 * for traces; prog_idr is the kernel's own primary record, so the same thing
	 * is a walk that is already happening every few seconds.
	 *
	 * Reported once and then folded into the baseline: without that, a program
	 * systemd loaded for one service start would repeat forever, and folding it
	 * in also puts it under the same integrity checks as everything else.
	 */
	for (i = 0; i < rec_count; i++) {
		struct prog_rec *cur = &recs[i];
		bool known = false;
		int ret;

		for (j = 0; j < baseline_count; j++)
			if (baseline[j].id == cur->id) {
				known = true;
				break;
			}
		if (known)
			continue;

		appeared++;
		pr_warn("anticheat: new BPF prog id=%u (%s) type=%u tag=%*phN len=%u at %px\n",
			cur->id, cur->name, cur->type, (int)sizeof(cur->tag),
			cur->tag, cur->jited_len, (void *)cur->func);

		ret = reserve_baseline(baseline_count + 1);
		if (ret) {
			pr_err_once("anticheat: could not fold in a new BPF program\n");
			continue;
		}
		baseline[baseline_count++] = *cur;
	}

	if (changed || moved || gone || hooks || tramps || appeared)
		pr_warn("anticheat: integrity scan: %u changed, %u moved, %u gone, %u hook entr%s, %u tramp, %u new (of %u baselined, %lldus)\n",
			changed, moved, gone, hooks, hooks == 1 ? "y" : "ies",
			tramps, appeared, baseline_count, scan_us);
	else
		/* A clean scan every few seconds would drown dmesg, so only
		 * anomalies are logged at info level or above. */
		pr_debug("anticheat: integrity scan: %u programs unchanged (%lldus)\n",
			 baseline_count, scan_us);
}

static void scan_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(scan_work, scan_work_fn);

static void scan_work_fn(struct work_struct *work)
{
	struct scan_state st = {};
	ktime_t start = ktime_get();

	if (walk_progs(&st) == 0) {
		s64 us = ktime_us_delta(ktime_get(), start);

		compare_with_baseline(us);
	}

	ac_link_check();
	ac_map_integrity_check();
	ac_dkom_scan();
	ac_vdso_scan();

	if (scan_interval_sec)
		schedule_delayed_work(&scan_work, next_scan_delay());
}

static void ebpf_guard_free(void)
{
	kvfree(recs);
	recs = NULL;
	rec_cap = 0;
	rec_count = 0;

	kvfree(baseline);
	baseline = NULL;
	baseline_cap = 0;
	baseline_count = 0;

	kvfree(ksyms);
	ksyms = NULL;
	ksym_cap = 0;
	ksym_count = 0;

	kvfree(ksym_baseline);
	ksym_baseline = NULL;
	ksym_baseline_cap = 0;
	ksym_baseline_count = 0;
}

void ebpf_guard_exit(void)
{
	/*
	 * Must cancel and wait: a work item still queued when the module text
	 * goes away is the classic way to make a module impossible to unload
	 * (or to panic on the next tick).
	 */
	cancel_delayed_work_sync(&scan_work);
	ebpf_guard_free();
}

int ebpf_guard_init(void)
{
	struct scan_state st = { .baselining = true };
	unsigned long addr;
	unsigned int i;
	int ret;

	addr = kallsyms_lookup_name_fn("prog_idr");
	if (!addr) {
		pr_err("anticheat: prog_idr not found\n");
		return -ENOENT;
	}
	prog_idr_ptr = (struct idr *)addr;

	ret = walk_progs(&st);
	if (ret)
		goto err_free;

	for (i = 0; i < rec_count; i++)
		pr_info("anticheat: prog id=%-5u %-16s len=%-6u func=%px page=%lx hash=%*phN\n",
			recs[i].id, recs[i].name, recs[i].jited_len,
			(void *)recs[i].func, recs[i].vpage,
			8, recs[i].hash);

	pr_info("anticheat: %u BPF programs, %u jited, %u baselined\n",
		st.total, st.jited, rec_count);

	report_page_sharing();
	baseline_shims();

	ret = baseline_ksyms();
	if (ret && ret != -ENOENT)
		goto err_free;

	ret = reserve_baseline(rec_count ? rec_count : 1);
	if (ret)
		goto err_free;

	if (rec_count)
		memcpy(baseline, recs, (size_t)rec_count * sizeof(*recs));
	baseline_count = rec_count;

	if (scan_interval_sec) {
		pr_info("anticheat: integrity scan every ~%us (randomized %u-%us)\n",
			scan_interval_sec, scan_interval_sec / 2,
			scan_interval_sec / 2 + scan_interval_sec - 1);
		schedule_delayed_work(&scan_work, next_scan_delay());
	}

	return 0;

err_free:
	ebpf_guard_free();
	return ret;
}
