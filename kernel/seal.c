// SPDX-License-Identifier: GPL-2.0
/*
 * Collect the static ranges the HV should seal and pass them over the
 * hypercall ABI. Physical addresses are guest-physical addresses; slow
 * virt_to_phys() handles direct-map, kernel-image and vmalloc/module pages.
 */

#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/version.h>
#include <asm/pgtable_types.h>

#include "anticheat.h"
#include "hypercall.h"

static struct ac_seal_desc descs[AC_MAX_SEAL_REGIONS];
static unsigned int desc_count;

static bool seal_lab;
module_param(seal_lab, bool, 0444);
MODULE_PARM_DESC(seal_lab, "seal all kernel .text/rodata (lab only, unsafe)");

static unsigned long ac_virt_to_phys(unsigned long addr)
{
	phys_addr_t phys = slow_virt_to_phys((void *)addr);

	return (unsigned long)phys;
}

static bool ac_page_covered(unsigned long phys)
{
	unsigned int i;

	for (i = 0; i < desc_count; i++) {
		u64 start = descs[i].gpa;
		u64 end = start + (u64)descs[i].npages * PAGE_SIZE;

		if (phys >= start && phys < end)
			return true;
	}
	return false;
}

static void ac_add_range(unsigned long start, unsigned long end, u16 kind)
{
	unsigned long addr;

	start &= PAGE_MASK;
	end = PAGE_ALIGN(end);

	for (addr = start; addr < end; addr += PAGE_SIZE) {
		unsigned long phys = ac_virt_to_phys(addr);
		struct ac_seal_desc *d;

		if (!phys) {
			pr_warn_ratelimited("anticheat: cannot translate %lx for seal\n",
					    addr);
			continue;
		}

		/* Keep overlapping LSM/dispatch pages from being counted twice. */
		if (ac_page_covered(phys))
			continue;

		if (desc_count) {
			d = &descs[desc_count - 1];
			if (d->kind == kind &&
			    d->gpa + (u64)d->npages * PAGE_SIZE == phys) {
				d->npages++;
				continue;
			}
		}

		if (desc_count >= AC_MAX_SEAL_REGIONS) {
			pr_warn("anticheat: seal region table full\n");
			return;
		}

		d = &descs[desc_count++];
		d->gpa = phys;
		d->npages = 1;
		d->kind = kind;
		d->flags = AC_SEAL_FLAG_RX;
	}
}

static void collect_symbol_range(const char *start_name, const char *end_name,
				 u16 kind)
{
	unsigned long start = kallsyms_lookup_name_fn(start_name);
	unsigned long end = kallsyms_lookup_name_fn(end_name);

	if (!start || !end || end <= start) {
		pr_warn("anticheat: cannot resolve %s/%s for seal\n",
			start_name, end_name);
		return;
	}

	ac_add_range(start, end, kind);
}

static void collect_module_text(void)
{
	void *base;
	unsigned int size;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
	base = THIS_MODULE->mem[MOD_TEXT].base;
	size = THIS_MODULE->mem[MOD_TEXT].size;
#else
	base = THIS_MODULE->core_layout.base;
	size = THIS_MODULE->core_layout.text_size;
#endif

	if (!base || !size) {
		pr_warn("anticheat: cannot find module text range\n");
		return;
	}

	ac_add_range((unsigned long)base, (unsigned long)base + size,
		  AC_REGION_MODULE_TEXT);
}

/* Tier 1: the fentry sites that enter the anti-cheat's BPF LSM programs.
 * Page granularity: a 4 KiB page may hold other functions too. */
static void collect_lsm_hook_pages(void)
{
	unsigned int i, n = ac_lsm_shim_count();

	for (i = 0; i < n; i++) {
		const char *name = ac_lsm_shim_name(i);
		unsigned long addr;

		if (!name)
			continue;
		addr = kallsyms_lookup_name_fn(name);
		if (!addr) {
			pr_warn("anticheat: cannot resolve %s for LSM seal\n",
				name);
			continue;
		}
		ac_add_range(addr & PAGE_MASK,
			     (addr & PAGE_MASK) + PAGE_SIZE,
			     AC_REGION_LSM_HOOK);
	}
}

/* Tier 1b: the JIT/trampoline pages. The guard returns nothing if a BPF
 * program that is not ours shares the pack. */
static void collect_bpf_code_pages(void)
{
	struct ac_va_seal_range ranges[64];
	unsigned int i, n = ac_guard_va_ranges(ranges,
					      ARRAY_SIZE(ranges));

	if (!n) {
		pr_warn("anticheat: JIT/trampoline seal skipped (foreign BPF or empty baseline)\n");
		return;
	}
	for (i = 0; i < n; i++)
		ac_add_range(ranges[i].start, ranges[i].end, ranges[i].kind);
}

int ac_seal_init(void)
{
	unsigned int i, pages = 0;
	int ret;

	desc_count = 0;

	/* Tier 0: the KM's own text. It stays R+X and is pinned below. */
	collect_module_text();

	/* Tier 1: BPF LSM fentry pages. Only after every link is held. */
	if (ac_link_hold_ready()) {
		collect_lsm_hook_pages();
		collect_bpf_code_pages();
	} else {
		pr_info("anticheat: eBPF hooks not all held; Tier 1 seal skipped\n");
	}

	/* Optional broad .text/rodata seal for lab testing. */
	if (seal_lab) {
		pr_warn("anticheat: seal_lab=1: sealing all kernel .text/rodata (test only)\n");
		collect_symbol_range("_stext", "_etext",
				     AC_REGION_KERNEL_TEXT);
		collect_symbol_range("__start_rodata", "__end_rodata",
				     AC_REGION_KERNEL_RODATA);
	}

	for (i = 0; i < desc_count; i++)
		pages += descs[i].npages;

	pr_info("anticheat: seal candidates: %u regions, %u pages\n",
		desc_count, pages);

	if (!desc_count)
		return 0;

	if (!ac_hv_present()) {
		pr_info("anticheat: self HV not present; seal skipped\n");
		return 0;
	}

	ret = ac_hv_seal(descs, desc_count);
	if (ret) {
		pr_err("anticheat: HV seal failed: %d\n", ret);
		return 0;
	}

	pr_info("anticheat: HV seal ok (%u regions, %u pages)\n",
		desc_count, pages);
	ac_hv_attest();

	/*
	 * A sealed page must never be freed and reused as writable memory.
	 * Keep this module resident until reboot; rmmod is not part of the
	 * post-seal lifecycle.
	 */
	__module_get(THIS_MODULE);
	pr_info("anticheat: module pinned after seal\n");

	return 0;
}
