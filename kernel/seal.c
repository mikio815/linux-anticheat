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

static unsigned long ac_virt_to_phys(unsigned long addr)
{
	phys_addr_t phys = slow_virt_to_phys((void *)addr);

	return (unsigned long)phys;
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

int ac_seal_init(void)
{
	unsigned int i, pages = 0;
	int ret;

	desc_count = 0;

	collect_symbol_range("_stext", "_etext", AC_REGION_KERNEL_TEXT);
	collect_symbol_range("__start_rodata", "__end_rodata",
			     AC_REGION_KERNEL_RODATA);
	collect_module_text();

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

	/*
	 * Sealing .text before the hooks are attached makes them impossible to
	 * attach afterwards. Require every expected link to be held first.
	 */
	if (!ac_link_hold_ready()) {
		pr_warn("anticheat: eBPF hooks are not all held; seal skipped\n");
		return 0;
	}

	ret = ac_hv_seal(descs, desc_count);
	if (ret) {
		pr_err("anticheat: HV seal failed: %d\n", ret);
		return 0;
	}

	pr_info("anticheat: HV seal ok (%u regions, %u pages)\n",
		desc_count, pages);

	/*
	 * A sealed page must never be freed and reused as writable memory.
	 * Keep this module resident until reboot; rmmod is not part of the
	 * post-seal lifecycle.
	 */
	__module_get(THIS_MODULE);
	pr_info("anticheat: module pinned after seal\n");

	return 0;
}
