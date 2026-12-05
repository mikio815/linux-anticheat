// SPDX-License-Identifier: GPL-2.0
/*
 * L3 detection: report whether the guest runs under the self HV or an
 * external hypervisor, and record TSC jitter as raw data. Nothing here
 * bans or blocks; the server decides what the data means.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/string.h>
#include <asm/cpuid/api.h>
#include <asm/tsc.h>

#include "anticheat.h"

#define AC_CPUID_HYPERVISOR 0x40000000
#define AC_CPUID_SELF_HV    0x40010000
#define AC_TSC_SAMPLES      128
#define AC_TSC_CLAMP        1000000ULL

static bool ac_vm_external;
static u64 ac_tsc_variance;

static void ac_read_vendor(u32 leaf, char vendor[13])
{
	u32 eax, ebx, ecx, edx;

	cpuid_count(leaf, 0, &eax, &ebx, &ecx, &edx);
	memcpy(vendor, &ebx, 4);
	memcpy(vendor + 4, &ecx, 4);
	memcpy(vendor + 8, &edx, 4);
	vendor[12] = '\0';
}

static u64 ac_tsc_jitter(void)
{
	u64 diffs[AC_TSC_SAMPLES];
	u64 sum = 0, mean, sum_sq = 0;
	u64 prev, cur, d;
	int i;

	prev = rdtsc_ordered();
	for (i = 0; i < AC_TSC_SAMPLES; i++) {
		cur = rdtsc_ordered();
		d = cur - prev;
		if (d > AC_TSC_CLAMP)
			d = AC_TSC_CLAMP;
		diffs[i] = d;
		sum += d;
		prev = cur;
	}

	mean = sum / AC_TSC_SAMPLES;
	for (i = 0; i < AC_TSC_SAMPLES; i++) {
		d = diffs[i] > mean ? diffs[i] - mean : mean - diffs[i];
		sum_sq += d * d;
	}

	return sum_sq / AC_TSC_SAMPLES;
}

int ac_vm_init(void)
{
	char vendor[13] = {};
	u32 eax, ebx, ecx, edx;
	bool hv_bit;

	cpuid_count(1, 0, &eax, &ebx, &ecx, &edx);
	hv_bit = !!(ecx & (1u << 31));

	if (!hv_bit) {
		pr_info("anticheat: no hypervisor present\n");
		return 0;
	}

	if (ac_hv_present()) {
		ac_read_vendor(AC_CPUID_SELF_HV, vendor);
		pr_info("anticheat: self HV present (vendor=%s)\n", vendor);
	} else {
		ac_read_vendor(AC_CPUID_HYPERVISOR, vendor);
		ac_vm_external = true;
		pr_warn("anticheat: external hypervisor detected: %s\n", vendor);
	}

	ac_tsc_variance = ac_tsc_jitter();
	pr_info("anticheat: TSC jitter variance=%llu external=%u\n",
		ac_tsc_variance, ac_vm_external);

	return 0;
}
