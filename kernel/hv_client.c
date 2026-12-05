// SPDX-License-Identifier: GPL-2.0
/*
 * KM side of the hypercall ABI.
 *
 * The HV is not built yet. This client detects it by CPUID, logs its
 * capabilities, and refuses to issue calls when the self-HV signature is
 * absent. That keeps the module safe on a normal KVM guest, where leaf
 * 0x40000000 says "KVMKVMKVM".
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <asm/cpuid/api.h>
#include <asm/io.h>

#include "anticheat.h"
#include "hypercall.h"

#define AC_CPUID_LEAF     0x40010000
#define AC_CPUID_FALLBACK 0x40000000

static bool ac_hv_found;
static struct ac_hv_info ac_hv_info;

static u64 ac_vmcall(u64 cmd, u64 a0, u64 a1, u64 a2)
{
	u64 ret;

	asm volatile("vmcall"
		     : "=a"(ret)
		     : "a"(cmd), "b"(a0), "c"(a1), "d"(a2)
		     : "memory");
	return ret;
}

bool ac_hv_present(void)
{
	return ac_hv_found;
}

int ac_hv_seal(const struct ac_seal_desc *descs, unsigned int count)
{
	struct ac_seal_req *req;
	u64 ret;

	if (!ac_hv_found)
		return -ENODEV;
	if (!count || count > AC_MAX_SEAL_REGIONS)
		return -EINVAL;

	req = kmalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	req->version = AC_HC_VERSION;
	req->count = count;
	memcpy(req->descs, descs, count * sizeof(*descs));

	ret = ac_vmcall(AC_HC_SEAL_PAGES, virt_to_phys(req), sizeof(*req), 0);
	kfree(req);

	return (s64)ret < 0 ? (int)ret : 0;
}

int ac_hv_init(void)
{
	struct ac_hv_info *info;
	u32 eax, ebx, ecx, edx;
	char vendor[13] = {};
	u64 ret;

	cpuid_count(AC_CPUID_LEAF, 0, &eax, &ebx, &ecx, &edx);
	memcpy(vendor, &ebx, 4);
	memcpy(vendor + 4, &ecx, 4);
	memcpy(vendor + 8, &edx, 4);

	if (memcmp(vendor, "ACAntiCheat", 11) != 0) {
		/* Compatibility with an HV that used the old leaf. */
		cpuid_count(AC_CPUID_FALLBACK, 0, &eax, &ebx, &ecx, &edx);
		memcpy(vendor, &ebx, 4);
		memcpy(vendor + 4, &ecx, 4);
		memcpy(vendor + 8, &edx, 4);
	}

	if (memcmp(vendor, "ACAntiCheat", 11) != 0) {
		pr_info("anticheat: self HV not present (CPUID vendor=%s)\n",
			vendor);
		return 0;
	}

	info = kmalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return -ENOMEM;

	memset(info, 0, sizeof(*info));
	ret = ac_vmcall(AC_HC_GET_INFO, virt_to_phys(info), sizeof(*info), 0);
	if ((s64)ret < 0) {
		pr_err("anticheat: HV GET_INFO failed: %lld\n", (s64)ret);
		kfree(info);
		return 0;
	}

	memcpy(&ac_hv_info, info, sizeof(*info));
	kfree(info);

	ac_hv_found = true;
	pr_info("anticheat: self HV present: version=%u max_regions=%u caps=%llx build=%u\n",
		ac_hv_info.version, ac_hv_info.max_regions,
		(unsigned long long)ac_hv_info.caps, ac_hv_info.build_id);

	return 0;
}
