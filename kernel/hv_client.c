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
#include <linux/gfp.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/stop_machine.h>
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

struct seal_work {
	struct ac_seal_req *req;
	int ret;
};

/* stop_machine callback: run the same SEAL_PAGES request on every CPU, so
 * each vCPU applies the seal to its own EPT before the guest resumes. */
static int ac_hv_seal_cpu(void *data)
{
	struct seal_work *w = data;
	u64 ret;

	ret = ac_vmcall(AC_HC_SEAL_PAGES, virt_to_phys(w->req),
			sizeof(*w->req), 0);
	if ((s64)ret < 0)
		WRITE_ONCE(w->ret, (int)ret);
	return 0;
}

int ac_hv_seal(const struct ac_seal_desc *descs, unsigned int count)
{
	struct ac_seal_req *req;
	struct seal_work work = {};
	int ret;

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
	work.req = req;

	ret = stop_machine(ac_hv_seal_cpu, &work, NULL);
	if (ret)
		work.ret = ret;
	else
		ret = READ_ONCE(work.ret);

	kfree(req);
	return ret;
}

/*
 * The state vector is 7376 bytes, so use one physically contiguous order-1
 * allocation; kmalloc() does not guarantee that for a multi-page buffer.
 */
int ac_hv_attest(void)
{
	struct ac_state_vector *v;
	unsigned int i;
	u64 ret;

	if (!ac_hv_found)
		return -ENODEV;

	v = (void *)__get_free_pages(GFP_KERNEL | __GFP_ZERO, 1);
	if (!v)
		return -ENOMEM;

	ret = ac_vmcall(AC_HC_ATTEST, virt_to_phys(v), sizeof(*v), 0);
	if ((s64)ret < 0) {
		pr_err("anticheat: HV ATTEST failed: %lld\n", (s64)ret);
		free_pages((unsigned long)v, 1);
		return (int)ret;
	}

	pr_info("anticheat: HV attest: sealed_pages=%llu ept_violations=%llu dma_sealed_pages=%llu regions=%u flags=%x\n",
		v->sealed_pages, v->ept_violations, v->dma_sealed_pages,
		v->region_count, v->flags);
	pr_info("anticheat: boot_id=%16phN timestamp_ns=%llu nonce=%16phN\n",
		v->boot_id, v->timestamp_ns, v->nonce);
	pr_info("anticheat: sig_alg=%u pubkey=%8phN signature=%8phN\n",
		v->sig_alg, v->pubkey, v->signature);
	for (i = 0; i < v->region_count && i < 8; i++) {
		pr_info("anticheat: seal[%u] gpa=0x%llx npages=%u kind=%u hash_valid=%u hash=%8phN\n",
			i, v->regions[i].gpa, v->regions[i].npages,
			v->regions[i].kind, v->regions[i].hash_valid,
			v->regions[i].hash);
	}

	free_pages((unsigned long)v, 1);
	return 0;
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
