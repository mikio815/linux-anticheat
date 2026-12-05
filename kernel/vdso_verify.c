// SPDX-License-Identifier: GPL-2.0
/*
 * VDSO integrity.
 *
 * Every process maps the same kernel VDSO image read-only. A speed hack or
 * a hiding trick has to change that image (shared or per-mm), so a periodic
 * hash of each 64-bit process's [vdso] mapping catches it. The baseline is
 * taken from the process that loads this module.
 */

#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <crypto/sha2.h>
#include <asm/mmu.h>
#include <asm/thread_info.h>
#include <asm/vdso.h>

#include "anticheat.h"

#define AC_VDSO_MAX_PAGES 8
#define AC_VDSO_MAX_TASKS 512

static u8 ac_vdso_hash[SHA256_DIGEST_SIZE];
static unsigned long ac_vdso_size;
static const struct vdso_image *ac_vdso_image;
static bool ac_vdso_ready;

static int ac_vdso_hash_mm(struct mm_struct *mm, unsigned long addr,
			   unsigned long size, u8 out[SHA256_DIGEST_SIZE])
{
	struct page *pages[AC_VDSO_MAX_PAGES];
	struct sha256_ctx ctx;
	int npages = DIV_ROUND_UP(size, PAGE_SIZE);
	int locked = 1;
	int ret, i;

	if (!npages || npages > AC_VDSO_MAX_PAGES)
		return -EINVAL;

	mmap_read_lock(mm);
	ret = get_user_pages_remote(mm, addr, npages, 0, pages, &locked);
	if (locked)
		mmap_read_unlock(mm);
	if (ret != npages) {
		for (i = 0; i < ret; i++)
			put_page(pages[i]);
		return ret < 0 ? ret : -EFAULT;
	}

	sha256_init(&ctx);
	for (i = 0; i < npages; i++) {
		void *p = kmap_local_page(pages[i]);

		sha256_update(&ctx, p, PAGE_SIZE);
		kunmap_local(p);
	}
	sha256_final(&ctx, out);

	for (i = 0; i < npages; i++)
		put_page(pages[i]);
	return 0;
}

static void ac_vdso_report(struct task_struct *task, const char *what)
{
	char comm[TASK_COMM_LEN];

	get_task_comm(comm, task);
	pr_warn("anticheat: VDSO %s: pid=%d tgid=%d comm=%s\n",
		what, task->pid, task->tgid, comm);
}

static bool ac_vdso_check_task(struct task_struct *task)
{
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	const struct vdso_image *img;
	unsigned long addr;
	bool writable = false;
	bool small = false;
	u8 hash[SHA256_DIGEST_SIZE];
	int ret;

	if (READ_ONCE(task->flags) & PF_EXITING)
		return false;

	mm = get_task_mm(task);
	if (!mm)
		return false;

	if (READ_ONCE(task->flags) & PF_EXITING)
		goto out;

	img = mm->context.vdso_image;
	if (!img || !mm->context.vdso)
		goto out;

	if (ac_vdso_image && img != ac_vdso_image) {
		ac_vdso_report(task, "image changed");
		goto out;
	}

	if (img->size != ac_vdso_size) {
		ac_vdso_report(task, "size changed");
		goto out;
	}

	addr = (unsigned long)mm->context.vdso;
	mmap_read_lock(mm);
	vma = find_vma(mm, addr);
	if (vma && vma->vm_start == addr) {
		if (vma->vm_flags & VM_WRITE)
			writable = true;
		if (vma->vm_end - vma->vm_start < ac_vdso_size)
			small = true;
	}
	mmap_read_unlock(mm);

	if (small)
		ac_vdso_report(task, "mapping too small");
	if (writable)
		ac_vdso_report(task, "mapping is writable");

	ret = ac_vdso_hash_mm(mm, addr, ac_vdso_size, hash);
	mmput(mm);
	if (ret == 0 && memcmp(hash, ac_vdso_hash, sizeof(hash)) != 0)
		return true;
	return false;

out:
	mmput(mm);
	return false;
}

int ac_vdso_init(void)
{
	struct mm_struct *mm;
	const struct vdso_image *img;

	ac_vdso_image =
		(const struct vdso_image *)kallsyms_lookup_name_fn("vdso_image_64");
	if (!ac_vdso_image)
		pr_warn("anticheat: vdso_image_64 not found; checking size only\n");

	mm = get_task_mm(current);
	if (!mm) {
		pr_warn("anticheat: no mm for VDSO baseline\n");
		return -ENODEV;
	}

	img = mm->context.vdso_image;
	if (!img || !mm->context.vdso || !img->size) {
		pr_warn("anticheat: no VDSO mapping for baseline\n");
		mmput(mm);
		return -ENODEV;
	}
	if (ac_vdso_image && img != ac_vdso_image) {
		pr_warn("anticheat: loader does not use vdso_image_64\n");
		mmput(mm);
		return -ENODEV;
	}
	if (!ac_vdso_image)
		ac_vdso_image = img;
	if (img->size > AC_VDSO_MAX_PAGES * PAGE_SIZE) {
		pr_warn("anticheat: VDSO image too large: %lu\n", img->size);
		mmput(mm);
		return -EINVAL;
	}

	ac_vdso_size = img->size;
	if (ac_vdso_hash_mm(mm, (unsigned long)mm->context.vdso,
			    ac_vdso_size, ac_vdso_hash) != 0) {
		pr_warn("anticheat: failed to hash VDSO baseline\n");
		mmput(mm);
		return -EIO;
	}
	mmput(mm);

	ac_vdso_ready = true;
	pr_info("anticheat: VDSO baseline: %lu bytes hash=%*phN\n",
		ac_vdso_size, 8, ac_vdso_hash);
	return 0;
}

void ac_vdso_scan(void)
{
	struct task_struct **tasks;
	struct task_struct *task;
	unsigned int n = 0, i;
	unsigned int mismatches = 0;
	pid_t first_pid = 0;
	char first_comm[TASK_COMM_LEN] = {};

	if (!ac_vdso_ready)
		return;

	tasks = kcalloc(AC_VDSO_MAX_TASKS, sizeof(*tasks), GFP_KERNEL);
	if (!tasks)
		return;

	rcu_read_lock();
	for_each_process(task) {
		if (n >= AC_VDSO_MAX_TASKS)
			break;
		if (task->flags & PF_KTHREAD)
			continue;
		if (task->pid != task->tgid)
			continue;
		if (test_tsk_thread_flag(task, TIF_ADDR32))
			continue;
		get_task_struct(task);
		tasks[n++] = task;
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		if (ac_vdso_check_task(tasks[i])) {
			if (!first_pid) {
				first_pid = tasks[i]->pid;
				get_task_comm(first_comm, tasks[i]);
			}
			mismatches++;
		}
		put_task_struct(tasks[i]);
	}
	kfree(tasks);

	if (mismatches)
		pr_warn("anticheat: VDSO hash mismatch on %u process(es), first pid=%d comm=%s\n",
			mismatches, first_pid, first_comm);
}
