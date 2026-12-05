// SPDX-License-Identifier: GPL-2.0
/*
 * DKOM detection.
 *
 * The kernel's task_struct->tasks list is the authority for "which processes
 * exist"; a rootkit hides a process by unlinking it. A second list is kept by
 * this module and updated on fork/exit, so a task present in one list and not
 * the other is visible even when the kernel list has been edited.
 *
 * The snapshot taken at module load is trusted; DKOM completed before that
 * point is outside the window.
 */

#include <linux/hash.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "anticheat.h"

#define AC_DKOM_BITS 10
#define AC_DKOM_SIZE (1 << AC_DKOM_BITS)
#define AC_DKOM_MISSES 2
#define AC_DKOM_REPORTS 16

struct ac_dkom_entry {
	struct hlist_node node;
	struct task_struct *task;
	u64 seen;
	u8 misses;
	bool reported;
};

static struct hlist_head ac_dkom_table[AC_DKOM_SIZE];
static DEFINE_SPINLOCK(ac_dkom_lock);
static u64 ac_dkom_gen;
static atomic_t ac_dkom_count = ATOMIC_INIT(0);
static bool ac_dkom_active;

static struct ac_dkom_entry *ac_dkom_find(struct task_struct *task)
{
	struct ac_dkom_entry *e;
	unsigned int bucket = hash_ptr(task, AC_DKOM_BITS);

	hlist_for_each_entry(e, &ac_dkom_table[bucket], node)
		if (e->task == task)
			return e;
	return NULL;
}

static void ac_dkom_add(struct task_struct *task, gfp_t gfp)
{
	struct ac_dkom_entry *e;
	unsigned long flags;
	unsigned int bucket = hash_ptr(task, AC_DKOM_BITS);

	e = kmalloc(sizeof(*e), gfp);
	if (!e)
		return;

	spin_lock_irqsave(&ac_dkom_lock, flags);
	if (ac_dkom_find(task)) {
		spin_unlock_irqrestore(&ac_dkom_lock, flags);
		kfree(e);
		return;
	}

	get_task_struct(task);
	e->task = task;
	e->seen = 0;
	e->misses = 0;
	e->reported = false;
	hlist_add_head(&e->node, &ac_dkom_table[bucket]);
	atomic_inc(&ac_dkom_count);
	spin_unlock_irqrestore(&ac_dkom_lock, flags);
}

static void ac_dkom_del(struct task_struct *task)
{
	struct ac_dkom_entry *e;
	unsigned long flags;

	spin_lock_irqsave(&ac_dkom_lock, flags);
	e = ac_dkom_find(task);
	if (e) {
		hlist_del(&e->node);
		atomic_dec(&ac_dkom_count);
	}
	spin_unlock_irqrestore(&ac_dkom_lock, flags);

	if (e) {
		put_task_struct(task);
		kfree(e);
	}
}

static int ac_copy_process_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct task_struct *task = (struct task_struct *)regs_return_value(regs);

	if (!IS_ERR_OR_NULL(task))
		ac_dkom_add(task, GFP_ATOMIC);
	return 0;
}

static struct kretprobe ac_copy_process_kretprobe = {
	.kp.symbol_name = "copy_process",
	.handler = ac_copy_process_ret,
	.maxactive = 64,
};

static int ac_do_exit_pre(struct kprobe *p, struct pt_regs *regs)
{
	ac_dkom_del(current);
	return 0;
}

static struct kprobe ac_do_exit_kprobe = {
	.symbol_name = "do_exit",
	.pre_handler = ac_do_exit_pre,
};

void ac_dkom_scan(void)
{
	struct {
		pid_t pid;
		pid_t tgid;
		char comm[TASK_COMM_LEN];
	} reports[AC_DKOM_REPORTS];
	struct task_struct *task;
	struct ac_dkom_entry *e;
	struct hlist_node *tmp;
	HLIST_HEAD(free_list);
	unsigned long flags;
	unsigned int nreports = 0;
	unsigned int nhidden = 0;
	u64 gen;
	int i;

	if (!ac_dkom_active)
		return;

	spin_lock_irqsave(&ac_dkom_lock, flags);
	gen = ++ac_dkom_gen;
	spin_unlock_irqrestore(&ac_dkom_lock, flags);

	rcu_read_lock();
	for_each_process(task) {
		spin_lock_irqsave(&ac_dkom_lock, flags);
		e = ac_dkom_find(task);
		if (e) {
			e->seen = gen;
			e->misses = 0;
			e->reported = false;
		}
		spin_unlock_irqrestore(&ac_dkom_lock, flags);

		if (!e)
			ac_dkom_add(task, GFP_ATOMIC);
	}
	rcu_read_unlock();

	spin_lock_irqsave(&ac_dkom_lock, flags);
	for (i = 0; i < AC_DKOM_SIZE; i++) {
		hlist_for_each_entry_safe(e, tmp, &ac_dkom_table[i], node) {
			if (e->seen == gen)
				continue;

			if (READ_ONCE(e->task->flags) & PF_EXITING) {
				hlist_del(&e->node);
				atomic_dec(&ac_dkom_count);
				hlist_add_head(&e->node, &free_list);
				continue;
			}

			if (++e->misses < AC_DKOM_MISSES || e->reported)
				continue;

			e->reported = true;
			nhidden++;
			if (nreports < AC_DKOM_REPORTS) {
				reports[nreports].pid = e->task->pid;
				reports[nreports].tgid = e->task->tgid;
				memcpy(reports[nreports].comm, e->task->comm,
				       TASK_COMM_LEN);
				nreports++;
			}
		}
	}
	spin_unlock_irqrestore(&ac_dkom_lock, flags);

	hlist_for_each_entry_safe(e, tmp, &free_list, node) {
		put_task_struct(e->task);
		kfree(e);
	}

	for (i = 0; i < nreports; i++)
		pr_warn("anticheat: DKOM suspected: pid=%d tgid=%d comm=%s hidden from task list\n",
			reports[i].pid, reports[i].tgid, reports[i].comm);

	if (nhidden > nreports)
		pr_warn("anticheat: DKOM suspected: %u more hidden task(s)\n",
			nhidden - nreports);
}

int ac_dkom_init(void)
{
	struct task_struct *task;
	int ret;

	rcu_read_lock();
	for_each_process(task)
		ac_dkom_add(task, GFP_ATOMIC);
	rcu_read_unlock();

	ac_dkom_active = true;

	ret = register_kretprobe(&ac_copy_process_kretprobe);
	if (ret)
		pr_warn("anticheat: copy_process kretprobe failed: %d\n", ret);

	ret = register_kprobe(&ac_do_exit_kprobe);
	if (ret)
		pr_warn("anticheat: do_exit kprobe failed: %d\n", ret);

	pr_info("anticheat: DKOM monitor: %d tasks\n",
		atomic_read(&ac_dkom_count));
	return 0;
}

void ac_dkom_exit(void)
{
	struct ac_dkom_entry *e;
	struct hlist_node *tmp;
	HLIST_HEAD(free_list);
	unsigned long flags;
	int i;

	ac_dkom_active = false;
	unregister_kprobe(&ac_do_exit_kprobe);
	unregister_kretprobe(&ac_copy_process_kretprobe);

	spin_lock_irqsave(&ac_dkom_lock, flags);
	for (i = 0; i < AC_DKOM_SIZE; i++) {
		hlist_for_each_entry_safe(e, tmp, &ac_dkom_table[i], node) {
			hlist_del(&e->node);
			hlist_add_head(&e->node, &free_list);
		}
	}
	atomic_set(&ac_dkom_count, 0);
	spin_unlock_irqrestore(&ac_dkom_lock, flags);

	hlist_for_each_entry_safe(e, tmp, &free_list, node) {
		put_task_struct(e->task);
		kfree(e);
	}
}
