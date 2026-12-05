/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ANTICHEAT_H
#define _ANTICHEAT_H

#include <linux/types.h>

#include "hypercall.h"

/*
 * Resolved once at init from a throwaway kprobe (see main.c), because
 * kallsyms_lookup_name() lost its module export in 5.7. Everything that needs
 * an unexported symbol goes through this.
 */
extern unsigned long (*kallsyms_lookup_name_fn)(const char *name);

struct ac_va_seal_range {
	unsigned long start;
	unsigned long end;
	u16 kind;
};

int ebpf_guard_init(void);
void ebpf_guard_exit(void);
unsigned int ac_lsm_shim_count(void);
const char *ac_lsm_shim_name(unsigned int i);
unsigned int ac_guard_va_ranges(struct ac_va_seal_range *out,
				unsigned int max);
bool ac_is_our_prog_name(const char *name);

int ac_hv_init(void);
bool ac_hv_present(void);
int ac_hv_seal(const struct ac_seal_desc *descs, unsigned int count);
int ac_hv_attest(void);

int ac_link_hold_init(void);
void ac_link_hold_exit(void);
bool ac_link_hold_ready(void);
void ac_link_check(void);

int ac_map_integrity_init(void);
void ac_map_integrity_check(void);

int ac_seal_init(void);

int ac_dkom_init(void);
void ac_dkom_exit(void);
void ac_dkom_scan(void);

int ac_vdso_init(void);
void ac_vdso_scan(void);

int ac_vm_init(void);

#endif /* _ANTICHEAT_H */
