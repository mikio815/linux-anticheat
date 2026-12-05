/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ANTICHEAT_HYPERCALL_H
#define _ANTICHEAT_HYPERCALL_H

#include <linux/types.h>

/*
 * Minimal KM <-> HV ABI. The HV side is not built yet; this is the contract
 * the KM client is written against. Keep it in sync with the HV header.
 */

#define AC_HC_VERSION 1

#define AC_HC_GET_INFO   0x41430001u
#define AC_HC_SEAL_PAGES 0x41430002u
#define AC_HC_ATTEST     0x41430003u
#define AC_HC_GET_PUBKEY 0x41430004u

#define AC_MAX_SEAL_REGIONS 128

#define AC_HASH_SIZE 32
#define AC_PUBKEY_SIZE 32
#define AC_SIG_SIZE 64
#define AC_NONCE_SIZE 32
#define AC_BOOT_ID_SIZE 16

#define AC_SEAL_FLAG_RX (1u << 0)

#define AC_STATE_FLAG_SEALED (1u << 0)
#define AC_STATE_FLAG_VTD    (1u << 1)

#define AC_REGION_KERNEL_TEXT   1
#define AC_REGION_KERNEL_RODATA 2
#define AC_REGION_MODULE_TEXT   3
#define AC_REGION_BPF_JIT       4
#define AC_REGION_BPF_TRAMP     5
#define AC_REGION_GUARD_DATA    6
#define AC_REGION_LSM_HOOK      7
#define AC_REGION_TEST          255

#define AC_HC_CAP_SEAL   (1ull << 0)
#define AC_HC_CAP_ATTEST (1ull << 1)
#define AC_HC_CAP_SIGN   (1ull << 2)

#define AC_SIG_NONE    0
#define AC_SIG_ED25519 1

struct ac_hv_info {
	__u32 version;
	__u32 max_regions;
	__u32 hash_alg;
	__u32 sig_alg;
	__u64 caps;
	__u32 build_id;
	__u32 reserved;
	char vendor[12];
};

struct ac_seal_desc {
	__u64 gpa;
	__u32 npages;
	__u16 kind;
	__u16 flags;
};

struct ac_seal_req {
	__u32 version;
	__u32 count;
	struct ac_seal_desc descs[AC_MAX_SEAL_REGIONS];
};

struct ac_seal_rec {
	__u64 gpa;
	__u32 npages;
	__u16 kind;
	__u16 flags;
	__u8 hash[AC_HASH_SIZE];
	__u32 hash_valid;
	__u32 reserved;
};

struct ac_state_vector {
	__u32 version;
	__u32 size;
	__u8 boot_id[AC_BOOT_ID_SIZE];
	__u8 nonce[AC_NONCE_SIZE];
	__u64 timestamp_ns;
	__u32 build_id;
	__u32 flags;
	__u64 sealed_pages;
	__u64 ept_violations;
	__u64 dma_faults;
	__u64 dma_sealed_pages;
	__u32 region_count;
	__u32 sig_alg;
	struct ac_seal_rec regions[AC_MAX_SEAL_REGIONS];
	__u8 pubkey[AC_PUBKEY_SIZE];
	__u8 signature[AC_SIG_SIZE];
};

#endif /* _ANTICHEAT_HYPERCALL_H */
