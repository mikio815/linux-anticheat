#include <Uefi.h>
#include <Protocol/PciIo.h>

#define AC_HC_GET_INFO   0x41430001ULL
#define AC_HC_SEAL_PAGES 0x41430002ULL
#define AC_HC_ATTEST     0x41430003ULL
#define AC_HC_GET_PUBKEY 0x41430004ULL

#define AC_MAX_SEAL_REGIONS 128
#define AC_REGION_TEST 255

struct ac_hv_info {
	UINT32 version;
	UINT32 max_regions;
	UINT32 hash_alg;
	UINT32 sig_alg;
	UINT64 caps;
	UINT32 build_id;
	UINT32 reserved;
	char vendor[12];
};

struct ac_seal_desc {
	UINT64 gpa;
	UINT32 npages;
	UINT16 kind;
	UINT16 flags;
};

struct ac_seal_req {
	UINT32 version;
	UINT32 count;
	struct ac_seal_desc descs[AC_MAX_SEAL_REGIONS];
};

struct ac_seal_rec {
	UINT64 gpa;
	UINT32 npages;
	UINT16 kind;
	UINT16 flags;
	UINT8 hash[32];
	UINT32 hash_valid;
	UINT32 reserved;
};

struct ac_state_vector {
	UINT32 version;
	UINT32 size;
	UINT8 boot_id[16];
	UINT8 nonce[32];
	UINT64 timestamp_ns;
	UINT32 build_id;
	UINT32 flags;
	UINT64 sealed_pages;
	UINT64 ept_violations;
	UINT64 dma_faults;
	UINT64 dma_sealed_pages;
	UINT32 region_count;
	UINT32 sig_alg;
	struct ac_seal_rec regions[AC_MAX_SEAL_REGIONS];
	UINT8 pubkey[32];
	UINT8 signature[64];
};

static UINT8 info_buf[256] __attribute__((aligned(8)));
static struct ac_seal_req seal_req __attribute__((aligned(16)));
static struct ac_state_vector state __attribute__((aligned(16)));

volatile UINT64 ac_pf_addr;
volatile UINT8 ac_pf_hit;

extern char ac_pf_entry[];
extern void ac_denied_write(void *p, UINT64 v);

/*
 * The faulting instruction is the first instruction of ac_denied_write
 * (48 89 37 = mov %rsi,(%rdi)), so the handler skips exactly 3 bytes.
 * R9-R11 are caller-saved and safe to clobber at a function entry.
 */
__asm__(
	".text\n"
	".globl ac_pf_entry\n"
	"ac_pf_entry:\n"
	"	movq %cr2, %r11\n"
	"	movq ac_pf_addr(%rip), %r10\n"
	"	cmpq %r10, %r11\n"
	"	jne 1f\n"
	"	leaq 8(%rsp), %r10\n"
	"	movq (%r10), %r11\n"
	"	leaq ac_denied_write(%rip), %r9\n"
	"	cmpq %r9, %r11\n"
	"	jne 1f\n"
	"	addq $3, (%r10)\n"
	"	movb $1, ac_pf_hit(%rip)\n"
	"	addq $8, %rsp\n"
	"	iretq\n"
	"1:\n"
	"	movb $2, ac_pf_hit(%rip)\n"
	"2:\n"
	"	cli\n"
	"	hlt\n"
	"	jmp 2b\n"
);

__asm__(
	".text\n"
	".globl ac_denied_write\n"
	"ac_denied_write:\n"
	"	.byte 0x48,0x89,0x37\n"
	"	ret\n"
);

static void
out (EFI_SYSTEM_TABLE *st, CHAR16 *s)
{
	st->ConOut->OutputString (st->ConOut, s);
}

static void
put_hex (EFI_SYSTEM_TABLE *st, UINT64 v)
{
	CHAR16 buf[19];
	int i;

	buf[0] = L'0';
	buf[1] = L'x';
	for (i = 0; i < 16; i++) {
		UINT8 nib = (v >> ((15 - i) * 4)) & 0xf;
		buf[2 + i] = nib < 10 ? L'0' + nib : L'a' + nib - 10;
	}
	buf[18] = 0;
	out (st, buf);
}

static void
put_ascii (EFI_SYSTEM_TABLE *st, const char *s)
{
	CHAR16 buf[64];
	int i;

	for (i = 0; i < 63 && s[i]; i++)
		buf[i] = (CHAR16)(unsigned char)s[i];
	buf[i] = 0;
	out (st, buf);
}

static void
cpuid (UINT32 leaf, UINT32 *a, UINT32 *b, UINT32 *c, UINT32 *d)
{
	__asm__ __volatile__("cpuid"
			     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
			     : "a"(leaf), "c"(0));
}

static UINT64
vmcall (UINT64 cmd, UINT64 a0, UINT64 a1)
{
	UINT64 ret;

	__asm__ __volatile__("vmcall"
			     : "=a"(ret)
			     : "a"(cmd), "b"(a0), "c"(a1)
			     : "memory");
	return ret;
}

struct idt_gate {
	UINT16 off_low;
	UINT16 sel;
	UINT8 ist;
	UINT8 attr;
	UINT16 off_mid;
	UINT32 off_high;
	UINT32 reserved;
} __attribute__((packed));

struct idt_reg {
	UINT16 limit;
	UINT64 base;
} __attribute__((packed));

static struct idt_gate saved_pf_gate;
static struct idt_gate *idt_base;

static void
install_pf_handler (void)
{
	struct idt_reg idtr;
	struct idt_gate g;
	UINT64 h = (UINT64)(UINTN)ac_pf_entry;
	UINT64 flags;

	__asm__ __volatile__("sidt %0" : "=m"(idtr));
	idt_base = (struct idt_gate *)(UINTN)idtr.base;
	saved_pf_gate = idt_base[14];
	g = saved_pf_gate;
	g.off_low = h & 0xffff;
	g.off_mid = (h >> 16) & 0xffff;
	g.off_high = (h >> 32) & 0xffffffff;
	__asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
	idt_base[14] = g;
	__asm__ __volatile__("pushq %0; popfq" :: "r"(flags) : "memory", "cc");
}

static void
restore_pf_handler (void)
{
	UINT64 flags;

	__asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
	idt_base[14] = saved_pf_gate;
	__asm__ __volatile__("pushq %0; popfq" :: "r"(flags) : "memory", "cc");
}

static void
print_state (EFI_SYSTEM_TABLE *st, const char *tag)
{
	out (st, L"  ");
	put_ascii (st, tag);
	out (st, L": version=");
	put_hex (st, state.version);
	out (st, L" size=");
	put_hex (st, state.size);
	out (st, L" sig_alg=");
	put_hex (st, state.sig_alg);
	out (st, L" sealed_pages=");
	put_hex (st, state.sealed_pages);
	out (st, L" ept_violations=");
	put_hex (st, state.ept_violations);
	out (st, L" dma_sealed_pages=");
	put_hex (st, state.dma_sealed_pages);
	out (st, L" regions=");
	put_hex (st, state.region_count);
	out (st, L"\r\n");
	out (st, L"    boot_id=");
	put_hex (st, *(UINT64 *)state.boot_id);
	out (st, L" ");
	put_hex (st, *(UINT64 *)(state.boot_id + 8));
	out (st, L" nonce=");
	put_hex (st, *(UINT64 *)state.nonce);
	out (st, L" ");
	put_hex (st, *(UINT64 *)(state.nonce + 8));
	out (st, L"\r\n    timestamp_ns=");
	put_hex (st, state.timestamp_ns);
	out (st, L" flags=");
	put_hex (st, state.flags);
	out (st, L" pubkey=");
	put_hex (st, *(UINT64 *)state.pubkey);
	out (st, L" ");
	put_hex (st, *(UINT64 *)(state.pubkey + 8));
	out (st, L"\r\n    sig=");
	put_hex (st, *(UINT64 *)state.signature);
	out (st, L" ");
	put_hex (st, *(UINT64 *)(state.signature + 8));
	out (st, L"\r\n");
	if (state.region_count) {
		out (st, L"    region0: gpa=");
		put_hex (st, state.regions[0].gpa);
		out (st, L" npages=");
		put_hex (st, state.regions[0].npages);
		out (st, L" kind=");
		put_hex (st, state.regions[0].kind);
		out (st, L" hash_valid=");
		put_hex (st, state.regions[0].hash_valid);
		out (st, L" hash=");
		put_hex (st, *(UINT64 *)state.regions[0].hash);
		out (st, L" ");
		put_hex (st, *(UINT64 *)(state.regions[0].hash + 8));
		out (st, L"\r\n");
	}
}

static EFI_GUID pci_io_guid = EFI_PCI_IO_PROTOCOL_GUID;
static UINT64 edu_src __attribute__((aligned(8))) = 0xfeedfacedeadbeefULL;

static EFI_PCI_IO_PROTOCOL *
edu_find (EFI_SYSTEM_TABLE *st)
{
	EFI_HANDLE *handles = NULL;
	EFI_PCI_IO_PROTOCOL *pciio = NULL;
	EFI_STATUS s;
	UINTN count = 0, i;
	UINT16 vendor, device;

	s = st->BootServices->LocateHandleBuffer (ByProtocol, &pci_io_guid, NULL,
						  &count, &handles);
	if (EFI_ERROR (s))
		return NULL;

	for (i = 0; i < count; i++) {
		EFI_PCI_IO_PROTOCOL *p;

		s = st->BootServices->HandleProtocol (handles[i], &pci_io_guid,
						      (void **)&p);
		if (EFI_ERROR (s))
			continue;
		vendor = device = 0;
		p->Pci.Read (p, EfiPciIoWidthUint16, 0, 1, &vendor);
		p->Pci.Read (p, EfiPciIoWidthUint16, 2, 1, &device);
		if (vendor == 0x1234 && device == 0x11e8) {
			pciio = p;
			break;
		}
	}
	st->BootServices->FreePool (handles);
	return pciio;
}

/* One edu DMA transfer. dir=0: memory -> device buffer, dir=1: buffer -> memory. */
static BOOLEAN
edu_dma (EFI_SYSTEM_TABLE *st, EFI_PCI_IO_PROTOCOL *pciio, UINT64 src,
	 UINT64 dst, UINT64 cnt, UINT64 dir, UINT64 *cmd_out)
{
	UINT64 supports = 0, attrs, cmd, cmdval = 1;
	UINTN i;
	EFI_STATUS s;

	s = pciio->Attributes (pciio, EfiPciIoAttributeOperationSupported, 0,
			       &supports);
	attrs = supports & (EFI_PCI_IO_ATTRIBUTE_MEMORY |
			    EFI_PCI_IO_ATTRIBUTE_BUS_MASTER);
	pciio->Attributes (pciio, EfiPciIoAttributeOperationEnable, attrs,
			   NULL);

	pciio->Mem.Write (pciio, EfiPciIoWidthUint64, 0, 0x80, 1, &src);
	pciio->Mem.Write (pciio, EfiPciIoWidthUint64, 0, 0x88, 1, &dst);
	pciio->Mem.Write (pciio, EfiPciIoWidthUint64, 0, 0x90, 1, &cnt);
	cmd = 0x1 | (dir ? 0x2 : 0);
	pciio->Mem.Write (pciio, EfiPciIoWidthUint64, 0, 0x98, 1, &cmd);

	for (i = 0; i < 1000; i++) {
		st->BootServices->Stall (1000);
		pciio->Mem.Read (pciio, EfiPciIoWidthUint64, 0, 0x98, 1,
				 &cmdval);
		if (!(cmdval & 1))
			break;
	}
	if (cmd_out)
		*cmd_out = cmdval;
	return !EFI_ERROR (s);
}

EFI_STATUS
EFIAPI
efi_main (EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
	UINT32 a, b, c, d;
	char vendor[13] = {};
	UINT64 ret;
	UINT32 *p = (UINT32 *)info_buf;
	EFI_PHYSICAL_ADDRESS page_addr = 0;
	volatile UINT64 *page;
	UINT8 pubkey[32] = {};
	UINTN i;
	UINT64 before, after;

	(void)image;
	out (st, L"hvtest: CPUID 0x40010000\r\n");
	cpuid (0x40010000, &a, &b, &c, &d);
	st->BootServices->CopyMem (vendor, &b, 4);
	st->BootServices->CopyMem (vendor + 4, &c, 4);
	st->BootServices->CopyMem (vendor + 8, &d, 4);
	out (st, L"  vendor=");
	put_ascii (st, vendor);
	out (st, L"\r\n  eax=");
	put_hex (st, a);
	out (st, L"\r\n");

	out (st, L"hvtest: VMCALL GET_INFO\r\n");
	ret = vmcall (AC_HC_GET_INFO, (UINT64)(UINTN)info_buf,
		      sizeof (info_buf));
	out (st, L"  ret=");
	put_hex (st, ret);
	if (ret == 0) {
		out (st, L" version=");
		put_hex (st, p[0]);
		out (st, L" max_regions=");
		put_hex (st, p[1]);
		out (st, L" sig_alg=");
		put_hex (st, p[3]);
		out (st, L" caps=");
		put_hex (st, *(UINT64 *)(info_buf + 16));
		out (st, L" build=");
		put_hex (st, p[6]);
		out (st, L" vendor=");
		put_ascii (st, (char *)(info_buf + 32));
	}
	out (st, L"\r\n");

	if (st->BootServices->AllocatePages (AllocateAnyPages, EfiLoaderData, 1,
					     &page_addr) != EFI_SUCCESS) {
		out (st, L"hvtest: AllocatePages failed\r\n");
		for (;;)
			__asm__ __volatile__("pause");
	}
	page = (volatile UINT64 *)(UINTN)page_addr;
	for (i = 0; i < 512; i++)
		page[i] = 0x1122334455667788ULL;

	out (st, L"hvtest: SEAL_PAGES gpa=");
	put_hex (st, (UINT64)page_addr);
	out (st, L" page=");
	put_hex (st, *page);
	out (st, L"\r\n");

	seal_req.version = 1;
	seal_req.count = 1;
	seal_req.descs[0].gpa = (UINT64)page_addr;
	seal_req.descs[0].npages = 1;
	seal_req.descs[0].kind = AC_REGION_TEST;
	seal_req.descs[0].flags = 0;
	ret = vmcall (AC_HC_SEAL_PAGES, (UINT64)(UINTN)&seal_req,
		      sizeof (seal_req));
	out (st, L"  ret=");
	put_hex (st, ret);
	out (st, L"\r\n");

	out (st, L"hvtest: ATTEST before write\r\n");
	state.version = 0;
	state.size = 0;
	for (i = 0; i < 32; i++)
		state.nonce[i] = (UINT8)(0xa0 + i);
	ret = vmcall (AC_HC_ATTEST, (UINT64)(UINTN)&state, sizeof (state));
	out (st, L"  ret=");
	put_hex (st, ret);
	out (st, L" sizeof(state)=");
	put_hex (st, sizeof (state));
	out (st, L"\r\n");
	if (ret == 0)
		print_state (st, "before");

	out (st, L"hvtest: VMCALL GET_PUBKEY\r\n");
	ret = vmcall (AC_HC_GET_PUBKEY, (UINT64)(UINTN)pubkey,
		      sizeof (pubkey));
	out (st, L"  ret=");
	put_hex (st, ret);
	if (ret == 0) {
		UINT8 match = 1;
		UINTN j;

		for (j = 0; j < 32; j++)
			if (pubkey[j] != state.pubkey[j])
				match = 0;
		out (st, L" pubkey=");
		put_hex (st, *(UINT64 *)pubkey);
		out (st, L" ");
		put_hex (st, *(UINT64 *)(pubkey + 8));
		out (st, L" match=");
		put_hex (st, match);
	}
	out (st, L"\r\n");

	install_pf_handler ();
	ac_pf_addr = (UINT64)page_addr;
	ac_pf_hit = 0;
	before = *page;
	ac_denied_write ((void *)page, 0xdeadbeefcafebabeULL);
	ac_denied_write ((void *)page, 0xfeedfacecafebeefULL);
	after = *page;
	restore_pf_handler ();

	out (st, L"hvtest: denied writes\r\n");
	out (st, L"  pf_hit=");
	put_hex (st, ac_pf_hit);
	out (st, L" before=");
	put_hex (st, before);
	out (st, L" after=");
	put_hex (st, after);
	out (st, L" unchanged=");
	put_hex (st, before == after);
	out (st, L"\r\n");

	out (st, L"hvtest: edu DMA to sealed page\r\n");
	{
		EFI_PCI_IO_PROTOCOL *edu = edu_find (st);
		UINT64 cmd1 = 0, cmd2 = 0;
		UINT64 before_dma = *page, after_dma;

		if (!edu) {
			out (st, L"  edu device not found; skipped\r\n");
		} else {
			out (st, L"  src=");
			put_hex (st, (UINT64)(UINTN)&edu_src);
			out (st, L" dst=");
			put_hex (st, (UINT64)page_addr);
			out (st, L"\r\n");
			edu_dma (st, edu, (UINT64)(UINTN)&edu_src, 0x40000,
				 8, 0, &cmd1);
			edu_dma (st, edu, 0x40000, (UINT64)page_addr, 8, 1,
				 &cmd2);
			st->BootServices->Stall (300 * 1000);
			after_dma = *page;
			out (st, L"  cmd1=");
			put_hex (st, cmd1);
			out (st, L" cmd2=");
			put_hex (st, cmd2);
			out (st, L" before=");
			put_hex (st, before_dma);
			out (st, L" after=");
			put_hex (st, after_dma);
			out (st, L" changed=");
			put_hex (st, before_dma != after_dma);
			out (st, L"\r\n");
		}
	}

	out (st, L"hvtest: ATTEST after write\r\n");
	state.version = 0;
	state.size = 0;
	for (i = 0; i < 32; i++)
		state.nonce[i] = (UINT8)(0xa0 + i);
	ret = vmcall (AC_HC_ATTEST, (UINT64)(UINTN)&state, sizeof (state));
	out (st, L"  ret=");
	put_hex (st, ret);
	out (st, L"\r\n");
	if (ret == 0)
		print_state (st, "after");

	out (st, L"hvtest: done\r\n");
	for (;;)
		__asm__ __volatile__("pause");
	return EFI_SUCCESS;
}
