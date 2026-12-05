#include <Uefi.h>

#define AC_HC_GET_INFO 0x41430001ULL

static UINT8 info_buf[256] __attribute__((aligned(8)));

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

EFI_STATUS
EFIAPI
efi_main (EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
	UINT32 a, b, c, d;
	char vendor[13] = {};
	UINT64 ret;
	UINT32 *p = (UINT32 *)info_buf;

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

	out (st, L"\r\nhvtest: VMCALL GET_INFO\r\n");
	ret = vmcall (AC_HC_GET_INFO, (UINT64)(UINTN)info_buf,
		      sizeof (info_buf));
	out (st, L"  ret=");
	put_hex (st, ret);
	if (ret == 0) {
		out (st, L" version=");
		put_hex (st, p[0]);
		out (st, L" max_regions=");
		put_hex (st, p[1]);
		out (st, L" caps=");
		put_hex (st, *(UINT64 *)(info_buf + 16));
		out (st, L" build=");
		put_hex (st, p[6]);
		out (st, L" vendor=");
		put_ascii (st, (char *)(info_buf + 32));
	}
	out (st, L"\r\nhvtest: done\r\n");

	for (;;)
		;
	return EFI_SUCCESS;
}
