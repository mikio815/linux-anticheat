# BitVisor fork

Upstream: <https://github.com/matsu/bitvisor>  
Pinned base: `a6a2c2a` (2026-09-18, "pci, drivers: avoid 32-bit access to Command Register")

The working fork lives on `km-dev` at `~/bitvisor`, branch `anticheat/hv`.

## Patch series

The anticheat repository stores the BitVisor changes as patches, not as a
vendored tree.

| Patch | Purpose |
|---|---|
| `0001` | Build with `-std=gnu11` for GCC 15 |
| `0002` | Keep the ACPI DMAR signature until the re-find |
| `0003` | CPUID leaf `0x40010000` / `0x40010001` and VMCALL `GET_INFO` |
| `0004` | EPT page seal, violation counter, guest #PF |
| `0005` | VT-d I/O page-table exclusion for sealed pages |
| `0006` | SHA-256 of sealed regions in `ATTEST` |
| `0007` | Idempotent repeated `SEAL_PAGES` requests |
| `0008` | Boot ID, nonce, timestamp, and flags in the state vector |
| `0009` | Ephemeral Ed25519 signature and `GET_PUBKEY` |

The ABI is defined in `kernel/hypercall.h` and mirrored in
`core/x86/anticheat.h` in the fork.

## Build

```bash
cd ~/bitvisor
git switch anticheat/hv
cp defconfig.tmpl defconfig   # or use the existing .config
# set CONFIG_DISABLE_VTD=n and CONFIG_VTD_TRANS=y
make clean
make -j2
cd boot/uefi-loader && make
```

The build needs `lld` for the UEFI loader. GCC 15 needs `-std=gnu11` (patch
`0001`).

## Patch workflow

After changing the fork branch:

```bash
git -C ~/bitvisor fetch origin
git -C ~/bitvisor rebase origin/master
./hypervisor/sync-patches.sh
git add hypervisor/patches
git commit -m "bitvisor: refresh patches"
```

Keep one logical change per commit. Push the fork branch to a private remote
for backup if one is available; the patch series in this repository is the
reproducible copy.

## UEFI test app

`tests/hvtest.c` is a small UEFI application that exercises CPUID, the
VMCALL interface, EPT sealing, and VT-d exclusion. Build it with the EDK2
headers used by `boot/uefi-loader`:

```bash
clang -nostdinc -O -ffreestanding -fno-builtin -fno-stack-protector \
  -fno-strict-aliasing -fno-PIE -target x86_64-unknown-windows \
  -mno-red-zone -mno-sse \
  -I$HOME/bitvisor/edk2/MdePkg/Include/X64 \
  -I$HOME/bitvisor/edk2/MdePkg/Include -c hvtest.c -o hvtest.o
clang -nostdlib -fuse-ld=lld -Wl,-dll -Wl,-nodefaultlib \
  -target x86_64-unknown-windows -Wl,-entry:efi_main \
  -Wl,-subsystem:efi_application -o hvtest.efi hvtest.o
llvm-strip hvtest.efi
```

Put `hvtest.efi` on the FAT image and run it from `startup.nsh` after
`loadvmm.efi`.
