# link_stub (test only)

`link_stub.c` creates nine raw-tracepoint `bpf_link` objects whose program
names match `kernel/link_hold.c`'s expected anti-cheat names. It is a
**rejection test** for the link guard: the eight names that should be LSM
programs are loaded as raw tracepoint programs, so the guard must refuse
them.

It is not an anti-cheat loader and must not be used in production.

Build and run in the initramfs:

```bash
gcc -O2 -Wall -o link_stub link_stub.c
# in the initramfs, before insmod anticheat.ko:
/mnt/hv/link_stub &
sleep 3
insmod /anticheat.ko
```

Expected with the current guard:

```
link_stub: 9 links ready
anticheat: rejecting link id=1 prog=ptrace_access_c type=17 attach=0/?
...
anticheat: rejecting link id=8 prog=bpf_hook type=17 attach=0/?
anticheat: held 1 links
anticheat: seal candidates: 1 regions, 4 pages
anticheat: HV attest: sealed_pages=4 ... regions=1
```

The ninth (`sched_process_e`) is a legitimate raw-tracepoint program, so it
is held; the eight LSM-named links are rejected and Tier 1 is skipped. Tier 0
(the KM's own text) is still sealed, so the failure is fail-safe rather than
fail-open.
