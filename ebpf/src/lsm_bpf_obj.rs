use aya_ebpf::{macros::lsm, programs::LsmContext};

use crate::vmlinux::{bpf_map, bpf_prog};
use crate::{PROTECTED_MAPS, PROTECTED_PROGS};

// security_bpf_map(map, fmode) sits inside bpf_map_new_fd(), and
// security_bpf_prog(prog) inside bpf_prog_new_fd(). Every path that hands out an
// fd for one of these objects goes through there, which is the point: the bpf
// hook could only refuse the commands it knew to look for, and BPF_OBJ_GET was
// not one of them. Once the programs and maps are pinned under /sys/fs/bpf, that
// is an open door -- opening the pin by path yields the same fd that
// BPF_MAP_GET_FD_BY_ID is refused for, and from there the policy the hooks read
// can simply be deleted. No code changes, so nothing the KM hashes moves.
//
// Working from the object rather than the path also avoids having to decide what
// counts as "our" pin: no string comparison, no relative paths, no bind mounts,
// no window between resolving the path and using it.

#[lsm(hook = "bpf_map")]
pub fn bpf_map_fd(ctx: LsmContext) -> i32 {
    match unsafe { try_bpf_map(ctx) } {
        Ok(ret) => ret,
        // fail-open, as with the bpf hook: this fires on every map fd handed out
        // in the system, and an undecidable case must not start denying them.
        Err(_) => 0,
    }
}

// No accumulated-retval read in either hook: it is always 0 here. See lsm_bpf.rs.
unsafe fn try_bpf_map(ctx: LsmContext) -> Result<i32, i64> {
    let map: *const bpf_map = ctx.arg(0);
    if map.is_null() {
        return Ok(0);
    }

    // Copied to the stack first: passing a pointer into a PTR_TO_BTF_ID object
    // as a map key is rejected, because a lookup may write through its key.
    let id = (*map).id;
    if PROTECTED_MAPS.get(&id).is_some() {
        return Ok(-1); // EPERM
    }

    Ok(0)
}

#[lsm(hook = "bpf_prog")]
pub fn bpf_prog_fd(ctx: LsmContext) -> i32 {
    match unsafe { try_bpf_prog(ctx) } {
        Ok(ret) => ret,
        Err(_) => 0,
    }
}

unsafe fn try_bpf_prog(ctx: LsmContext) -> Result<i32, i64> {
    let prog: *const bpf_prog = ctx.arg(0);
    if prog.is_null() {
        return Ok(0);
    }
    let aux = (*prog).aux;
    if aux.is_null() {
        return Ok(0);
    }

    let id = (*aux).id;
    if PROTECTED_PROGS.get(&id).is_some() {
        return Ok(-1); // EPERM
    }

    Ok(0)
}
