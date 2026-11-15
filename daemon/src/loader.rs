use anticheat_common::ProtFlags;
use anyhow::{Context, Result};
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use aya::programs::{loaded_links, Lsm, RawTracePoint};
use aya::{Btf, Ebpf};
use aya_obj::btf::BtfKind;
use log::info;

/// (eBPF function name, LSM hook name = BTF type name).
///
/// The single list of the anti-cheat's LSM programs. The loader derives the
/// FD-guard set from it, so adding a hook here is enough on the userspace side.
/// The kernel module keeps its own copy in `shims[]` -- see the note there.
pub const LSM_HOOKS: &[(&str, &str)] = &[
    ("ptrace_access_check", "ptrace_access_check"),
    ("ptrace_traceme", "ptrace_traceme"),
    ("file_mprotect", "file_mprotect"),
    ("mmap_file", "mmap_file"),
    ("task_kill", "task_kill"),
    ("bpf_map_fd", "bpf_map"),
    ("bpf_prog_fd", "bpf_prog"),
    ("bpf_hook", "bpf"),
];

/// The tracepoint program, which is not an LSM hook and so is not in LSM_HOOKS.
pub const TRACEPOINT_PROG: &str = "sched_process_exec";

/// The hook that guards link FDs. It is attached first so every later link is
/// protected in the same breath as it is created.
const LINK_GUARD: &str = "bpf_hook";

/// Keeps the FD-guard maps alive for as long as the daemon runs. Dropping these
/// closes their FDs; the maps are still referenced by the loaded programs, but
/// holding them here is both cheap and explicit.
pub struct Loaded {
    pub bpf: Ebpf,
    #[allow(dead_code)]
    _protected_maps: BpfHashMap<MapData, u32, ProtFlags>,
    #[allow(dead_code)]
    _protected_progs: BpfHashMap<MapData, u32, ProtFlags>,
    #[allow(dead_code)]
    _protected_links: BpfHashMap<MapData, u32, ProtFlags>,
}

// aya gives &Map no accessor for the MapData every variant wraps. Exhaustive on
// purpose: a variant added upstream should fail the build, not fall through.
fn map_data(map: &Map) -> &MapData {
    match map {
        Map::Array(d)
        | Map::BloomFilter(d)
        | Map::CpuMap(d)
        | Map::DevMap(d)
        | Map::DevMapHash(d)
        | Map::HashMap(d)
        | Map::LpmTrie(d)
        | Map::LruHashMap(d)
        | Map::PerCpuArray(d)
        | Map::PerCpuHashMap(d)
        | Map::PerCpuLruHashMap(d)
        | Map::PerfEventArray(d)
        | Map::ProgramArray(d)
        | Map::Queue(d)
        | Map::RingBuf(d)
        | Map::SockHash(d)
        | Map::SockMap(d)
        | Map::SkStorage(d)
        | Map::Stack(d)
        | Map::StackTraceMap(d)
        | Map::Unsupported(d)
        | Map::XskMap(d) => d,
    }
}

fn program_id(bpf: &Ebpf, name: &str) -> Result<u32> {
    bpf.program(name)
        .with_context(|| format!("{name} not found"))?
        .info()
        .map(|info| info.id())
        .with_context(|| format!("{name} has no info"))
}

/// Insert the kernel link ID of `prog_id` into the link guard.
///
/// loaded_links() goes through BPF_LINK_GET_FD_BY_ID. Once the link guard is
/// live it refuses that command for links already in PROTECTED_LINKS, so the
/// walk skips those and still finds the one that was just created.
fn protect_link(
    protected_links: &mut BpfHashMap<MapData, u32, ProtFlags>,
    prog_id: u32,
) -> Result<()> {
    let mut found = false;

    for link in loaded_links().flatten() {
        if link.program_id() != prog_id {
            continue;
        }

        protected_links
            .insert(link.id(), ProtFlags::present(), 0)
            .with_context(|| format!("could not fd-guard link id={}", link.id()))?;
        info!("link id={} protected (prog {})", link.id(), prog_id);
        found = true;
    }

    if !found {
        anyhow::bail!("no link found for prog id={prog_id}");
    }
    Ok(())
}

pub fn load(obj_bytes: &'static [u8]) -> Result<Loaded> {
    let btf = Btf::from_sys_fs().context("BTF not available")?;

    let mut bpf = Ebpf::load(obj_bytes)?;

    // Ids of every map the object defines, read from our own fds before any is
    // taken out. Matching names in a system-wide walk let maps someone else
    // created under our names fill PROTECTED_MAPS ahead of the real ones.
    let our_map_ids = bpf
        .maps()
        .map(|(name, map)| -> Result<(String, u32)> {
            Ok((name.to_owned(), map_data(map).info()?.id()))
        })
        .collect::<Result<Vec<_>>>()?;

    // Tell the bpf hook which attach targets are ours before it goes live. It
    // is attached after every program is loaded, so this cannot deny our own
    // loads; it only keeps a later LSM load from attaching to our hooks.
    {
        let mut guarded: BpfHashMap<_, u32, ProtFlags> = BpfHashMap::try_from(
            bpf.map_mut("GUARDED_ATTACH_IDS")
                .context("GUARDED_ATTACH_IDS missing")?,
        )?;
        for (_, hook_name) in LSM_HOOKS {
            let id = btf
                .id_by_type_name_kind(&format!("bpf_lsm_{hook_name}"), BtfKind::Func)
                .with_context(|| format!("bpf_lsm_{hook_name} not in vmlinux BTF"))?;
            guarded.insert(id, ProtFlags::present(), 0)?;
        }
    }

    // Load everything before attaching anything. The guard hooks must not be
    // live while their protection sets are empty: a root process can enumerate
    // BPF ids and race BPF_*_GET_FD_BY_ID (or BPF_LINK_DETACH) in that window.
    for (prog_name, hook_name) in LSM_HOOKS {
        let lsm: &mut Lsm = bpf
            .program_mut(prog_name)
            .with_context(|| format!("{prog_name} not found"))?
            .try_into()?;
        lsm.load(hook_name, &btf)?;
    }

    let exec: &mut RawTracePoint = bpf
        .program_mut(TRACEPOINT_PROG)
        .context("sched_process_exec not found")?
        .try_into()?;
    exec.load()?;

    let mut our_prog_ids: Vec<u32> = LSM_HOOKS
        .iter()
        .map(|(prog_name, _)| program_id(&bpf, prog_name))
        .collect::<Result<Vec<_>>>()?;
    our_prog_ids.push(program_id(&bpf, TRACEPOINT_PROG)?);

    // Fill the map/prog guard sets before either guard hook is attached. Taking
    // the maps out of Ebpf and keeping them in Loaded holds their FDs for the
    // daemon's lifetime.
    let mut protected_maps: BpfHashMap<MapData, u32, ProtFlags> = BpfHashMap::try_from(
        bpf.take_map("PROTECTED_MAPS")
            .context("PROTECTED_MAPS missing")?,
    )?;
    for (name, id) in &our_map_ids {
        protected_maps
            .insert(*id, ProtFlags::present(), 0)
            .with_context(|| format!("could not fd-guard map {name} (id={id})"))?;
        info!("map id={} protected ({})", id, name);
    }

    let mut protected_progs: BpfHashMap<MapData, u32, ProtFlags> = BpfHashMap::try_from(
        bpf.take_map("PROTECTED_PROGS")
            .context("PROTECTED_PROGS missing")?,
    )?;
    for id in &our_prog_ids {
        protected_progs
            .insert(*id, ProtFlags::present(), 0)
            .with_context(|| format!("could not fd-guard prog id={id}"))?;
        info!("prog id={} protected", id);
    }

    let mut protected_links: BpfHashMap<MapData, u32, ProtFlags> = BpfHashMap::try_from(
        bpf.take_map("PROTECTED_LINKS")
            .context("PROTECTED_LINKS missing")?,
    )?;

    // Attach the link guard first. Every subsequent link is inserted into
    // PROTECTED_LINKS immediately after attach, so the only unprotected window
    // is this hook's own link between attach() and the walk below. The KM's
    // bpf_link_put watch is the backstop for that one.
    let link_guard_id = program_id(&bpf, LINK_GUARD)?;
    {
        let guard: &mut Lsm = bpf
            .program_mut(LINK_GUARD)
            .with_context(|| format!("{LINK_GUARD} not found"))?
            .try_into()?;
        guard.attach()?;
    }
    protect_link(&mut protected_links, link_guard_id)?;

    for (prog_name, _) in LSM_HOOKS {
        if *prog_name == LINK_GUARD {
            continue;
        }

        let prog_id = program_id(&bpf, prog_name)?;
        let lsm: &mut Lsm = bpf
            .program_mut(prog_name)
            .with_context(|| format!("{prog_name} not found"))?
            .try_into()?;
        lsm.attach()?;
        protect_link(&mut protected_links, prog_id)?;
    }

    let exec_id = program_id(&bpf, TRACEPOINT_PROG)?;
    {
        let exec: &mut RawTracePoint = bpf
            .program_mut(TRACEPOINT_PROG)
            .context("sched_process_exec not found")?
            .try_into()?;
        exec.attach(TRACEPOINT_PROG)?;
    }
    protect_link(&mut protected_links, exec_id)?;

    Ok(Loaded {
        bpf,
        _protected_maps: protected_maps,
        _protected_progs: protected_progs,
        _protected_links: protected_links,
    })
}
