// SPDX-License-Identifier: GPL-2.0
/*
 * Structural integrity of the anti-cheat's BPF maps.
 *
 * Contents are not checked: PROTECTED_PROCS and friends are updated at
 * runtime by design. What must not change is the map's type and geometry,
 * because those are what the BPF programs and the HV-side assumptions were
 * built against.
 */

#include <linux/bpf.h>
#include <linux/idr.h>
#include <linux/kernel.h>
#include <linux/rcupdate.h>
#include <linux/string.h>

#include "anticheat.h"

#define AC_MAX_MAPS 16

struct map_base {
	u32 id;
	char name[BPF_OBJ_NAME_LEN];
	u32 map_type;
	u32 key_size;
	u32 value_size;
	u32 max_entries;
	u32 map_flags;
};

static struct map_base bases[AC_MAX_MAPS];
static unsigned int base_count;
static struct idr *map_idr_ptr;

static const char *const our_maps[] = {
	"EVENTS",
	"PROTECTED_PROCS",
	"PROTECTED_TGIDS",
	"MONITOR_TGIDS",
	"WATCH_TGIDS",
	"PROTECTED_LINKS",
	"PROTECTED_PROGS",
	"GUARDED_ATTACH_IDS",
	"PROTECTED_MAPS",
	"MAP_FULL_REPORTED",
};

static bool is_our_map(const char *name)
{
	unsigned int i;

	/*
	 * BPF object names are capped at BPF_OBJ_NAME_LEN - 1, so the two
	 * longest names are truncated in the kernel ("GUARDED_ATTACH_" and
	 * "MAP_FULL_REPORTE"). Compare only the prefix the kernel kept.
	 */
	for (i = 0; i < ARRAY_SIZE(our_maps); i++)
		if (!strncmp(name, our_maps[i], BPF_OBJ_NAME_LEN - 1))
			return true;
	return false;
}

static int find_base_by_id(u32 id)
{
	unsigned int i;

	for (i = 0; i < base_count; i++)
		if (bases[i].id == id)
			return i;
	return -1;
}

static int find_base_by_name(const char *name)
{
	unsigned int i;

	for (i = 0; i < base_count; i++)
		if (!strcmp(bases[i].name, name))
			return i;
	return -1;
}

struct map_walk {
	bool checking;
	bool seen[AC_MAX_MAPS];
};

static int map_cb(int id, void *p, void *data)
{
	struct bpf_map *map = p;
	struct map_walk *walk = data;
	struct map_base *b;
	int idx;

	if (!map)
		return 0;

	if (!walk->checking) {
		if (!is_our_map(map->name))
			return 0;
		if (find_base_by_name(map->name) >= 0) {
			pr_warn("anticheat: duplicate map name %s\n", map->name);
			return 0;
		}
		if (base_count >= AC_MAX_MAPS) {
			pr_warn_ratelimited("anticheat: map baseline full\n");
			return 0;
		}

		b = &bases[base_count++];
		b->id = map->id;
		strscpy(b->name, map->name, sizeof(b->name));
		b->map_type = map->map_type;
		b->key_size = map->key_size;
		b->value_size = map->value_size;
		b->max_entries = map->max_entries;
		b->map_flags = map->map_flags;
		return 0;
	}

	idx = find_base_by_id(map->id);
	if (idx >= 0) {
		b = &bases[idx];
		walk->seen[idx] = true;
		if (b->map_type != map->map_type ||
		    b->key_size != map->key_size ||
		    b->value_size != map->value_size ||
		    b->max_entries != map->max_entries ||
		    b->map_flags != map->map_flags)
			pr_warn("anticheat: map %s id=%u geometry changed\n",
				b->name, b->id);
		return 0;
	}

	if (is_our_map(map->name))
		pr_warn("anticheat: unexpected map with our name: %s id=%u\n",
			map->name, map->id);
	return 0;
}

int ac_map_integrity_init(void)
{
	unsigned long addr = kallsyms_lookup_name_fn("map_idr");
	struct map_walk walk = {};
	unsigned int i;

	if (!addr) {
		pr_warn("anticheat: map_idr not found\n");
		return -ENOENT;
	}

	map_idr_ptr = (struct idr *)addr;
	base_count = 0;

	rcu_read_lock();
	idr_for_each(map_idr_ptr, map_cb, &walk);
	rcu_read_unlock();

	pr_info("anticheat: baselined %u maps\n", base_count);
	for (i = 0; i < base_count; i++)
		pr_info("anticheat: map %-18s id=%u type=%u key=%u value=%u max=%u\n",
			bases[i].name, bases[i].id, bases[i].map_type,
			bases[i].key_size, bases[i].value_size,
			bases[i].max_entries);

	if (!base_count)
		pr_warn("anticheat: no anti-cheat maps found; load eBPF first\n");

	return 0;
}

void ac_map_integrity_check(void)
{
	struct map_walk walk = { .checking = true };
	unsigned int i;

	if (!map_idr_ptr || !base_count)
		return;

	rcu_read_lock();
	idr_for_each(map_idr_ptr, map_cb, &walk);
	rcu_read_unlock();

	for (i = 0; i < base_count; i++)
		if (!walk.seen[i])
			pr_warn("anticheat: map %s id=%u is gone\n",
				bases[i].name, bases[i].id);
}
