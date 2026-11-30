/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#pragma once

#include "common.h"
#include "static_data.h"

DECLARE_CONFIG(bool, enable_conntrack_dir_accounting, "Enable per flow (conntrack) per-direction statistics")

/*
 * Connection tracking per-direction accounting.
 * Implemented as side maps keyed by the same tuple as the CT maps.
 *
 * As for CT maps, the same packets can be accounted by two entries at the same time:
 * 1. a TUPLE_F_SERVICE entry and the CT_EGRESS/CT_INGRESS one of the post-DNAT flow;
 * 2. a TUPLE_F_IN and a TUPLE_F_OUT entry for pod-to-pod traffic within the same
 *    node, with RX and TX swapped.
 */

struct ct_stats {
	__u64		rx_packets;
	__u64		rx_bytes;
	__u64		tx_packets;
	__u64		tx_bytes;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_tcp6 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv6_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_any6 __section_maps_btf;

static __always_inline void *
get_ct_stats_map6(const struct ipv6_ct_tuple *tuple)
{
	if (!CONFIG(enable_conntrack_dir_accounting))
		return NULL;

	if (tuple->nexthdr == IPPROTO_TCP)
		return &cilium_global_ct_stats_tcp6;

	return &cilium_global_ct_stats_any6;
}

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_tcp4 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct ipv4_ct_tuple);
	__type(value, struct ct_stats);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__uint(max_entries, CT_DEFAULT_MAX_ENTRIES);
	__uint(map_flags, LRU_MEM_FLAVOR);
} cilium_global_ct_stats_any4 __section_maps_btf;

static __always_inline void *
get_ct_stats_map4(const struct ipv4_ct_tuple *tuple)
{
	if (!CONFIG(enable_conntrack_dir_accounting))
		return NULL;

	if (tuple->nexthdr == IPPROTO_TCP)
		return &cilium_global_ct_stats_tcp4;

	return &cilium_global_ct_stats_any4;
}

/**
 * Add bytes to the stats for the given direction.
 * @value: Pointer to the ct_stats structure to update.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
__ct_stats_add(struct ct_stats *value, __u64 bytes, enum ct_dir dir)
{
	if (dir == CT_INGRESS) {
		__sync_fetch_and_add(&value->rx_packets, 1);
		__sync_fetch_and_add(&value->rx_bytes, bytes);
	} else if (dir == CT_EGRESS || dir == CT_SERVICE) {
		__sync_fetch_and_add(&value->tx_packets, 1);
		__sync_fetch_and_add(&value->tx_bytes, bytes);
	}
}

/**
 * Create a new stats entry for the given tuple and direction.
 * @map: Pointer to the BPF map.
 * @tuple: Pointer to the connection tracking tuple.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
ct_stats_create(const void *map, const void *tuple, __u64 bytes, enum ct_dir dir)
{
	struct ct_stats newval = {};

	if (!CONFIG(enable_conntrack_dir_accounting) || !map)
		return;

	__ct_stats_add(&newval, bytes, dir);
	map_update_elem(map, tuple, &newval, BPF_ANY);
}

/*
 * Update the stats for the given tuple and direction.
 * If the entry does not exist (LRU eviction occurred), ignore it.
 * @map: Pointer to the BPF map.
 * @tuple: Pointer to the connection tracking tuple.
 * @bytes: Number of bytes to add.
 * @dir: Direction of the traffic (CT_INGRESS, CT_EGRESS, or CT_SERVICE).
 */
static __always_inline void
ct_stats_update(const void *map, const void *tuple, __u64 bytes, enum ct_dir dir)
{
	struct ct_stats *value;

	if (!CONFIG(enable_conntrack_dir_accounting) || !map)
		return;

	value = map_lookup_elem(map, tuple);
	if (value)
		__ct_stats_add(value, bytes, dir);
}
