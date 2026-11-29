#ifndef DARLING_PURGEABLE_H
#define DARLING_PURGEABLE_H
// x86Sim: APFS purgeable marks, as the iOS simulator's FileProvider reads them back. A File Provider marks a file it
// materialized purgeable (evictable): fileproviderd in the simulator asks the host (sim2host sim_markPurgeable:flags:
// syncRoot:, host/fpsim2host) or marks it itself (fsctl APFSIOC_MARK_PURGEABLE, misc/fsctl.c). Nothing purges here;
// the mark is kept in the "user.com.apple.x86sim.purgeable" xattr: { u64 mark, u64 sync root id } (8 bytes: the mark
// only, as older builds wrote it). It is read back by
// - getattrlist ATTR_CMNEXT_EXT_FLAGS: EF_IS_PURGEABLE (and EF_IS_SYNC_ROOT for a sync root directory);
// - fsctl APFSIOC_GET_PURGEABLE_FLAGS (u64 flags) and APFSIOC_GET_PURGEABLE_INFO (struct below).
// fileproviderd took a file without them for one it may not evict: evictItem answered nonEvictable -2008 ("Should not
// proceed with eviction due to content policy prevention") where Apple's simulator evicts at once.
// What a mark becomes, measured on the Mac (APFS, macOS 27): fileproviderd's mark 0x<gencount>00030904 with the domain
// root as sync root reads back as flags 0x4904 and info { 0x4904, 0, atime ns, gencount, sync root id, allocated size }.
// The mark's low 16 bits are the flags (0x4 data, 0x100 File Provider, 0x200 / 0x400 / 0x800 / 0x8000 urgency); bits
// 16-23 are request bits (0x20000: the generation count is in bits 32-63), not kept; 0x4000 is set for a mark with a
// sync root.
#include <stdint.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#define X86SIM_PURGEABLE_XATTR "user.com.apple.x86sim.purgeable"

struct x86sim_purgeable { uint64_t mark, syncroot; };

// APFSIOC_GET_PURGEABLE_INFO's answer (48 bytes)
struct x86sim_purgeable_info { uint64_t flags, reserved, atime_ns, gencount, syncroot, size; };

// the mark on lpath (a Linux path, /proc/self/fd/N for a descriptor); 0 = not purgeable
static inline int x86sim_purgeable_get(const char* lpath, struct x86sim_purgeable* p)
{
	p->mark = p->syncroot = 0;
	long r = LINUX_SYSCALL(__NR_getxattr, lpath, X86SIM_PURGEABLE_XATTR, p, sizeof(*p));
	if (r != 8 && r != 16)
		p->mark = p->syncroot = 0;
	return (p->mark & 0xffff) != 0;
}

// the flags APFS reports for a mark
static inline uint64_t x86sim_purgeable_flags(const struct x86sim_purgeable* p)
{
	if (!(p->mark & 0xffff))
		return 0;
	return (p->mark & 0xffff) | (p->syncroot ? 0x4000 : 0);
}

#endif
