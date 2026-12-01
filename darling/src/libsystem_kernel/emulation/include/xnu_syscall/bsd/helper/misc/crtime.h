#ifndef DARLING_CRTIME_H
#define DARLING_CRTIME_H
// x86Sim: file creation (birth) times as APFS keeps them. Linux has no settable birth time, and stat's
// st_birthtimespec is made up as the earlier of the modification and change times (conversion/stat/common.c), so a
// creation time set with setattrlist ATTR_CMN_CRTIME was dropped and read back as something else. It is kept in the
// Linux extended attribute "user.x86sim.crtime" ({ i64 seconds, i64 nanoseconds }), hidden from listxattr
// (xattr_utils.h), and getattrlist ATTR_CMN_CRTIME reports it, to the nanosecond as APFS does; a modification time
// earlier than it wins (measured on the Mac: utimes to before the creation time moves the creation time there too;
// APFS keeps it moved, here a later utimes forward brings the kept one back).
// FileProvider sets the creation date of every item it writes (fileproviderd, fpfs_fset_metadata) and compares what
// it reads back with the item it knows: with the made-up value, each change event of a replicated domain's
// just-downloaded file was taken for a change from outside ("item changed ... force fetch", where Apple's simulator
// says "already known"), the download's update job gave up its post-operation lookup after 3 s (lookupReturnedNoItem),
// and the file was fetched from the extension a second time, keeping the extension's unset date (Files: 12/31/69).
#include <stdint.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>

#define X86SIM_CRTIME_XATTR "user.x86sim.crtime"

struct x86sim_crtime { int64_t sec, nsec; };

// the creation time kept for lpath (a Linux path; /proc/self/fd/N for a descriptor): 1 if there is one
static inline int x86sim_crtime_get(const char* lpath, int nofollow, struct x86sim_crtime* t)
{
	long r = LINUX_SYSCALL(nofollow ? __NR_lgetxattr : __NR_getxattr, lpath, X86SIM_CRTIME_XATTR, t, sizeof(*t));
	return r == sizeof(*t) && t->nsec >= 0 && t->nsec < 1000000000;
}

// the creation time to report, given the kept one and the modification time
static inline void x86sim_crtime_apply(const struct x86sim_crtime* t, long* sec, long* nsec, long msec, long mnsec)
{
	if (t->sec < msec || (t->sec == msec && t->nsec <= mnsec))
	{
		*sec = t->sec;
		*nsec = t->nsec;
	}
	else
	{
		*sec = msec;
		*nsec = mnsec;
	}
}

#endif
