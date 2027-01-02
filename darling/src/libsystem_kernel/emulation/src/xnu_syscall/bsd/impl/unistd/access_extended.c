// x86Sim: access_extended (syscall 284, libc's accessx_np). Foundation's atomic file
// replacement (-[NSFileManager replaceItemAtURL:...], used e.g. by lsd to save its
// CSStore databases) checks access with it; without it every save failed with ENOSYS,
// lsd never recorded its database seeding as complete and served clients (SpringBoard)
// a database without applications. Implemented like XNU's access_extended() on top of
// faccessat: per-descriptor results (0 or a BSD errno) go to results[].
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/access_extended.h>

#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>

#include <darling/emulation/common/base.h>
#include <darling/emulation/common/simple.h>
#include <darling/emulation/conversion/common_at.h>
#include <darling/emulation/conversion/stat/common.h>
#include <darling/emulation/linux_premigration/linux-syscalls/linux.h>
#include <darling/emulation/linux_premigration/vchroot_expand.h>
#include <darling/emulation/xnu_syscall/bsd/helper/stat/linux_statfs.h>
#include <darling/emulation/xnu_syscall/bsd/impl/unistd/faccessat.h>

extern char* strcpy(char* dst, const char* src);

// what accessx_np() hands over (<sys/unistd.h>'s struct accessx_descriptor): an array of these, then the paths
struct accessx_entry {
	unsigned int ad_name_offset;
	int ad_flags;
	int ad_pad[2];
};

#define ACCESSX_MAX_DESCRIPTORS 100
#define ACCESSX_MAX_TABLESIZE (16 * 1024)

#define MAX_PATH 1024

#define POSIX_X_OK 1
#define POSIX_W_OK 2
#define POSIX_R_OK 4

#define READ_OK    (1 << 9)
#define WRITE_OK   (1 << 10)
#define EXECUTE_OK (1 << 11)
#define DELETE_OK  (1 << 12)
#define APPEND_OK  (1 << 13)
#define RMFILE_OK  (1 << 14)
#define RATTR_OK   (1 << 15)
#define WATTR_OK   (1 << 16)
#define REXT_OK    (1 << 17)
#define WEXT_OK    (1 << 18)
#define RPERM_OK   (1 << 19)
#define WPERM_OK   (1 << 20)
#define CHOWN_OK   (1 << 21)

// Rights to change the attributes and permissions of a file.
#define ATTRIBUTE_OK (WATTR_OK | WPERM_OK)

// The extended rights reduced to the POSIX ones the host checks. Reading
// attributes, extended attributes or permissions needs only the lookup;
// changing them is allowed where writing is (Darling enforces no ACLs).
static int posix_mode(int flags)
{
	int mode = flags & (POSIX_R_OK | POSIX_W_OK | POSIX_X_OK);

	if (flags & (READ_OK | REXT_OK))
		mode |= POSIX_R_OK;
	if (flags & (WRITE_OK | APPEND_OK | RMFILE_OK | WATTR_OK | WEXT_OK | WPERM_OK | CHOWN_OK))
		mode |= POSIX_W_OK;
	if (flags & EXECUTE_OK)
		mode |= POSIX_X_OK;
	return mode;
}

// Deleting an entry takes write and search rights in its directory.
static long check_delete(int fd, const char* path)
{
	char parent[MAX_PATH];
	size_t length = 0, slash = (size_t) -1;

	while (path[length] != '\0') {
		if (length + 1 >= sizeof(parent))
			return -ENAMETOOLONG;
		parent[length] = path[length];
		length++;
	}
	// ignore trailing slashes, then find the one before the last component
	while (length > 1 && parent[length - 1] == '/')
		length--;
	for (size_t i = 0; i < length; i++) {
		if (parent[i] == '/')
			slash = i;
	}

	if (slash == (size_t) -1) {
		parent[0] = '.';
		parent[1] = '\0';
	} else {
		parent[slash == 0 ? 1 : slash] = '\0';
	}
	return sys_faccessat(fd, parent, POSIX_W_OK | POSIX_X_OK, 0);
}

// Whether the caller owns the file and its file system can be written.
static int owns_writable_file(int fd, const char* filename, int flag)
{
	struct vchroot_expand_args vc;
	struct linux_stat st;
	struct linux_statfs64 fs;
#ifdef __NR_getuid32
	const int nr_getuid = __NR_getuid32; // the plain i386 one has 16-bit ids
	const int nr_geteuid = __NR_geteuid32;
#else
	const int nr_getuid = __NR_getuid;
	const int nr_geteuid = __NR_geteuid;
#endif

	vc.flags = (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY)) ? 0 : VCHROOT_FOLLOW;
	vc.flags |= atflags_bsd_to_vchroot(flag);
	vc.dfd = atfd(fd);
	strcpy(vc.path, filename);
	if (vchroot_expand(&vc) < 0)
		return 0;
	vchroot_rebase_beneath(&vc);

	const int stat_flags = (flag & (BSD_AT_SYMLINK_NOFOLLOW | BSD_AT_SYMLINK_NOFOLLOW_ANY))
		? LINUX_AT_SYMLINK_NOFOLLOW : 0;
#ifdef __NR_newfstatat
	if (LINUX_SYSCALL(__NR_newfstatat, vc.dfd, vc.path, &st, stat_flags) < 0)
#else
	if (LINUX_SYSCALL(__NR_fstatat64, vc.dfd, vc.path, &st, stat_flags) < 0)
#endif
		return 0;
	if ((uint32_t) st.st_uid != (uint32_t) LINUX_SYSCALL((flag & BSD_AT_EACCESS) ? nr_geteuid : nr_getuid))
		return 0;

	// Linux reports the mode before a read-only mount
	char path[4096];
	const char* host = vc.path;
	if (vc.path[0] != '/' && vc.dfd != -100)
	{
		__simple_snprintf(path, sizeof(path), "/proc/self/fd/%d/%s", vc.dfd, vc.path);
		host = path;
	}
	return linux_statfs_path(host, &fs) >= 0 && !(fs.f_flags & 1 /* ST_RDONLY */);
}

// The owner of a file may change its attributes and permissions whatever its mode is, as with chmod() and
// chflags(); black-box observation on macOS 10.14.4 and 26.7.3. Anyone else needs write access.
// Test: darling/tests/access-extended-rights.c
static long check_rights(int fd, const char* filename, int rights, int flag)
{
	long error = sys_faccessat(fd, filename, posix_mode(rights & ~ATTRIBUTE_OK), flag);

	if (error == 0 && (rights & ATTRIBUTE_OK))
	{
		error = sys_faccessat(fd, filename, POSIX_W_OK, flag);
		if (error == -EACCES && owns_writable_file(fd, filename, flag))
			error = 0;
	}
	if (error == 0 && (rights & DELETE_OK))
		error = check_delete(fd, filename);
	return error;
}

// access() and faccessat() with extended rights (_READ_OK and the others of <sys/unistd.h>). The POSIX bits beside
// them are ignored, as in XNU: black-box observation on macOS 26.7.3.
long sys_faccessat_rights(int fd, const char* filename, int rights, int flag)
{
	return check_rights(fd, filename, rights & ~(POSIX_R_OK | POSIX_W_OK | POSIX_X_OK), flag);
}

long sys_access_extended(void* entries, unsigned long size, int* results, int uid)
{
	const struct accessx_entry* desc = (const struct accessx_entry*) entries;
	const char* base = (const char*) entries;
	unsigned long count, i;
	const char* path = 0;
	char last[1024];

	if (size < sizeof(*desc) || size > ACCESSX_MAX_TABLESIZE || !entries || !results)
		return -EINVAL;

	// the first name follows the descriptor table, so its offset gives the table size
	count = desc[0].ad_name_offset / sizeof(*desc);
	if (count == 0 || count > ACCESSX_MAX_DESCRIPTORS || count * sizeof(*desc) > size
		|| desc[0].ad_name_offset % sizeof(*desc) != 0)
		return -EINVAL;

	for (i = 0; i < count; i++)
	{
		unsigned int off = desc[i].ad_name_offset;
		if (off != 0)
		{
			if (off < count * sizeof(*desc) || off >= size)
				return -EINVAL;
			unsigned long left = size - 1 - off, len = 0;
			path = base + off;
			while (len < left && path[len] != '\0')
				len++;
			if (len == left && path[len] != '\0')
			{
				// The last byte of the table counts as a NUL without writing to caller memory.
				if (len >= sizeof(last))
					return -ENAMETOOLONG;
				for (unsigned long j = 0; j < len; j++)
					last[j] = path[j];
				last[len] = '\0';
				path = last;
			}
		}
		else if (!path)
			return -EINVAL;
		results[i] = (int) -check_rights(BSD_AT_FDCWD, path, desc[i].ad_flags, 0);
	}
	return 0;
}
