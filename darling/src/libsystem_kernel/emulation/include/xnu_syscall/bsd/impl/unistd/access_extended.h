#ifndef LINUX_ACCESS_EXTENDED_H
#define LINUX_ACCESS_EXTENDED_H

// x86Sim: access_extended (accessx_np), syscall 284
long sys_access_extended(void* entries, unsigned long size, int* results, int uid);
// faccessat() with at least one extended right in `rights`
long sys_faccessat_rights(int fd, const char* filename, int rights, int flag);

#endif // LINUX_ACCESS_EXTENDED_H
