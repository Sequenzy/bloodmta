/* A packed mail segment mostly contains already compact bytes. On Btrfs
 * request no second compression pass on this newly created inode. Preserve
 * explicit compression, checksumming and copy-on-write. Best effort only. */
#include <stdint.h>
#if defined(__linux__)
#include <sys/ioctl.h>
#include <sys/vfs.h>
#include <linux/fs.h>
#include <linux/magic.h>
#endif

void blodmta_packed_file(int32_t fd) {
#if defined(__linux__) && defined(BTRFS_SUPER_MAGIC) && defined(FS_NOCOMP_FL)
    struct statfs fs;
    int flags = 0;
    if (fstatfs(fd, &fs) != 0 || fs.f_type != BTRFS_SUPER_MAGIC) return;
    if (ioctl(fd, FS_IOC_GETFLAGS, &flags) != 0 ||
        (flags & (FS_COMPR_FL | FS_NOCOMP_FL))) return;
    flags |= FS_NOCOMP_FL;
    (void)ioctl(fd, FS_IOC_SETFLAGS, &flags);
#else
    (void)fd;
#endif
}
