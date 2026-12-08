/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Robson Pereira
 * All rights reserved.
 */

/*
 * --sandbox: once the archive is open and any -C has been applied, ask
 * the kernel to refuse any write outside the current directory, and
 * any attempt to run a program.  This backs up the path checks that
 * archive_write_disk already does: if a crafted archive ever gets past
 * them, the kernel still refuses the write.
 *
 * On Linux this uses Landlock (Linux 5.19 or later).  Reads are not
 * restricted.
 */

#include "bsdtar_platform.h"

#ifdef HAVE_ERRNO_H
#include <errno.h>
#endif
#ifdef HAVE_FCNTL_H
#include <fcntl.h>
#endif
#ifdef HAVE_STDINT_H
#include <stdint.h>
#endif
#ifdef HAVE_STRING_H
#include <string.h>
#endif
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "bsdtar.h"
#include "lafe_err.h"

#ifdef HAVE_LINUX_LANDLOCK_H
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#if defined(SYS_landlock_create_ruleset) && defined(LANDLOCK_ACCESS_FS_REFER)
#define USE_LANDLOCK 1
#endif
#endif

#ifdef USE_LANDLOCK

/* Values from newer kernel headers, so that older headers still build. */
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE	(1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV	(1ULL << 15)
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP	(1ULL << 0)
#define LANDLOCK_ACCESS_NET_CONNECT_TCP	(1ULL << 1)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET	(1ULL << 0)
#define LANDLOCK_SCOPE_SIGNAL		(1ULL << 1)
#endif

/* The ruleset attribute as of Landlock ABI 6. */
struct sandbox_ruleset_attr {
	uint64_t handled_access_fs;
	uint64_t handled_access_net;
	uint64_t scoped;
};

#define FS_WRITE_V2 (LANDLOCK_ACCESS_FS_WRITE_FILE | \
    LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | \
    LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR | \
    LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK | \
    LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | \
    LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER)

static int
add_path_rule(int ruleset_fd, const char *path, uint64_t access)
{
	struct landlock_path_beneath_attr pb;
	int r;

	pb.allowed_access = access;
	pb.parent_fd = open(path, O_PATH | O_CLOEXEC);
	if (pb.parent_fd < 0)
		return (-1);
	r = (int)syscall(SYS_landlock_add_rule, ruleset_fd,
	    LANDLOCK_RULE_PATH_BENEATH, &pb, 0);
	close(pb.parent_fd);
	return (r);
}

void
sandbox_enter(char mode)
{
	struct sandbox_ruleset_attr attr;
	uint64_t fs_write;
	size_t attr_size;
	long abi;
	int fd;

	abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
	    LANDLOCK_CREATE_RULESET_VERSION);
	if (abi < 0)
		lafe_errc(1, errno,
		    "--sandbox: Landlock is not available on this system");
	/*
	 * ABI 1 can't link or rename a file into another directory, which
	 * extracting hard links needs.
	 */
	if (abi < 2)
		lafe_errc(1, 0,
		    "--sandbox: needs Landlock ABI 2 (Linux 5.19) or later");

	fs_write = FS_WRITE_V2;
	if (abi >= 3)
		fs_write |= LANDLOCK_ACCESS_FS_TRUNCATE;
	if (abi >= 5)
		fs_write |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

	memset(&attr, 0, sizeof(attr));
	attr.handled_access_fs = fs_write | LANDLOCK_ACCESS_FS_EXECUTE;
	attr_size = sizeof(attr.handled_access_fs);
	if (abi >= 4) {
		/* No TCP connections. */
		attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP |
		    LANDLOCK_ACCESS_NET_CONNECT_TCP;
		attr_size = sizeof(attr.handled_access_fs) +
		    sizeof(attr.handled_access_net);
	}
	if (abi >= 6) {
		/* No signals or abstract sockets outside this process. */
		attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET |
		    LANDLOCK_SCOPE_SIGNAL;
		attr_size = sizeof(attr);
	}

	fd = (int)syscall(SYS_landlock_create_ruleset, &attr, attr_size, 0);
	if (fd < 0)
		lafe_errc(1, errno, "--sandbox: can't create Landlock ruleset");

	/* x mode writes beneath the current directory; t mode writes nothing. */
	if (mode == 'x' && add_path_rule(fd, ".", fs_write) != 0)
		lafe_errc(1, errno,
		    "--sandbox: can't allow writes to the current directory");
	/*
	 * The passphrase prompt opens the terminal for writing and turns
	 * off echo.  No terminal is fine.
	 */
	(void)add_path_rule(fd, "/dev/tty",
	    LANDLOCK_ACCESS_FS_WRITE_FILE |
	    (abi >= 5 ? LANDLOCK_ACCESS_FS_IOCTL_DEV : 0));

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		lafe_errc(1, errno, "--sandbox: can't set no_new_privs");
	if (syscall(SYS_landlock_restrict_self, fd, 0) != 0)
		lafe_errc(1, errno, "--sandbox: can't enforce Landlock ruleset");
	close(fd);
}

#else /* !USE_LANDLOCK */

void
sandbox_enter(char mode)
{
	(void)mode; /* UNUSED */
	lafe_errc(1, 0, "--sandbox isn't supported on this platform");
}

#endif
