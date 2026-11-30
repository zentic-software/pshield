// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

/*
 * pshield-trace.c — LD_PRELOAD library for tracing sandboxed tool activity.
 *
 * Intercepts libc calls (getenv, open, exec, spawn, mkdir) and writes one log
 * line per call to a file descriptor (default fd 3). Each line is written with
 * a single write() syscall (≤ PIPE_BUF bytes) so concurrent child processes
 * sharing the same pipe never produce interleaved output.
 *
 * Builds against glibc or musl. The release build uses `zig cc` so the
 * library can be produced for every arch/libc pair and pinned to a glibc
 * floor (see the Makefile); any C compiler works for a native build:
 *   cc -shared -fPIC -Wall -Wextra -O2 -o libpshield-trace.so pshield-trace.c -ldl
 *
 * Usage (inside bwrap sandbox):
 *   LD_PRELOAD=/usr/share/pshield/libpshield-trace.so
 *   PSHIELD_TRACE_FD=3   (optional; defaults to 3)
 *
 * Log format matches the regexps in pshield's reportDebugFindings:
 *   PID getenv("HOME") = "/home/user"
 *   PID getenv("MISSING") = nil
 *   PID openat(AT_FDCWD, "/etc/hosts", O_RDONLY) = 3
 *   PID open("/etc/passwd", O_RDONLY) = 4
 *   PID open64("/etc/passwd", O_RDONLY) = 4
 *   PID creat("/tmp/foo", 0644) = 5
 *   PID mkdir("/tmp/bar", 0755) = 0
 *   PID mkdirat(AT_FDCWD, "/tmp/baz", 0755) = 0
 *   PID execve("/usr/bin/xdg-open", ["xdg-open", "https://..."])
 *   PID execvp("git", ["git", "status"])
 *   PID posix_spawnp("ls", ["ls", "-l"]) = 0 pid=1234
 *
 * The *64 variants (open64, openat64, creat64) are glibc-only: programs built
 * with large-file support (-D_FILE_OFFSET_BITS=64, and Rust's std) call them
 * instead of the plain names. musl has no separate *64 symbols.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Maximum log line length. Must be ≤ PIPE_BUF (4096 on Linux) for atomicity. */
#define MAX_LINE 4096

/* open()/openat() read a mode argument only when creating a file. */
#ifdef O_TMPFILE
#define NEEDS_MODE(flags) (((flags) & O_CREAT) || ((flags) & O_TMPFILE) == O_TMPFILE)
#else
#define NEEDS_MODE(flags) ((flags) & O_CREAT)
#endif

/* Thread-local re-entrancy guard. Prevents infinite recursion when our
 * intercepted functions are called internally (e.g. dlsym→malloc→open), and
 * suppresses logging of libc calls made while a hook is formatting its line. */
static __thread int in_hook;

/* Output file descriptor, resolved once at load time. */
static int trace_fd = -1;

typedef int (*spawn_fn)(pid_t *, const char *,
			const posix_spawn_file_actions_t *,
			const posix_spawnattr_t *, char *const[], char *const[]);

/* Real function pointers, resolved via dlsym(RTLD_NEXT). */
static char *(*real_getenv)(const char *);
static char *(*real_secure_getenv)(const char *);
static int (*real_open)(const char *, int, ...);
static int (*real_openat)(int, const char *, int, ...);
static int (*real_creat)(const char *, mode_t);
static int (*real_mkdir)(const char *, mode_t);
static int (*real_mkdirat)(int, const char *, mode_t);
static int (*real_execve)(const char *, char *const[], char *const[]);
static int (*real_execvp)(const char *, char *const[]);
static spawn_fn real_posix_spawn;
static spawn_fn real_posix_spawnp;
#ifdef __GLIBC__
static int (*real_open64)(const char *, int, ...);
static int (*real_openat64)(int, const char *, int, ...);
static int (*real_creat64)(const char *, mode_t);
#endif

/* Write a complete line to trace_fd. Callers hold in_hook while formatting,
 * so this must not check it — the guard belongs at hook entry. */
static void trace_write(char *buf, size_t len)
{
	if (trace_fd < 0 || len == 0)
		return;
	/* Truncate to PIPE_BUF for atomic writes, keeping the line terminated so
	 * the reader never glues a truncated line onto the next one. */
	if (len > MAX_LINE - 1)
		len = MAX_LINE - 1;
	buf[len - 1] = '\n';
	if (write(trace_fd, buf, len) < 0) { /* best-effort */ }
}

/* Append printf-style text to buf at offset *n, clamping *n to the buffer on
 * truncation so later appends are no-ops rather than out-of-bounds writes. */
__attribute__((format(printf, 4, 5)))
static void appendf(char *buf, size_t sz, int *n, const char *fmt, ...)
{
	if (*n < 0 || (size_t)*n >= sz - 1)
		return;
	va_list ap;
	va_start(ap, fmt);
	int r = vsnprintf(buf + *n, sz - (size_t)*n, fmt, ap);
	va_end(ap);
	if (r < 0)
		return;
	*n += r;
	if ((size_t)*n >= sz)
		*n = (int)sz - 1;
}

/* Format open() flags as symbolic names for the report parser. */
static void fmt_flags(char *buf, size_t sz, int flags)
{
	int access = flags & O_ACCMODE;
	const char *base;
	switch (access) {
	case O_RDONLY: base = "O_RDONLY"; break;
	case O_WRONLY: base = "O_WRONLY"; break;
	case O_RDWR:   base = "O_RDWR";   break;
	default:       base = "O_RDONLY"; break;
	}

	int n = 0;
	appendf(buf, sz, &n, "%s", base);
	if (flags & O_CREAT)
		appendf(buf, sz, &n, "|O_CREAT");
	if (flags & O_TRUNC)
		appendf(buf, sz, &n, "|O_TRUNC");
	if (flags & O_APPEND)
		appendf(buf, sz, &n, "|O_APPEND");
	if (flags & O_EXCL)
		appendf(buf, sz, &n, "|O_EXCL");
}

/* Format errno name for common values. */
static const char *errno_name(int e)
{
	switch (e) {
	case ENOENT: return "ENOENT";
	case EACCES: return "EACCES";
	case EPERM:  return "EPERM";
	case EEXIST: return "EEXIST";
	case EISDIR: return "EISDIR";
	case ENOTDIR: return "ENOTDIR";
	case EMFILE: return "EMFILE";
	case ENFILE: return "ENFILE";
	case ENOSPC: return "ENOSPC";
	case EROFS:  return "EROFS";
	default:     return NULL;
	}
}

/* Format a -1/errno style return value. */
static void fmt_result(char *buf, size_t sz, int ret, int err)
{
	if (ret >= 0) {
		snprintf(buf, sz, "%d", ret);
	} else {
		const char *name = errno_name(err);
		if (name)
			snprintf(buf, sz, "-1 %s", name);
		else
			snprintf(buf, sz, "-1 errno=%d", err);
	}
}

/* Append `"path", ["arg0", "arg1", ...]` to buf. */
static void append_argv(char *buf, size_t sz, int *n, const char *path,
			char *const argv[])
{
	appendf(buf, sz, n, "\"%s\", [", path);
	for (int i = 0; argv && argv[i]; i++)
		appendf(buf, sz, n, "%s\"%s\"", i > 0 ? ", " : "", argv[i]);
	appendf(buf, sz, n, "]");
}

/* --- Shared loggers (called with in_hook held) --- */

static void log_getenv(const char *name, const char *val)
{
	char buf[MAX_LINE];
	int n = 0;
	if (val)
		appendf(buf, sizeof(buf), &n, "%d getenv(\"%s\") = \"%s\"\n",
			(int)getpid(), name, val);
	else
		appendf(buf, sizeof(buf), &n, "%d getenv(\"%s\") = nil\n",
			(int)getpid(), name);
	trace_write(buf, (size_t)n);
}

/* fn is the traced name ("open", "open64"); dirfd < -1 means no dirfd arg. */
#define NO_DIRFD (-2)
static void log_open(const char *fn, int dirfd, const char *pathname,
		     int flags, int ret, int err)
{
	char buf[MAX_LINE];
	char fbuf[128];
	char rbuf[64];
	int n = 0;
	fmt_flags(fbuf, sizeof(fbuf), flags);
	fmt_result(rbuf, sizeof(rbuf), ret, err);
	appendf(buf, sizeof(buf), &n, "%d %s(", (int)getpid(), fn);
	if (dirfd == AT_FDCWD)
		appendf(buf, sizeof(buf), &n, "AT_FDCWD, ");
	else if (dirfd != NO_DIRFD)
		appendf(buf, sizeof(buf), &n, "%d, ", dirfd);
	appendf(buf, sizeof(buf), &n, "\"%s\", %s) = %s\n", pathname, fbuf, rbuf);
	trace_write(buf, (size_t)n);
}

/* creat/mkdir/mkdirat share the `fn([dirfd, ]"path", 0mode) = ret` shape. */
static void log_path_mode(const char *fn, int dirfd, const char *pathname,
			  mode_t mode, int ret, int err)
{
	char buf[MAX_LINE];
	char rbuf[64];
	int n = 0;
	fmt_result(rbuf, sizeof(rbuf), ret, err);
	appendf(buf, sizeof(buf), &n, "%d %s(", (int)getpid(), fn);
	if (dirfd == AT_FDCWD)
		appendf(buf, sizeof(buf), &n, "AT_FDCWD, ");
	else if (dirfd != NO_DIRFD)
		appendf(buf, sizeof(buf), &n, "%d, ", dirfd);
	appendf(buf, sizeof(buf), &n, "\"%s\", %04o) = %s\n", pathname,
		(unsigned)mode, rbuf);
	trace_write(buf, (size_t)n);
}

/* Logged before the call — a successful exec never returns. */
static void log_exec(const char *fn, const char *path, char *const argv[])
{
	char buf[MAX_LINE];
	int n = 0;
	appendf(buf, sizeof(buf), &n, "%d %s(", (int)getpid(), fn);
	append_argv(buf, sizeof(buf), &n, path, argv);
	appendf(buf, sizeof(buf), &n, ")\n");
	trace_write(buf, (size_t)n);
}

/* posix_spawn returns an errno value directly rather than -1/errno. */
static void log_spawn(const char *fn, const char *path, char *const argv[],
		      int ret, const pid_t *pid)
{
	char buf[MAX_LINE];
	int n = 0;
	appendf(buf, sizeof(buf), &n, "%d %s(", (int)getpid(), fn);
	append_argv(buf, sizeof(buf), &n, path, argv);
	if (ret == 0 && pid)
		appendf(buf, sizeof(buf), &n, ") = 0 pid=%d\n", (int)*pid);
	else if (ret == 0)
		appendf(buf, sizeof(buf), &n, ") = 0\n");
	else if (errno_name(ret))
		appendf(buf, sizeof(buf), &n, ") = %s\n", errno_name(ret));
	else
		appendf(buf, sizeof(buf), &n, ") = errno=%d\n", ret);
	trace_write(buf, (size_t)n);
}

__attribute__((constructor))
static void init(void)
{
	/* Resolve output fd. */
	const char *fd_env = getenv("PSHIELD_TRACE_FD");
	if (fd_env)
		trace_fd = atoi(fd_env);
	else
		trace_fd = 3;

	/* Verify the fd is valid. */
	if (fcntl(trace_fd, F_GETFD) < 0)
		trace_fd = -1;

	/* Resolve real functions. We must do this without triggering our own
	 * hooks, so set the re-entrancy guard. */
	in_hook = 1;
	real_getenv = dlsym(RTLD_NEXT, "getenv");
	real_secure_getenv = dlsym(RTLD_NEXT, "secure_getenv");
	real_open = dlsym(RTLD_NEXT, "open");
	real_openat = dlsym(RTLD_NEXT, "openat");
	real_creat = dlsym(RTLD_NEXT, "creat");
	real_mkdir = dlsym(RTLD_NEXT, "mkdir");
	real_mkdirat = dlsym(RTLD_NEXT, "mkdirat");
	real_execve = dlsym(RTLD_NEXT, "execve");
	real_execvp = dlsym(RTLD_NEXT, "execvp");
	real_posix_spawn = (spawn_fn)dlsym(RTLD_NEXT, "posix_spawn");
	real_posix_spawnp = (spawn_fn)dlsym(RTLD_NEXT, "posix_spawnp");
#ifdef __GLIBC__
	real_open64 = dlsym(RTLD_NEXT, "open64");
	real_openat64 = dlsym(RTLD_NEXT, "openat64");
	real_creat64 = dlsym(RTLD_NEXT, "creat64");
#endif
	in_hook = 0;
}

/* --- Intercepted functions --- */

/* Suppress nonnull-compare: we check args defensively even though libc
 * signatures mark them nonnull. Real-world callers can still pass NULL.
 * GCC and clang (zig cc) name the same diagnostic differently. */
#pragma GCC diagnostic push
#if defined(__clang__)
#pragma clang diagnostic ignored "-Wpointer-bool-conversion"
#else
#pragma GCC diagnostic ignored "-Wnonnull-compare"
#endif

char *getenv(const char *name)
{
	/* Must always call the real getenv, even if tracing is off. */
	if (!real_getenv)
		real_getenv = dlsym(RTLD_NEXT, "getenv");

	char *val = real_getenv(name);

	if (trace_fd >= 0 && !in_hook && name) {
		in_hook = 1;
		log_getenv(name, val);
		in_hook = 0;
	}
	return val;
}

char *secure_getenv(const char *name)
{
	if (!real_secure_getenv)
		real_secure_getenv = dlsym(RTLD_NEXT, "secure_getenv");

	/* secure_getenv may not exist on all systems; fall back to getenv. */
	char *val = real_secure_getenv ? real_secure_getenv(name)
				       : (real_getenv ? real_getenv(name) : NULL);

	if (trace_fd >= 0 && !in_hook && name) {
		in_hook = 1;
		log_getenv(name, val);
		in_hook = 0;
	}
	return val;
}

/* The open family is variadic, so each public wrapper extracts mode itself
 * and hands it to a shared body parameterised by name and real-fn slot. That
 * lets open/open64 (and openat/openat64, creat/creat64) share one
 * implementation while logging the name the caller actually used. */
static int do_open(const char *fn, int (**real)(const char *, int, ...),
		   const char *pathname, int flags, mode_t mode)
{
	if (!*real)
		*real = dlsym(RTLD_NEXT, fn);

	int ret = (*real)(pathname, flags, mode);
	int saved_errno = errno;

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_open(fn, NO_DIRFD, pathname, flags, ret, saved_errno);
		in_hook = 0;
	}

	errno = saved_errno;
	return ret;
}

static int do_openat(const char *fn, int (**real)(int, const char *, int, ...),
		     int dirfd, const char *pathname, int flags, mode_t mode)
{
	if (!*real)
		*real = dlsym(RTLD_NEXT, fn);

	int ret = (*real)(dirfd, pathname, flags, mode);
	int saved_errno = errno;

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_open(fn, dirfd, pathname, flags, ret, saved_errno);
		in_hook = 0;
	}

	errno = saved_errno;
	return ret;
}

static int do_creat(const char *fn, int (**real)(const char *, mode_t),
		    const char *pathname, mode_t mode)
{
	if (!*real)
		*real = dlsym(RTLD_NEXT, fn);

	int ret = (*real)(pathname, mode);
	int saved_errno = errno;

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_path_mode(fn, NO_DIRFD, pathname, mode, ret, saved_errno);
		in_hook = 0;
	}

	errno = saved_errno;
	return ret;
}

#define VA_MODE(flags, last, mode)                          \
	do {                                                \
		if (NEEDS_MODE(flags)) {                    \
			va_list ap;                         \
			va_start(ap, last);                 \
			mode = (mode_t)va_arg(ap, int);     \
			va_end(ap);                         \
		}                                           \
	} while (0)

int open(const char *pathname, int flags, ...)
{
	mode_t mode = 0;
	VA_MODE(flags, flags, mode);
	return do_open("open", &real_open, pathname, flags, mode);
}

int openat(int dirfd, const char *pathname, int flags, ...)
{
	mode_t mode = 0;
	VA_MODE(flags, flags, mode);
	return do_openat("openat", &real_openat, dirfd, pathname, flags, mode);
}

int creat(const char *pathname, mode_t mode)
{
	return do_creat("creat", &real_creat, pathname, mode);
}

#ifdef __GLIBC__
int open64(const char *pathname, int flags, ...)
{
	mode_t mode = 0;
	VA_MODE(flags, flags, mode);
	return do_open("open64", &real_open64, pathname, flags, mode);
}

int openat64(int dirfd, const char *pathname, int flags, ...)
{
	mode_t mode = 0;
	VA_MODE(flags, flags, mode);
	return do_openat("openat64", &real_openat64, dirfd, pathname, flags, mode);
}

int creat64(const char *pathname, mode_t mode)
{
	return do_creat("creat64", &real_creat64, pathname, mode);
}
#endif

int mkdir(const char *pathname, mode_t mode)
{
	if (!real_mkdir)
		real_mkdir = dlsym(RTLD_NEXT, "mkdir");

	int ret = real_mkdir(pathname, mode);
	int saved_errno = errno;

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_path_mode("mkdir", NO_DIRFD, pathname, mode, ret, saved_errno);
		in_hook = 0;
	}

	errno = saved_errno;
	return ret;
}

int mkdirat(int dirfd, const char *pathname, mode_t mode)
{
	if (!real_mkdirat)
		real_mkdirat = dlsym(RTLD_NEXT, "mkdirat");

	int ret = real_mkdirat(dirfd, pathname, mode);
	int saved_errno = errno;

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_path_mode("mkdirat", dirfd, pathname, mode, ret, saved_errno);
		in_hook = 0;
	}

	errno = saved_errno;
	return ret;
}

int execve(const char *pathname, char *const argv[], char *const envp[])
{
	if (!real_execve)
		real_execve = dlsym(RTLD_NEXT, "execve");

	if (trace_fd >= 0 && !in_hook && pathname) {
		in_hook = 1;
		log_exec("execve", pathname, argv);
		in_hook = 0;
	}

	return real_execve(pathname, argv, envp);
}

/* glibc's execvp reaches the kernel through an internal execve that bypasses
 * the PLT, so it needs its own hook. in_hook is held across the call so a
 * libc that does route through the public execve doesn't log twice. */
int execvp(const char *file, char *const argv[])
{
	if (!real_execvp)
		real_execvp = dlsym(RTLD_NEXT, "execvp");

	if (trace_fd >= 0 && !in_hook && file) {
		in_hook = 1;
		log_exec("execvp", file, argv);
		int ret = real_execvp(file, argv);
		in_hook = 0;
		return ret;
	}

	return real_execvp(file, argv);
}

/* posix_spawn/posix_spawnp (used by Rust's std::process and many modern
 * runtimes instead of fork+exec) never pass through execve's PLT entry. */
static int do_spawn(const char *fn, spawn_fn *real, pid_t *pid,
		    const char *path, const posix_spawn_file_actions_t *fa,
		    const posix_spawnattr_t *attr, char *const argv[],
		    char *const envp[])
{
	if (!*real)
		*real = (spawn_fn)dlsym(RTLD_NEXT, fn);

	if (trace_fd < 0 || in_hook || !path)
		return (*real)(pid, path, fa, attr, argv, envp);

	in_hook = 1;
	int ret = (*real)(pid, path, fa, attr, argv, envp);
	int saved_errno = errno;
	log_spawn(fn, path, argv, ret, pid);
	in_hook = 0;

	errno = saved_errno;
	return ret;
}

int posix_spawn(pid_t *pid, const char *path,
		const posix_spawn_file_actions_t *file_actions,
		const posix_spawnattr_t *attrp, char *const argv[],
		char *const envp[])
{
	return do_spawn("posix_spawn", &real_posix_spawn, pid, path,
			file_actions, attrp, argv, envp);
}

int posix_spawnp(pid_t *pid, const char *file,
		 const posix_spawn_file_actions_t *file_actions,
		 const posix_spawnattr_t *attrp, char *const argv[],
		 char *const envp[])
{
	return do_spawn("posix_spawnp", &real_posix_spawnp, pid, file,
			file_actions, attrp, argv, envp);
}

#pragma GCC diagnostic pop
