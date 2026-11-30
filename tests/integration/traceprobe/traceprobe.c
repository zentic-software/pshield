// SPDX-FileCopyrightText: 2026 Zentic Software Inc.
// SPDX-License-Identifier: MPL-2.0

/*
 * traceprobe — dynamically linked test tool for the libpshield-trace.so
 * integration test. The Go probe is static, so LD_PRELOAD never reaches it;
 * this program calls every hooked libc entry point once so the test can
 * assert each one produces a trace line.
 *
 *   traceprobe <dir>   exercise all hooks, creating files under <dir>
 *   traceprobe noop    exit 0 (target for the exec/spawn hooks)
 *
 * The marker strings ("traceprobe-*") make each call easy to find in the log.
 */

#define _GNU_SOURCE
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static void path(char *buf, size_t sz, const char *dir, const char *name)
{
	snprintf(buf, sz, "%s/%s", dir, name);
}

static void closefd(int fd)
{
	if (fd >= 0)
		close(fd);
}

static void wait_child(pid_t pid)
{
	int status;
	if (pid > 0)
		waitpid(pid, &status, 0);
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		fprintf(stderr, "usage: traceprobe <dir>|noop\n");
		return 2;
	}
	if (strcmp(argv[1], "noop") == 0)
		return 0;

	const char *dir = argv[1];
	char p[4096];

	if (getenv("TRACEPROBE_MARKER") == NULL)
		fprintf(stderr, "traceprobe: TRACEPROBE_MARKER unset\n");

	path(p, sizeof(p), dir, "traceprobe-open");
	closefd(open(p, O_WRONLY | O_CREAT, 0644));
	path(p, sizeof(p), dir, "traceprobe-openat");
	closefd(openat(AT_FDCWD, p, O_WRONLY | O_CREAT, 0644));
	path(p, sizeof(p), dir, "traceprobe-creat");
	closefd(creat(p, 0644));
#ifdef __GLIBC__
	path(p, sizeof(p), dir, "traceprobe-open64");
	closefd(open64(p, O_WRONLY | O_CREAT, 0644));
	path(p, sizeof(p), dir, "traceprobe-openat64");
	closefd(openat64(AT_FDCWD, p, O_WRONLY | O_CREAT, 0644));
	path(p, sizeof(p), dir, "traceprobe-creat64");
	closefd(creat64(p, 0644));
#endif
	path(p, sizeof(p), dir, "traceprobe-mkdir");
	mkdir(p, 0755);
	path(p, sizeof(p), dir, "traceprobe-mkdirat");
	mkdirat(AT_FDCWD, p, 0755);

	/* Spawn ourselves by absolute path and by PATH lookup. */
	char *noop[] = { "traceprobe-spawn", "noop", NULL };
	char self[4096];
	ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
	if (n <= 0) {
		perror("traceprobe: readlink /proc/self/exe");
		return 1;
	}
	self[n] = '\0';

	pid_t pid = 0;
	if (posix_spawn(&pid, self, NULL, NULL, noop, environ) == 0)
		wait_child(pid);
	pid = 0;
	if (posix_spawnp(&pid, "traceprobe", NULL, NULL, noop, environ) == 0)
		wait_child(pid);

	/* fork + execvp / execve. The child's exec is the traced call. */
	char *execvp_args[] = { "traceprobe-execvp", "noop", NULL };
	pid = fork();
	if (pid == 0) {
		execvp("traceprobe", execvp_args);
		_exit(127);
	}
	wait_child(pid);

	char *execve_args[] = { "traceprobe-execve", "noop", NULL };
	pid = fork();
	if (pid == 0) {
		execve(self, execve_args, environ);
		_exit(127);
	}
	wait_child(pid);

#ifdef __GLIBC__
	printf("traceprobe: done libc=glibc\n");
#else
	printf("traceprobe: done libc=other\n");
#endif
	return 0;
}
