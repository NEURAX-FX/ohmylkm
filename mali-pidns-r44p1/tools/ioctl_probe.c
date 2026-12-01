// SPDX-License-Identifier: GPL-2.0-only
/* Minimal r44p1 CSF ABI probe; no GPU jobs, allocations or fault injection. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

struct version_check {
	uint16_t major;
	uint16_t minor;
};
struct set_flags {
	uint32_t create_flags;
};
#define VERSION_CHECK _IOWR(0x80, 52, struct version_check)
#define SET_FLAGS _IOW(0x80, 1, struct set_flags)

static const char *device = "/dev/mali0";

static void *probe(void *unused)
{
	struct version_check version = { .major = 1, .minor = 21 };
	struct set_flags flags = { .create_flags = 0 };
	int fd, ret, saved;

	(void)unused;
	printf("tgid=%ld tid=%ld device=%s\n", (long)getpid(),
	       (long)syscall(SYS_gettid), device);
	fd = open(device, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		perror("open");
		return (void *)(uintptr_t)1;
	}
	ret = ioctl(fd, VERSION_CHECK, &version);
	saved = errno;
	printf("KBASE_IOCTL_VERSION_CHECK = %d version=%u.%u", ret,
	       version.major, version.minor);
	if (ret < 0)
		printf(" errno=%d (%s)", saved, strerror(saved));
	putchar('\n');
	if (ret < 0 || version.major != 1) {
		close(fd);
		return (void *)(uintptr_t)1;
	}
	ret = ioctl(fd, SET_FLAGS, &flags);
	saved = errno;
	printf("KBASE_IOCTL_SET_FLAGS(create_flags=0) = %d", ret);
	if (ret < 0)
		printf(" errno=%d (%s)", saved, strerror(saved));
	putchar('\n');
	close(fd);
	return (void *)(uintptr_t)(ret < 0);
}

int main(int argc, char **argv)
{
	pthread_t worker;
	void *result;
	int ret;

	if (argc > 1 && !strcmp(argv[1], "--thread")) {
		if (argc > 2)
			device = argv[2];
		ret = pthread_create(&worker, NULL, probe, NULL);
		if (ret) {
			fprintf(stderr, "pthread_create: %s\n", strerror(ret));
			return 1;
		}
		ret = pthread_join(worker, &result);
		if (ret) {
			fprintf(stderr, "pthread_join: %s\n", strerror(ret));
			return 1;
		}
	} else {
		if (argc > 1)
			device = argv[1];
		result = probe(NULL);
	}
	return (int)(uintptr_t)result;
}
