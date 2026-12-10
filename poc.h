/* poc.h - shared helper: print what the KERNEL did with a file descriptor. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* step: label of the step; asked: the path string the program passed; fd: what the open returned */
static void report(const char *step, const char *asked, long fd) {
	char link[64], real[512] = "?", buf[64], cwd[512] = "?";
	struct stat st = {0};
	long n = -1;
	if(fd >= 0) {
		snprintf(link, sizeof link, "/proc/self/fd/%ld", fd);
		ssize_t l = readlink(link, real, sizeof real - 1);
		real[l > 0 ? l : 0] = 0;
		fstat((int)fd, &st);
		n = read((int)fd, buf, sizeof buf);
		close((int)fd);
	}
	if(!getcwd(cwd, sizeof cwd)) {
		strcpy(cwd, "?");
	}
	printf("KERNEL %-8s pid=%d uid=%d cwd=%s open(\"%s\") = %ld -> %s inode=%lu, read %ld bytes\n",
	       step,
	       getpid(),
	       getuid(),
	       cwd,
	       asked,
	       fd,
	       real,
	       (unsigned long)st.st_ino,
	       n);
	fflush(stdout);
}
