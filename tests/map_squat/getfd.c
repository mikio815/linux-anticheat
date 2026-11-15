// Prints OK, EPERM or the errno BPF_MAP_GET_FD_BY_ID ends with for argv[1].
#include <errno.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
	union bpf_attr attr;
	int fd;

	if (argc != 2)
		return 2;
	memset(&attr, 0, sizeof(attr));
	attr.map_id = strtoul(argv[1], NULL, 10);
	fd = (int)syscall(__NR_bpf, BPF_MAP_GET_FD_BY_ID, &attr, sizeof(attr));
	if (fd >= 0) {
		close(fd);
		puts("OK");
	} else if (errno == EPERM || errno == EACCES) {
		puts("EPERM");
	} else {
		printf("errno=%d\n", errno);
	}
	return 0;
}
