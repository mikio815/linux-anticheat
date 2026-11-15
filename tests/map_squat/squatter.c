// Creates COPIES maps under each name given, holds them, and waits.
#include <errno.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#define COPIES 2

static int bpf_sys(enum bpf_cmd cmd, union bpf_attr *attr)
{
	return (int)syscall(__NR_bpf, cmd, attr, sizeof(*attr));
}

static int create(const char *name)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_type = BPF_MAP_TYPE_ARRAY;
	attr.key_size = 4;
	attr.value_size = 4;
	attr.max_entries = 1;
	/* the kernel keeps BPF_OBJ_NAME_LEN - 1 characters, so store what it would */
	strncpy(attr.map_name, name, sizeof(attr.map_name) - 1);
	return bpf_sys(BPF_MAP_CREATE, &attr);
}

static unsigned int map_id(int fd)
{
	struct bpf_map_info info;
	union bpf_attr attr;

	memset(&info, 0, sizeof(info));
	memset(&attr, 0, sizeof(attr));
	attr.info.bpf_fd = fd;
	attr.info.info_len = sizeof(info);
	attr.info.info = (unsigned long)&info;
	return bpf_sys(BPF_OBJ_GET_INFO_BY_FD, &attr) ? 0 : info.id;
}

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		for (int c = 0; c < COPIES; c++) {
			int fd = create(argv[i]);

			if (fd < 0) {
				fprintf(stderr, "create %s: %s\n", argv[i], strerror(errno));
				return 1;
			}
			printf("squat id=%u name=%.15s\n", map_id(fd), argv[i]);
		}
	}
	puts("ready");
	fflush(stdout);
	for (;;)
		pause();
}
