#include <errno.h>
#include <linux/bpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Prints the errno name bpf(BPF_MAP_GET_NEXT_ID, start_id=argv[1]) ends with. */
int main(int argc, char **argv)
{
	union bpf_attr a;

	if (argc != 2)
		return 2;
	memset(&a, 0, sizeof(a));
	a.start_id = strtoul(argv[1], NULL, 0);
	if (syscall(__NR_bpf, BPF_MAP_GET_NEXT_ID, &a, sizeof(a)) >= 0) {
		puts("OK");
		return 0;
	}
	switch (errno) {
	case ENOENT:   puts("ENOENT"); break;
	case EXDEV:    puts("EXDEV"); break;
	case ENOTUNIQ: puts("ENOTUNIQ"); break;
	case EBADMSG:  puts("EBADMSG"); break;
	default:       printf("errno=%d\n", errno);
	}
	return 0;
}
