#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <unistd.h>

#define SHM_ADDR 0x2025827000UL
#define SHM_SIZE (32UL * 1024 * 1024)

struct req {
    volatile int kernel;   /* 0 */
    volatile int user;     /* 4 */
    volatile int op;       /* 8 */
    volatile int status;   /* 12 */
    int tgid;              /* 16 */
    /* 4 bytes padding */
    volatile uint64_t rw_addr;     /* 24 */
    volatile uint8_t buf[0x1000];  /* 32 */
    volatile int size;             /* 4128 */
};

static struct req *r;

static int wait_user(int ms)
{
    int n = ms / 5;
    for (int i = 0; i < n; i++) {
        if (__atomic_load_n(&r->user, __ATOMIC_ACQUIRE)) return 0;
        usleep(5000);
    }
    return -1;
}

static int do_req(void)
{
    __atomic_store_n(&r->kernel, 1, __ATOMIC_RELEASE);
    int ret = wait_user(10000);
    int st = -999;
    if (ret == 0) {
        st = __atomic_load_n(&r->status, __ATOMIC_ACQUIRE);
        __atomic_store_n(&r->user, 0, __ATOMIC_RELAXED);
    }
    return st;
}

static volatile uint64_t magic = 0x1122334455667788ULL;
static volatile uint64_t target = 0;

int main(void)
{
    printf("pid=%d\n", getpid());
    if (prctl(PR_SET_NAME, "LS", 0, 0, 0) != 0) { perror("prctl"); return 1; }

    void *p = mmap((void *)SHM_ADDR, SHM_SIZE, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == MAP_FAILED) { perror("mmap"); return 2; }
    r = (struct req *)p;
    memset(p, 0, SHM_SIZE);

    printf("waiting handshake...\n");
    if (wait_user(15000) != 0) { printf("HANDSHAKE TIMEOUT: driver not connected\n"); return 3; }
    __atomic_store_n(&r->user, 0, __ATOMIC_RELAXED);
    printf("HANDSHAKE OK\n");

    memset((void *)r->buf, 0, 8);
    r->tgid = getpid();
    r->rw_addr = (uint64_t)(uintptr_t)&magic;
    r->size = 8;
    r->op = 1; /* request_op_vmem_read */
    int st = do_req();
    uint64_t got = 0;
    memcpy(&got, (const void *)r->buf, 8);
    printf("READ status=%d got=0x%llx expect=0x%llx %s\n", st,
           (unsigned long long)got, (unsigned long long)magic,
           got == magic ? "OK" : "MISMATCH");

    uint64_t val = 0xCAFEBABEDEADBEEFULL;
    memcpy((void *)r->buf, &val, 8);
    r->tgid = getpid();
    r->rw_addr = (uint64_t)(uintptr_t)&target;
    r->size = 8;
    r->op = 2; /* request_op_vmem_write */
    int st2 = do_req();
    printf("WRITE status=%d target=0x%llx expect=0x%llx %s\n", st2,
           (unsigned long long)target, (unsigned long long)val,
           target == val ? "OK" : "MISMATCH");

    return 0;
}
