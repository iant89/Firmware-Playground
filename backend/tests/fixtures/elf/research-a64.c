/* Source of the research-a64 fixture: a stripped, static, freestanding AArch64 program for the Phase 7
 * dynamic analysis tests (QEMU, syscall tracing, GDB and angr). It makes raw Linux system calls.
 *   clang --target=aarch64-linux-gnu -O1 -ffreestanding -fno-stack-protector -nostdlib -fuse-ld=lld -static -o research-a64 research-a64.c
 * Behaviour: prints a banner, opens /etc/passwd, tries to bind TCP port 8080, reads up to 16 bytes from
 * stdin, and when they start with "OPEN-SESAME" calls unlock(), which tries to run /bin/sh.
 */
typedef unsigned long u64;
static long sys(long n, long a, long b, long c, long d) {
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3) : "memory");
    return x0;
}
static long len(const char *s) { long n = 0; while (s[n]) n++; return n; }
static void say(const char *s) { sys(64, 1, (long)s, len(s), 0); }
__attribute__((noinline)) void unlock(void) {
    const char *argv[] = {"/bin/sh", "-c", "telnetd -l /bin/sh", 0};
    say("unlocked\n");
    sys(221, (long)"/bin/sh", (long)argv, 0, 0);
}
__attribute__((noinline)) int check(const char *in) {
    const char *key = "OPEN-SESAME";
    for (int i = 0; key[i]; i++)
        if (in[i] != key[i]) return 0;
    return 1;
}
void _start(void) {
    char buf[16] = {0};
    say("research fixture v1\n");
    long fd = sys(56, -100, (long)"/etc/passwd", 0, 0);
    if (fd >= 0) sys(57, fd, 0, 0, 0);
    long s = sys(198, 2, 1, 0, 0);
    if (s >= 0) {
        unsigned char addr[16] = {2, 0, 0x1f, 0x90, 0, 0, 0, 0};
        sys(200, s, (long)addr, 16, 0);
        sys(201, s, 4, 0, 0);
    }
    sys(63, 0, (long)buf, 15, 0);
    if (check(buf)) unlock();
    sys(93, 0, 0, 0, 0);
    for (;;) {}
}
