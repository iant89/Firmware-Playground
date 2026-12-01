/* Source of the router-a64 fixture: a stripped, static AArch64 binary with a function pointer.
 * clang --target=aarch64-linux-gnu -O1 -ffreestanding -nostdlib -fuse-ld=lld -static -s -o router-a64 router-a64.c
 */
const char banner[] = "Router admin console v2.1";
const char *secret = "hunter2";
extern int puts_impl(const char *s);
__attribute__((noinline)) int check(const char *p) { const char *s = secret; while (*p && *p == *s) { p++; s++; } return *p == *s; }
__attribute__((noinline)) int puts_impl(const char *s) { int n = 0; while (s[n]) n++; return n; }
int (*handler)(const char *) = check;
void _start(void) { puts_impl(banner); if (handler("x")) puts_impl("ok"); for(;;); }
