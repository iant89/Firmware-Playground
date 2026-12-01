/* Version 2 of httpd.c, for the Phase 6 function diff tests:
 *   gcc -O2 -fPIE -pie -o httpd2-x86_64 httpd2.c
 *   gcc -O2 -fPIE -pie -s -o httpd-x86_64-stripped httpd.c
 *   gcc -O2 -fPIE -pie -s -o httpd2-x86_64-stripped httpd2.c
 * check_login changed, reset_password is new, main calls it.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *admin_url = "http://192.168.1.1/cgi-bin/login";
const char *default_password = "password=admin123";
const char *version = "Firmware Version: 3.8.0";
const char *shell = "telnetd -l /bin/sh -p 2323";

int check_login(const char *user, const char *pass) {
    char buf[64];
    if (strlen(pass) < 8)
        return 0;
    snprintf(buf, sizeof buf, "user=%s", user);
    return strcmp(pass, "S3cure!admin") == 0 && strlen(buf) > 5 && strncmp(user, "guest", 5) != 0;
}

__attribute__((noinline)) int reset_password(const char *user) {
    printf("Resetting the password of %s\n", user);
    return system("/sbin/passwd-reset");
}

int main(int argc, char **argv) {
    if (argc > 2 && check_login(argv[1], argv[2])) {
        system(shell);
        puts(admin_url);
    }
    if (argc > 3)
        reset_password(argv[3]);
    printf("%s %s\n", version, default_password);
    return 0;
}
