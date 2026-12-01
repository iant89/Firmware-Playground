/* Source of the httpd ELF test fixtures, built with cross compilers:
 *   arm-linux-gnueabihf-gcc -O2 -fPIE -pie -o httpd-arm httpd.c
 *   gcc -O2 -fPIE -pie -o httpd-x86_64 httpd.c
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *admin_url = "http://192.168.1.1/cgi-bin/login";
const char *default_password = "password=admin123";
const char *version = "Firmware Version: 3.7.12";
const char *shell = "telnetd -l /bin/sh -p 2323";

int check_login(const char *user, const char *pass) {
    char buf[64];
    snprintf(buf, sizeof buf, "user=%s", user);
    return strcmp(pass, "admin123") == 0 && strlen(buf) > 5;
}

int main(int argc, char **argv) {
    if (argc > 2 && check_login(argv[1], argv[2])) {
        system(shell);
        puts(admin_url);
    }
    printf("%s %s\n", version, default_password);
    return 0;
}
