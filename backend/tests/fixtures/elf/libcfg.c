/* Source of the MIPS shared-library fixture. */
#include <string.h>

static int counter;

int cfg_get(const char *key) {
    counter++;
    return (int)strlen(key) + counter;
}

int cfg_set(const char *key, int value) {
    return cfg_get(key) ^ value;
}
