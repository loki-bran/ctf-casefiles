#include <stdio.h>
#include <string.h>

char flag[64];
int authorized = 0;

void load_flag(void) {
    FILE *f = fopen("../answers/p3/p3_flag.txt", "r");
    if (!f) { puts("../answers/p3/p3_flag.txt is not here (run from the p3/ folder)"); return; }
    fgets(flag, 64, f);
    fclose(f);
}

int main(void) {
    char buf[128];
    load_flag();
    puts("name?");
    fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) return 0;
    printf("hello, ");
    printf(buf);
    puts("");
    if (authorized)
        printf("flag: %s", flag);
    else
        puts("not authorized");
    return 0;
}
