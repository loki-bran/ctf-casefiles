#include <stdio.h>
#include <string.h>

void win(void) {
    FILE *f = fopen("flag.txt", "r");
    char b[64];
    if (!f) { puts("flag.txt is not here"); return; }
    fgets(b, 64, f);
    printf("flag: %s", b);
    fflush(stdout);
    fclose(f);
}

void getch(void) {
    char buf[32];
    puts("say something:");
    fflush(stdout);
    gets(buf);
    printf("you said: %s\n", buf);
}

int main(void) {
    getch();
    puts("bye");
    return 0;
}
