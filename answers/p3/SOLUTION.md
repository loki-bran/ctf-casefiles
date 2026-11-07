# p3 answer

Flag: `p3{made_it_print}`

## The break

`p3_vuln.c`, in `main`:

    printf("hello, ");
    printf(buf);

The second call hands your input to `printf` as the format string. Anything
your line contains that looks like a conversion specifier gets executed as
one. `%n` is the one that writes: it stores the count of characters printed
so far into the pointer it is handed. So your input stops being data and
starts being a short program.

## The payload

Position of the buffer in the argument list is 6 (measured, not assumed:
send `AAAA%6$p%7$p` and read what comes back). Bytes 0-7 of your line are
argument 6, bytes 8-15 are 7, bytes 16-23 are 8.

    "%7$c%8$hhn" padded to 16 bytes + little-endian 0x4040a0

- `%7$c` prints one character, so the count is 1 (that is the value written).
- `%8$hhn` writes that count, one byte wide, to the address at argument 8,
  which is the eight bytes sitting at offset 16 of your line: `&authorized`.
- `authorized` becomes 1, the `if` passes, the flag prints.

The address is shipped as raw bytes rather than a hex string because
0x4040a0 contains zero bytes that a string would stop at.

Find the address, then run it:

    cd p3
    nm ./p3 | grep authorized      # -> 00000000004040a0 B authorized
    python3 ../answers/p3/solve.py

Build line:

    gcc -Wall -Wformat-security -fno-stack-protector -no-pie -O0 -o p3 p3_vuln.c

## Wrong moves, measured

1. Send a clean `%n` without the position (`%n%n%n`): no pointer supplied,
   the program reads whatever is in that slot and usually dies.
2. The same bug with `%s` instead of `%n`: that reads memory and prints it,
   useful for leaking, useless for setting a variable.
3. The address in ASCII hex instead of raw bytes: `printf` stops the string at
   the first zero byte of the address, so the pointer never lands where you
   think.

## Source of the flag file path

The program reads `../answers/p3/p3_flag.txt`, so run it from `p3/`. The error
message names the path it tried, which is deliberate: the puzzle is not where
the file is, it is getting the program to read it out.
