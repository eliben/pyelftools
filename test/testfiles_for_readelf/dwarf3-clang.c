/* This source was compiled with clang 18:
   clang --target=x86_64-linux-gnu -c -gdwarf-3 -fdebug-compilation-dir=. \
       -o dwarf3-clang.o.elf dwarf3-clang.c
   In DWARF 3, clang stores DW_AT_data_member_location as DW_FORM_udata. Go
   (since 1.10) does that in DWARF 4 and 5.
*/

struct point { int x, y; } origin;
