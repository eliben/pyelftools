// Indirect calls and a by-reference argument, so that GCC emits the DWARF 5
// call site attributes DW_AT_call_target and DW_AT_call_data_value.
//
// Compile into dwarf5-callsite.o.elf using:
// $ g++ -gdwarf-5 -O2 -c dwarf5-callsite.cc -o dwarf5-callsite.o.elf
// (GCC 13.3)

void take(const int &x);

void call_twice(void (*cb)(int), int v)
{
    int y = v * 3;
    take(y);
    cb(v);
    cb(y);
}
