#define ANSWER 42
#define SQ(x) ((x) * (x))
#include "dwarf_macro.h"
#undef ANSWER

int main(void) { return SQ(FROM_HEADER); }
