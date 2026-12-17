// g++ -g -gdwarf-5 -fdebug-types-section -no-pie -fdebug-prefix-map=$PWD=. dwarfv5_type_units.cpp -o dwarfv5_type_units.elf
struct Point { int x, y; };

Point origin;

int main() { return origin.x; }
