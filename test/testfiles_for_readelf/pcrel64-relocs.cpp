/* The unwind info of these object files has 64-bit PC-relative relocations.
   Build from this directory:

   clang++ --target=aarch64-linux-gnu -O1 -g -ffile-prefix-map=$PWD=. \
       -c pcrel64-relocs.cpp -o aarch64-pcrel64-relocs.o.elf
   clang++ --target=powerpc64le-linux-gnu -O1 -g -ffile-prefix-map=$PWD=. \
       -c pcrel64-relocs.cpp -o powerpc64le-pcrel64-relocs.o.elf
   g++ -mcmodel=large -O1 -g -ffile-prefix-map=$PWD=. \
       -c pcrel64-relocs.cpp -o x86_64-pcrel64-relocs.o.elf
*/

int may_throw(int);

int catch_int(int x)
{
    try {
        return may_throw(x);
    } catch (int e) {
        return e;
    }
}
