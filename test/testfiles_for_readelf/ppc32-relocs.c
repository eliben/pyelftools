/* A 32-bit PowerPC object file with R_PPC_ADDR32 relocations in its debug
   sections and R_PPC_REL32 relocations in .eh_frame.

   clang --target=powerpc-linux-gnu -c -O1 -gdwarf-4 -funwind-tables \
     -ffile-prefix-map=$PWD=. -o ppc32-relocs.o.elf ppc32-relocs.c
*/
extern void use(int *);
int counter = 1;

int add(int i)
{
  int local = counter + i;
  use(&local);
  return local;
}

int main(int argc, char **argv)
{
  for (int i = 0; i < argc; i++)
    counter += add(i);
  return counter;
}
