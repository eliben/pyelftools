/* The locations of thread-local variables in the debug info of an object file
   are relocated with R_X86_64_DTPOFF32 (gcc), R_X86_64_DTPOFF64 (clang),
   R_386_TLS_LDO_32 (gcc -m32) or R_PPC_DTPREL32 (32-bit PowerPC):

   gcc -c -O1 -g -o tls_relocs_x64_gcc.o tls_relocs.c
   clang -c -O1 -g -o tls_relocs_x64_clang.o tls_relocs.c
   gcc -m32 -c -O1 -g -o tls_relocs_i386_gcc.o tls_relocs.c
   clang --target=powerpc-linux-gnu -c -O1 -g -ffile-prefix-map=$PWD=. -o tls_relocs_ppc32_clang.o tls_relocs.c
*/
__thread int first = 1;
__thread int second = 2;
__thread char buffer[16];

int sum(int i)
{
  return first + second + buffer[i & 15];
}
