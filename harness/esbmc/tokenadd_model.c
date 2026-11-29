/* BMC model of jq's jv_parse.c tokenadd()/check_literal() around CVE-2015-8863.
 * The token buffer holds `len` bytes. After the parse loop, check_literal() writes a
 * terminating NUL at tokenbuf[pos], so tokenadd()'s growth guard must keep the safety
 * invariant pos < len true at every point (one spare byte for the terminator).
 *   BUGGY guard: pos == len       (jq <= 1.5)  -> allows pos == len, off-by-one write
 *   FIXED guard: pos >= len - 1   (jq >= 1.6)
 * The physical array is oversized so ESBMC reasons about the *logical* invariant rather
 * than modelling realloc; the asserted property pos < len is precisely jq's obligation.
 * -DFIXED selects the patched guard. */
#include <assert.h>
extern unsigned int nondet_uint(void);

#define PHYS 1024

int main(void) {
  char buf[PHYS];
  int len = 8;                 /* current allocation size (doubles on demand) */
  int pos = 0;
  unsigned int n = nondet_uint();
  __ESBMC_assume(n >= 1 && n <= 64);     /* a literal of n characters */

  for (unsigned int i = 0; i < n; i++) {
#ifdef FIXED
    if (pos >= (len - 1)) { len *= 2; }
#else
    if (pos == len)       { len *= 2; }   /* reintroduced CVE-2015-8863 off-by-one */
#endif
    buf[pos++] = '0';
  }
  /* check_literal() writes the terminator at buf[pos]; it must stay inside the buffer. */
  assert(pos < len);                       /* <-- violated by the buggy guard */
  buf[pos] = 0;
  return 0;
}
