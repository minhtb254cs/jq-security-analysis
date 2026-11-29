/* Model of jq's jvp_array_write()/jv_array_set() around CVE-2024-23337.
 * jv_set at index idx computes the new length as idx + 1 on a signed int; a caller-
 * controlled idx == INT_MAX overflows to INT_MIN, which is then used as an allocation
 * size / index. ESBMC's --overflow-check proves the addition overflows.
 *   FIXED: reject idx >= MAX_ELEMS (2^29) as jq 1.8 does. */
#include <assert.h>
#include <limits.h>
extern int nondet_int(void);
#define MAX_ELEMS (1 << 29)

static int jvp_array_write_len(int idx) {
#ifdef FIXED
  if (idx < 0 || idx >= MAX_ELEMS) return -1;   /* jq 1.8 size cap */
#endif
  return idx + 1;                                /* <-- signed overflow at idx==INT_MAX */
}

int main(void) {
  int idx = nondet_int();
  __ESBMC_assume(idx >= 0);                       /* path("..")=.. gives a non-negative index */
  int newlen = jvp_array_write_len(idx);
  (void)newlen;                                   /* --overflow-check flags the idx+1 add */
  return 0;
}
