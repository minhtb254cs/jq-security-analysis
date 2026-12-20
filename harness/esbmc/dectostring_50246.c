/* CVE-2023-50246: bounded model checking of the REAL decNumber code shipped with jq 1.7.
 *
 * Nothing of the library is re-written here. decNumber.c is included verbatim from the jq 1.7
 * tree (-I .../src/decNumber) and decContext.c must be given as a second source file: it defines
 * the DECPOWERS table, which ESBMC would otherwise treat as arbitrary values.
 * This file only plays the role of jq's caller, jvp_literal_number_literal() in jv.c:647-653:
 *
 *     int len = digits + 14;                     // jq 1.7      (jq 1.7.1: digits + 15)
 *     plit->literal_data = jv_mem_alloc(len);
 *     decNumberToString(pdec, plit->literal_data);
 *
 * The number itself is non-deterministic, so ESBMC considers every sign, every coefficient,
 * every digit count up to MAXDIGITS and every exponent the jq parser can produce.
 *
 *   -DSLACK=14|15     bytes allocated on top of `digits` (14 = jq 1.7, 15 = jq 1.7.1)
 *   -DNORMAL_ONLY     only numbers whose printed exponent has at most 9 digits
 *   -DNONNEG_ONLY     only numbers without a minus sign
 *   -DONE_DIGIT       only one-digit coefficients (so no '.' is printed)
 *   -DMAXDIGITS=n     bound on the coefficient length
 */
#include <stdlib.h>
#include "decNumber.c"

#ifndef SLACK
#define SLACK 14
#endif
#ifndef MAXDIGITS
#define MAXDIGITS 4
#endif
#define UNITS ((MAXDIGITS + DECDPUN - 1) / DECDPUN)

/* Exponent range of a number parsed by jq 1.7. jv.c sets
 *   ctx.digits = MIN(999999999, INT32_MAX - (DECDPUN-1) - (emax - emin - 1)) = 147483648
 * and decNumber clamps exponents at Etiny = emin - (ctx.digits - 1). */
#define EMAX   999999999
#define ETINY  (-999999999 - (147483648 - 1))

extern int nondet_int(void);
extern unsigned short nondet_ushort(void);
extern _Bool nondet_bool(void);

int main(void) {
  struct { decNumber n; Unit more[UNITS]; } d;

  int digits = nondet_int(), exponent = nondet_int();
  _Bool negative = nondet_bool();
  __ESBMC_assume(digits >= 1 && digits <= MAXDIGITS);
  __ESBMC_assume(exponent >= ETINY && exponent <= EMAX - (digits - 1));
#ifdef NORMAL_ONLY
  __ESBMC_assume(exponent + digits - 1 >= -999999999);
#endif

#ifdef NONNEG_ONLY
  __ESBMC_assume(!negative);
#endif
#ifdef ONE_DIGIT
  __ESBMC_assume(digits == 1);
#endif

  d.n.digits = digits;
  d.n.exponent = exponent;
  d.n.bits = negative ? DECNEG : 0;
  Unit *lsu = d.n.lsu;
  for (int i = 0; i < UNITS; i++) {
    Unit u = nondet_ushort();
    __ESBMC_assume(u <= DECDPUNMAX);
    /* The parser strips leading zeros: the most significant unit holds exactly the remaining
     * 1..DECDPUN digits and starts with a non-zero digit (a lone 0 is the only exception). */
    int rest = digits - i * DECDPUN;
    if (rest <= 1) __ESBMC_assume(u <= 9 && (u >= 1 || digits == 1));
    else if (rest == 2) __ESBMC_assume(u >= 10 && u <= 99);
    else if (rest == 3) __ESBMC_assume(u >= 100);
    if (rest > 0) lsu[i] = u;
  }

  char *literal_data = malloc(digits + SLACK);
  __ESBMC_assume(literal_data != NULL);

  decNumberToString(&d.n, literal_data);   /* every write inside is bounds-checked */
  free(literal_data);
  return 0;
}
