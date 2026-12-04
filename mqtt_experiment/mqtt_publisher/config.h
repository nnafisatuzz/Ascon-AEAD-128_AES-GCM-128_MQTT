#ifndef CONFIG_H_
#define CONFIG_H_

/* ---------------------------------------------------------------------------
 * Build-size switch added for the thesis experiments.
 *
 *   ASCON_SIZE_OPT 0 : speed-optimised build (the upstream default) - the mode
 *                      used for the execution-time benchmark.
 *   ASCON_SIZE_OPT 1 : size-optimised build - no inlining, no loop unrolling,
 *                      which is the configuration a constrained deployment
 *                      would choose.
 * ------------------------------------------------------------------------- */
#define ASCON_SIZE_OPT 1

#if ASCON_SIZE_OPT
#define ASCON_INLINE_MODE 0
#define ASCON_INLINE_PERM 0
#define ASCON_UNROLL_LOOPS 0
#endif

/* inline the ascon mode */
#ifndef ASCON_INLINE_MODE
#define ASCON_INLINE_MODE 1
#endif

/* inline all permutations */
#ifndef ASCON_INLINE_PERM
#define ASCON_INLINE_PERM 1
#endif

/* unroll permutation loops */
#ifndef ASCON_UNROLL_LOOPS
#define ASCON_UNROLL_LOOPS 1
#endif

#endif /* CONFIG_H_ */
