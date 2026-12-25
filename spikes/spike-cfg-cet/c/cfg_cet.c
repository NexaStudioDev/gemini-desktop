/* Spike 4: C code compiled with /guard:cf (Control Flow Guard).
 * Both a direct call and an indirect call through an address-taken function
 * are exported so the Rust binary forces the CFG-instrumented objects and the
 * GFIDS function table to be linked into the final PE. */

#include <stdint.h>

typedef uint32_t (*spike4_binary_op)(uint32_t, uint32_t);

static uint32_t spike4_add_impl(uint32_t a, uint32_t b) {
    return a + b;
}

uint32_t spike4_add(uint32_t a, uint32_t b) {
    return spike4_add_impl(a, b);
}

/* The volatile function pointer prevents the optimizer from devirtualizing
 * the call, so the compiler must emit a CFG dispatch and record
 * spike4_add_impl as a valid indirect-call target in the GFIDS table. */
uint32_t spike4_indirect_add(uint32_t a, uint32_t b) {
    volatile spike4_binary_op op = spike4_add_impl;
    return op(a, b);
}
