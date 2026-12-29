/* Minimal host port for fuzzing lwIP (NO_SYS=1). */
#ifndef FUZZ_ARCH_CC_H
#define FUZZ_ARCH_CC_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#define LWIP_TIMEVAL_PRIVATE 0
#define LWIP_NO_STDINT_H 0
#define LWIP_PLATFORM_DIAG(x) do {} while (0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "lwIP assert: %s\n", x); abort(); } while (0)
#endif
