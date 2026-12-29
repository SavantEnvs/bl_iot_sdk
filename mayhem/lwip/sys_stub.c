/* NO_SYS=1 time source for the host fuzz build: deterministic, advanced by the harness. */
#include "lwip/arch.h"
#include "lwip/sys.h"
u32_t fuzz_now_ms;
u32_t sys_now(void) { return fuzz_now_ms; }
u32_t sys_jiffies(void) { return fuzz_now_ms; }
