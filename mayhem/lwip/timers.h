#ifndef FUZZ_TIMERS_H
#define FUZZ_TIMERS_H
#include "FreeRTOS.h"
/* The OS keepalive timer is never armed on the host (no RTOS): these are no-ops. */
static inline TimerHandle_t xTimerCreate(const char *n, TickType_t p, int r, void *id, void (*cb)(TimerHandle_t)) { (void)n;(void)p;(void)r;(void)id;(void)cb; return 0; }
static inline void *pvTimerGetTimerID(TimerHandle_t t) { (void)t; return 0; }
static inline int xTimerIsTimerActive(TimerHandle_t t) { (void)t; return 0; }
static inline BaseType_t xTimerStop(TimerHandle_t t, TickType_t w) { (void)t;(void)w; return pdPASS; }
static inline BaseType_t xTimerStart(TimerHandle_t t, TickType_t w) { (void)t;(void)w; return pdPASS; }
static inline BaseType_t xTimerDelete(TimerHandle_t t, TickType_t w) { (void)t;(void)w; return pdPASS; }
static inline BaseType_t xTimerChangePeriod(TimerHandle_t t, TickType_t p, TickType_t w) { (void)t;(void)p;(void)w; return pdPASS; }
#endif
