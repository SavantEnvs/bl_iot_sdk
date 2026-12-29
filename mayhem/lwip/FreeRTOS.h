/* Host stand-in for the few FreeRTOS timer types the SDK's lwIP timeouts.c/tcp.c refer to. */
#ifndef FUZZ_FREERTOS_H
#define FUZZ_FREERTOS_H
#include <stdint.h>
typedef void *TimerHandle_t;
typedef long BaseType_t;
typedef uint32_t TickType_t;
#define pdPASS 1
#define pdFAIL 0
#define portTICK_PERIOD_MS 1
#endif
