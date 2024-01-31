#ifndef _STELLAR_H
#define _STELLAR_H

#ifdef __cpluscplus
extern "C"
{
#endif

#define MAX_THREAD_NUM 256
#define RX_BURST_MAX 128

#ifdef STELLAR_GIT_VERSION
static __attribute__((__used__)) const char *__stellar_version = STELLAR_GIT_VERSION;
#else
static __attribute__((__used__)) const char *__stellar_version = "Unknown";
#endif

static inline uint8_t stellar_get_current_thread_index()
{
    return 0;
}

#ifdef __cpluscplus
}
#endif

#endif
