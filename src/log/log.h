#ifndef _LOG_H
#define _LOG_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include <stdio.h>

#define LOG_DEBUG(module, format, ...) \
    fprintf(stderr, "DEBUG (%s), " format "\n", module, ##__VA_ARGS__);

#define LOG_ERROR(module, format, ...) \
    fprintf(stderr, "ERROR (%s), " format "\n", module, ##__VA_ARGS__);

    // TODO

#ifdef __cpluscplus
}
#endif

#endif
