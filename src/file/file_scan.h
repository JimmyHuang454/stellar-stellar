#ifndef _FILE_SCAN_H
#define _FILE_SCAN_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "log.h"

#define FILE_SCAN_LOG_ERROR(format, ...) LOG_ERROR("file_scan", format, ##__VA_ARGS__)
#define FILE_SCAN_LOG_DEBUG(format, ...) LOG_DEBUG("file_scan", format, ##__VA_ARGS__)

typedef int file_handle(const char *file, void *arg);
int file_scan(const char *dir, file_handle *cb, void *arg);

#ifdef __cpluscplus
}
#endif

#endif
