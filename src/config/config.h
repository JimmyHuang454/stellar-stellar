#ifndef _CONFIG_H
#define _CONFIG_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "packet_io.h"
#include "ip_reassembly.h"
#include "session_manager.h"

#define CONFIG_LOG_ERROR(format, ...) LOG_ERROR("config", format, ##__VA_ARGS__)
#define CONFIG_LOG_DEBUG(format, ...) LOG_DEBUG("config", format, ##__VA_ARGS__)

struct device_options
{
    uint8_t device_base;
    uint8_t device_offset;
};

struct config
{
    struct device_options device_opts;
    struct packet_io_options packet_io_opts;
    struct ip_reassembly_options ip_reassembly_opts;
    struct session_manager_options session_manager_opts;
};

// return  0: success
// retuun -1: failed
int parse_config_file(const char *file, struct config *config);
void print_config_options(struct config *config);

#ifdef __cpluscplus
}
#endif

#endif
