#ifndef _CONFIG_H
#define _CONFIG_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "stellar.h"
#include "packet_io.h"
#include "ip_reassembly.h"
#include "session_manager.h"

#define CONFIG_LOG_ERROR(format, ...) LOG_ERROR("config", format, ##__VA_ARGS__)
#ifndef CONFIG_LOG_ERROR
#define CONFIG_LOG_ERROR(format, ...) \
    fprintf(stderr, "ERROR (config), " format "\n", ##__VA_ARGS__);
#endif
#define CONFIG_LOG_DEBUG(format, ...) LOG_DEBUG("config", format, ##__VA_ARGS__)
#ifndef CONFIG_LOG_DEBUG
#define CONFIG_LOG_DEBUG(format, ...) \
    fprintf(stderr, "DEBUG (config), " format "\n", ##__VA_ARGS__);
#endif

struct device_config
{
    uint8_t device_base;
    uint8_t device_offset;
};

struct config
{
    struct device_config dev_cfg;
    struct packet_io_config pkt_io_cfg;
    struct ip_reassembly_config ip_reass_cfg;
    struct session_manager_config sess_mgr_cfg;
};

int config_load(struct config *cfg, const char *cfg_file);
void config_dump(struct config *cfg);

#ifdef __cpluscplus
}
#endif

#endif
