#ifndef _CONFIG_H
#define _CONFIG_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "session_manager.h"
#include "stellar.h"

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

struct system_config
{
    char app_symbol[64];
    char dev_symbol[64];

    uint8_t device_base;
    uint8_t device_offset;

    uint8_t nr_threads;
    uint16_t cpu_mask[MAX_THREAD_NUM];
};

struct config
{
    struct system_config sys_cfg;
    struct session_manager_config sess_mgr_cfg;
};

int config_load(struct config *cfg, const char *cfg_file);
void config_dump(struct config *cfg);

#ifdef __cpluscplus
}
#endif

#endif
