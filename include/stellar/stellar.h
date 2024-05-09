#ifndef _STELLAR_PUB_H
#define _STELLAR_PUB_H

#ifdef __cplusplus
extern "C"
{
#endif

#include <stdint.h>

uint16_t stellar_get_current_thread_index();

// return 0: success, -1: failed
int stellar_inject_tcp_flags(const struct session *sess, enum flow_direction inject_dir, uint8_t flags);
int stellar_inject_payload(const struct session *sess, enum flow_direction inject_dir, const char *payload, uint16_t len);
int stellar_inject_ctrl_msg(const struct session *sess, const struct sid_list *sids, const char *msg, uint16_t len);

#ifdef __cplusplus
}
#endif

#endif
