#ifndef _SESSION_QUEUE_H
#define _SESSION_QUEUE_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "session.h"

struct session_queue;
struct session_queue *session_queue_create();
void session_queue_destroy(struct session_queue *queue);

void session_queue_push(struct session_queue *queue, struct session *sess);
struct session *session_queue_pop(struct session_queue *queue);

#ifdef __cpluscplus
}
#endif

#endif
