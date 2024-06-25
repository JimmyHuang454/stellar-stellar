#pragma once

#ifdef __cplusplus
extern "C"
{
#endif

struct lock_free_queue;

struct lock_free_queue *lock_free_queue_new(uint32_t size);
void lock_free_queue_free(struct lock_free_queue *queue);
int lock_free_queue_empty(struct lock_free_queue *queue);

int lock_free_queue_push(struct lock_free_queue *queue, void *data);
void lock_free_queue_pop(struct lock_free_queue *queue, void **data);

#ifdef __cplusplus
}
#endif
