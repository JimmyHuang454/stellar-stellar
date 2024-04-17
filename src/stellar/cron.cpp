#include "cron.h"

#ifndef container_of
#define container_of(ptr, type, member) \
    (type *)((char *)(ptr) - (char *)&((type *)0)->member)
#endif

struct thread_cron
{
    struct timeouts *timeouts;
};

struct thread_cron *thread_cron_new(uint64_t now)
{
    timeout_error_t err;
    struct thread_cron *cron = (struct thread_cron *)calloc(1, sizeof(struct thread_cron));
    if (cron == NULL)
    {
        return NULL;
    }

    cron->timeouts = timeouts_open(0, &err);
    if (cron->timeouts == NULL)
    {
        goto error_out;
    }
    timeouts_update(cron->timeouts, now);

    return cron;

error_out:
    thread_cron_free(cron);
    return NULL;
}

void thread_cron_free(struct thread_cron *cron)
{
    if (cron)
    {
        if (cron->timeouts)
        {
            timeouts_close(cron->timeouts);
        }
        free(cron);
        cron = NULL;
    }
}

void thread_cron_run(struct thread_cron *cron, uint64_t now)
{
    struct timeout *timeout;
    timeouts_update(cron->timeouts, now);
    while ((timeout = timeouts_get(cron->timeouts)))
    {
        struct cron_task *task = container_of(timeout, struct cron_task, timeout);
        task->callback(task->data);
    }
}

void thread_cron_add_task(struct thread_cron *cron, struct cron_task *task)
{
    timeout_init(&task->timeout, TIMEOUT_INT);
    timeouts_add(cron->timeouts, &task->timeout, task->cycle);
}

void thread_cron_del_task(struct thread_cron *cron, struct cron_task *task)
{
    timeouts_del(cron->timeouts, &task->timeout);
}
