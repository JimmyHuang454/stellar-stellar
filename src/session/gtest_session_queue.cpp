#include <gtest/gtest.h>

#include "session_private.h"
#include "session_queue.h"

TEST(SESSION_QUEUE, POP_PUSH)
{
    struct session sess1;
    struct session sess2;
    struct session_queue *queue = NULL;

    queue = session_queue_create();
    EXPECT_TRUE(queue != NULL);

    EXPECT_TRUE(session_queue_pop(queue) == NULL);
    session_queue_push(queue, &sess1);
    session_queue_push(queue, &sess2);
    EXPECT_TRUE(session_queue_pop(queue) == &sess1);
    EXPECT_TRUE(session_queue_pop(queue) == &sess2);
    EXPECT_TRUE(session_queue_pop(queue) == NULL);

    session_queue_destroy(queue);
}

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
