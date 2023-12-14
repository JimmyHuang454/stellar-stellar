#include <gtest/gtest.h>

#include "session_pool.h"
#include "session_table.h"

#define SESSION_KEY_IPV4_TCP(name)                        \
    struct session_key name;                              \
    memset(&name, 0, sizeof(struct session_key));         \
    (name).ip_type = IP_TYPE_V4;                          \
    (name).src_addr.v4.s_addr = inet_addr("192.168.1.2"); \
    (name).dst_addr.v4.s_addr = inet_addr("192.168.1.3"); \
    (name).src_port = htons(1234);                        \
    (name).dst_port = htons(5678);                        \
    (name).ip_proto = IPPROTO_TCP;                        \
    (name).security_zone = 0;

#define SESSION_KEY_IPV6_UDP(name)                                           \
    struct session_key name;                                                 \
    memset(&name, 0, sizeof(struct session_key));                            \
    (name).ip_type = IP_TYPE_V6;                                             \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:8329", &(name).src_addr.v6); \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:832a", &(name).dst_addr.v6); \
    (name).src_port = htons(1234);                                           \
    (name).dst_port = htons(5678);                                           \
    (name).ip_proto = IPPROTO_UDP;                                           \
    (name).security_zone = 0;

#define SESSION_KEY_IPV6_TCP(name)                                           \
    struct session_key name;                                                 \
    memset(&name, 0, sizeof(struct session_key));                            \
    (name).ip_type = IP_TYPE_V6;                                             \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:8329", &(name).src_addr.v6); \
    inet_pton(AF_INET6, "2001:db8:0:0:0:ff00:42:832a", &(name).dst_addr.v6); \
    (name).src_port = htons(1234);                                           \
    (name).dst_port = htons(5678);                                           \
    (name).ip_proto = IPPROTO_TCP;                                           \
    (name).security_zone = 0;

static void session_free_callback(struct session *sess, void *arg)
{
    if (sess)
    {
        struct session_pool *sess_pool = (struct session_pool *)arg;
        session_pool_free(sess_pool, sess);
        sess = NULL;
    }
}

TEST(SESSION_TABLE, OP_SESSION)
{
    struct session *sess1 = NULL;
    struct session *sess2 = NULL;
    struct session *sess3 = NULL;
    struct session_pool *sess_pool = NULL;
    struct session_table *sess_table = NULL;

    SESSION_KEY_IPV4_TCP(sess1_key);
    SESSION_KEY_IPV6_UDP(sess2_key);
    SESSION_KEY_IPV6_TCP(sess3_key);

    struct session_key sess1_key_reversed;
    struct session_key sess2_key_reversed;
    struct session_key sess3_key_reversed;

    session_key_reverse(&sess1_key, &sess1_key_reversed);
    session_key_reverse(&sess2_key, &sess2_key_reversed);
    session_key_reverse(&sess3_key, &sess3_key_reversed);

    // Create
    sess_pool = session_pool_create(3);
    EXPECT_TRUE(sess_pool != NULL);
    sess_table = session_table_create();
    EXPECT_TRUE(sess_table != NULL);
    session_table_set_freecb(sess_table, session_free_callback, sess_pool);

    // Add
    sess1 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess1 != NULL);
    session_set_id(sess1, 1);
    session_set_key(sess1, &sess1_key);

    sess2 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess2 != NULL);
    session_set_id(sess2, 2);
    session_set_key(sess2, &sess2_key);

    sess3 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess3 != NULL);
    session_set_id(sess3, 3);
    session_set_key(sess3, &sess3_key);

    EXPECT_TRUE(session_table_add_session(sess_table, &sess1_key, sess1) == 0);
    EXPECT_TRUE(session_table_get_count(sess_table) == 1);
    EXPECT_TRUE(session_table_add_session(sess_table, &sess2_key, sess2) == 0);
    EXPECT_TRUE(session_table_get_count(sess_table) == 2);
    EXPECT_TRUE(session_table_add_session(sess_table, &sess3_key, sess3) == 0);
    EXPECT_TRUE(session_table_get_count(sess_table) == 3);

    // Search
    EXPECT_TRUE(session_table_find_session(sess_table, &sess1_key) == sess1);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess2_key) == sess2);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess3_key) == sess3);

    EXPECT_TRUE(session_table_find_session(sess_table, &sess1_key_reversed) == sess1);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess2_key_reversed) == sess2);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess3_key_reversed) == sess3);

    // Delete
    session_table_delete_session(sess_table, &sess1_key);
    EXPECT_TRUE(session_table_get_count(sess_table) == 2);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess1_key) == NULL);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess1_key_reversed) == NULL);

    session_table_delete_session(sess_table, &sess2_key_reversed);
    EXPECT_TRUE(session_table_get_count(sess_table) == 1);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess2_key) == NULL);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess2_key_reversed) == NULL);

    session_table_delete_session(sess_table, &sess3_key);
    EXPECT_TRUE(session_table_get_count(sess_table) == 0);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess3_key) == NULL);
    EXPECT_TRUE(session_table_find_session(sess_table, &sess3_key_reversed) == NULL);

    // Destroy
    session_table_destroy(sess_table);
    session_pool_destroy(sess_pool);
}

TEST(SESSION_TABLE, FIND_OLDEST_NEWEST)
{
    struct session *sess1 = NULL;
    struct session *sess2 = NULL;
    struct session *sess3 = NULL;
    struct session_pool *sess_pool = NULL;
    struct session_table *sess_table = NULL;

    SESSION_KEY_IPV4_TCP(sess1_key);
    SESSION_KEY_IPV6_UDP(sess2_key);
    SESSION_KEY_IPV6_TCP(sess3_key);

    // Create
    sess_pool = session_pool_create(3);
    EXPECT_TRUE(sess_pool != NULL);
    sess_table = session_table_create();
    EXPECT_TRUE(sess_table != NULL);
    session_table_set_freecb(sess_table, session_free_callback, sess_pool);

    // Add Session

    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == NULL);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == NULL);

    sess1 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess1 != NULL);
    session_set_id(sess1, 1);
    session_set_key(sess1, &sess1_key);
    EXPECT_TRUE(session_table_add_session(sess_table, &sess1_key, sess1) == 0);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == sess1);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == sess1);

    sess2 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess2 != NULL);
    session_set_id(sess2, 2);
    session_set_key(sess2, &sess2_key);
    EXPECT_TRUE(session_table_add_session(sess_table, &sess2_key, sess2) == 0);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == sess1);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == sess2);

    sess3 = session_pool_alloc(sess_pool);
    EXPECT_TRUE(sess3 != NULL);
    session_set_id(sess3, 3);
    session_set_key(sess3, &sess3_key);
    EXPECT_TRUE(session_table_add_session(sess_table, &sess3_key, sess3) == 0);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == sess1);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == sess3);

    // Delete Session

    session_table_delete_session(sess_table, &sess1_key);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == sess2);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == sess3);

    session_table_delete_session(sess_table, &sess2_key);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == sess3);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == sess3);

    session_table_delete_session(sess_table, &sess3_key);
    EXPECT_TRUE(session_table_find_oldest_session(sess_table) == NULL);
    EXPECT_TRUE(session_table_find_newest_session(sess_table) == NULL);

    // Destroy
    session_table_destroy(sess_table);
    session_pool_destroy(sess_pool);
}

int main(int argc, char **argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
