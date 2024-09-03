#include "stellar/stellar.h"
#include "stellar/session.h"
#include "stellar/stellar_mq.h"
#include "stellar/stellar_exdata.h"

#define DUMMY_TCP_TOPIC_ID 1
#define DUMMY_UDP_TOPIC_ID 2

struct session //stub just for test
{
	int payload_len;
	char *payload;
};

void session_set_current_payload(struct session *sess, char *payload, int payload_len);

void *session_flags_plugin_init(struct stellar *st);
void session_flags_plugin_exit(void *arg);