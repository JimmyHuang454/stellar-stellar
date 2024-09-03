#include "stellar/stellar.h"
#include "stellar/session.h"
#include "stellar/stellar_mq.h"
#include "stellar/stellar_exdata.h"

struct session //stub just for test
{
    enum session_state sess_state;
	int payload_len;
	char *payload;
};

void session_set_current_state(struct session *sess, enum session_state sess_state);
void dummy_set_direction(int dir);