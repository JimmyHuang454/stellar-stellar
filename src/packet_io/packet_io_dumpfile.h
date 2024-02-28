#ifndef _PACKET_IO_DUMPFILE_H
#define _PACKET_IO_DUMPFILE_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "packet.h"

struct packet_io_dumpfile_confg
{
    char dumpfile_dir[256];
    uint8_t nr_threads;
};

struct packet_io_dumpfile;

struct packet_io_dumpfile *packet_io_dumpfile_create(struct packet_io_dumpfile_confg *config);
void packet_io_dumpfile_destory(struct packet_io_dumpfile *handle);
struct packet_io_stat *packet_io_dumpfile_stat(struct packet_io_dumpfile *handle);

int packet_io_dumpfile_init(struct packet_io_dumpfile *handle, uint16_t thread_id);
int packet_io_dumpfile_recv(struct packet_io_dumpfile *handle, uint16_t thread_id, struct packet **pkt);
void packet_io_dumpfile_send(struct packet_io_dumpfile *handle, uint16_t thread_id, struct packet *pkt);

#ifdef __cpluscplus
}
#endif

#endif
