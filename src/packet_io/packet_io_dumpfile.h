#ifndef _PACKET_IO_DUMPFILE_H
#define _PACKET_IO_DUMPFILE_H

#ifdef __cpluscplus
extern "C"
{
#endif

#include "packet.h"

struct packet_io_dumpfile_opts
{
    char dumpfile_dir[256];
    uint8_t nr_threads;
};

struct packet_io_dumpfile;

struct packet_io_dumpfile *packet_io_dumpfile_new(struct packet_io_dumpfile_opts *opts);
void packet_io_dumpfile_free(struct packet_io_dumpfile *handle);
struct packet_io_stat *packet_io_dumpfile_stat(struct packet_io_dumpfile *handle);

int packet_io_dumpfile_init(struct packet_io_dumpfile *handle, uint16_t thread_id);
int packet_io_dumpfile_recv(struct packet_io_dumpfile *handle, uint16_t thread_id, struct packet *pkts, int nr_pkts);
void packet_io_dumpfile_send(struct packet_io_dumpfile *handle, uint16_t thread_id, struct packet *pkts, int nr_pkts);

#ifdef __cpluscplus
}
#endif

#endif
