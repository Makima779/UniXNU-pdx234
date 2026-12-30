#pragma once
#include "../kernel/sys/nx789j_iris.h"
#include <stddef.h>
int pdx_read_stats(int stats,char *buf,size_t *cap);
int pdx_open(void);
int pdx_close(int port);
int pdx_call(int port,unsigned long cmd,void *arg);
