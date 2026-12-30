#pragma once
#include "QcomGlink.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    uint32_t deferred, returned, doneIn, readIn, readOut, given, again;
    uint32_t owed, lcid, reuse, notified;
} ModemCredit;
int qcom_glink_poll_modem(QcomGlink *,ModemCredit *);
#ifdef __cplusplus
}
#endif
