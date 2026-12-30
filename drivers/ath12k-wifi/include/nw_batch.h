#pragma once
/* Include after nw_abi.h. Ownership of exactly the returned prefix transfers. */
enum { NW_BURST = 16 };
struct nw_frame { void *cookie; unsigned len; };
#ifdef __cplusplus
extern "C"
#endif
unsigned nw_wifi_enqueue(const struct nw_frame *, unsigned, nw_packet_reader, void (*)(void *));
