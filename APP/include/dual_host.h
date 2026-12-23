#ifndef IMMUROK_DUAL_HOST_H
#define IMMUROK_DUAL_HOST_H

#include <stdbool.h>
#include <stdint.h>

enum { DUAL_HOST_COUNT = 2, DUAL_HOST_INVALID_CONN = 0xffff };
enum { DUAL_HOST_REPLY_MAX = 29, DUAL_HOST_MATCH_LEN = 11 };

typedef struct {
    uint16_t conn;
    uint16_t generation;
    bool ready;
    bool ready_on_reply;
    bool self_unlink_committed;
    uint8_t reply_len;
    uint8_t reply[DUAL_HOST_REPLY_MAX];
    uint8_t match[DUAL_HOST_MATCH_LEN];
    bool match_queued;
    bool awaiting_ack;
    uint32_t match_tick;
    uint32_t reply_tick;
} dual_host_session_t;

typedef struct {
    dual_host_session_t host[DUAL_HOST_COUNT];
    uint16_t touch_generation[DUAL_HOST_COUNT];
    bool touch_ready[DUAL_HOST_COUNT];
} dual_host_t;

typedef enum { DUAL_TX_SENT, DUAL_TX_RETRY, DUAL_TX_DROP } dual_tx_result_t;
typedef dual_tx_result_t (*dual_send_fn)(uint16_t conn, const uint8_t *data, uint8_t len);

void dual_host_init(dual_host_t *state);
bool dual_host_connect(dual_host_t *state, unsigned slot, uint16_t conn);
void dual_host_disconnect(dual_host_t *state, uint16_t conn);
dual_host_session_t *dual_host_by_conn(dual_host_t *state, uint16_t conn);
void dual_host_touch(dual_host_t *state);
dual_host_session_t *dual_host_match_target(dual_host_t *state, unsigned slot);
void dual_host_invalidate_touches(dual_host_t *state);
bool dual_host_ack(dual_host_t *state, uint16_t conn);
bool dual_host_ota_allowed(bool recovery, bool encrypted, uint16_t owner, uint16_t requester);
bool dual_host_flush(dual_host_t *state, uint32_t now, uint32_t expiry, dual_send_fn send);


#ifdef IMMUROK_DUAL_HOST
extern bool g_dual_host_active;
extern uint8_t g_dual_host_pair_slot;
extern uint8_t g_dual_host_bitmap;
#else
#define g_dual_host_active false
#endif

#ifdef IMMUROK_DUAL_HOST_OTA
extern bool g_dual_host_recovery;
#endif

#endif
