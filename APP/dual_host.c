#include "dual_host.h"
#include <string.h>

void dual_host_init(dual_host_t *state)
{
    memset(state, 0, sizeof(*state));
    for (unsigned i = 0; i < DUAL_HOST_COUNT; ++i)
        state->host[i].conn = DUAL_HOST_INVALID_CONN;
}

dual_host_session_t *dual_host_by_conn(dual_host_t *state, uint16_t conn)
{
    if (conn == DUAL_HOST_INVALID_CONN)
        return NULL;
    for (unsigned i = 0; i < DUAL_HOST_COUNT; ++i)
        if (state->host[i].conn == conn)
            return &state->host[i];
    return NULL;
}

bool dual_host_connect(dual_host_t *state, unsigned slot, uint16_t conn)
{
    if (slot >= DUAL_HOST_COUNT || conn == DUAL_HOST_INVALID_CONN ||
        dual_host_by_conn(state, conn) || state->host[slot].conn != DUAL_HOST_INVALID_CONN)
        return false;
    state->host[slot].conn = conn;
    return true;
}

void dual_host_disconnect(dual_host_t *state, uint16_t conn)
{
    dual_host_session_t *session = dual_host_by_conn(state, conn);
    if (!session)
        return;
    unsigned slot = session - state->host;
    state->touch_ready[slot] = false;
    uint16_t generation = session->generation + 1;
    memset(session, 0, sizeof(*session));
    session->generation = generation;
    session->conn = DUAL_HOST_INVALID_CONN;
}

void dual_host_touch(dual_host_t *state)
{
    for (unsigned i = 0; i < DUAL_HOST_COUNT; ++i) {
        state->touch_generation[i] = state->host[i].generation;
        state->touch_ready[i] = state->host[i].ready;
    }
}

dual_host_session_t *dual_host_match_target(dual_host_t *state, unsigned slot)
{
    if (slot >= DUAL_HOST_COUNT)
        return NULL;
    dual_host_session_t *session = &state->host[slot];
    if (!state->touch_ready[slot] || !session->ready ||
        session->generation != state->touch_generation[slot])
        return NULL;
    return session;
}

void dual_host_invalidate_touches(dual_host_t *state)
{
    for (unsigned i = 0; i < DUAL_HOST_COUNT; ++i) {
        state->touch_ready[i] = false;
        state->host[i].match_queued = false;
        state->host[i].awaiting_ack = false;
    }
}

bool dual_host_ack(dual_host_t *state, uint16_t conn)
{
    dual_host_session_t *session = dual_host_by_conn(state, conn);
    if (!session || !session->awaiting_ack)
        return false;
    session->awaiting_ack = false;
    return true;
}

bool dual_host_ota_allowed(bool recovery, bool encrypted, uint16_t owner, uint16_t requester)
{
    return recovery && encrypted && owner != DUAL_HOST_INVALID_CONN && requester == owner;
}

bool dual_host_flush(dual_host_t *state, uint32_t now, uint32_t expiry, dual_send_fn send)
{
    bool pending = false;
    for (unsigned i = 0; i < DUAL_HOST_COUNT; ++i) {
        dual_host_session_t *session = &state->host[i];
        if (session->reply_len) {
            dual_tx_result_t result = DUAL_TX_DROP;
            if (now - session->reply_tick < expiry)
                result = send(session->conn, session->reply, session->reply_len);
            if (result != DUAL_TX_RETRY) {
                if (result == DUAL_TX_SENT && session->ready_on_reply)
                    session->ready = true;
                session->reply_len = 0;
                session->ready_on_reply = false;
            }
        }
        if (session->match_queued && now - session->match_tick >= expiry)
            session->match_queued = false;
        if (session->match_queued && !session->reply_len) {
            dual_tx_result_t result = send(session->conn, session->match, sizeof(session->match));
            if (result != DUAL_TX_RETRY) {
                session->match_queued = false;
                session->awaiting_ack = result == DUAL_TX_SENT;
            }
        }
        pending |= session->reply_len || session->match_queued;
    }
    return pending;
}
