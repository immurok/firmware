#include "dual_host.h"
#include <assert.h>
#include <stdio.h>

enum { WIN = 0, LINUX = 1, WIN_CONN = 3, LINUX_CONN = 7 };

static dual_host_t router;
static unsigned sends[2], last[2];
static bool retry_win;

static dual_tx_result_t mock_send(uint16_t conn, const uint8_t *data, uint8_t len)
{
    assert(conn == WIN_CONN || conn == LINUX_CONN);
    assert(len > 0);
    unsigned target = conn == WIN_CONN ? WIN : LINUX;
    if (target == WIN && retry_win)
        return DUAL_TX_RETRY;
    sends[target]++;
    last[target] = data[0];
    return DUAL_TX_SENT;
}

static void setup(void)
{
    dual_host_init(&router);
    sends[WIN] = sends[LINUX] = 0;
    retry_win = false;
    assert(dual_host_connect(&router, WIN, WIN_CONN));
    assert(dual_host_connect(&router, LINUX, LINUX_CONN));
    assert(!dual_host_connect(&router, WIN, 8));
    assert(!dual_host_connect(&router, LINUX, WIN_CONN));
    assert(!dual_host_connect(&router, 2, 8));
    router.host[WIN].ready = router.host[LINUX].ready = true;
}

static void queue_match(unsigned finger)
{
    dual_host_session_t *session = dual_host_match_target(&router, finger);
    assert(session);
    session->match_queued = true;
    session->match[0] = 0x25;
}

static void both_waiting_and_ack(void)
{
    setup();
    dual_host_touch(&router);
    queue_match(WIN);
    queue_match(LINUX);
    retry_win = true;
    assert(dual_host_flush(&router, 1, 100, mock_send));
    assert(sends[WIN] == 0 && sends[LINUX] == 1 && last[LINUX] == 0x25);
    assert(!dual_host_ack(&router, WIN_CONN));
    assert(router.host[WIN].match_queued);
    assert(dual_host_ack(&router, LINUX_CONN));
    assert(!dual_host_ack(&router, LINUX_CONN));
    retry_win = false;
    assert(!dual_host_flush(&router, 2, 100, mock_send));
    assert(sends[WIN] == 1 && last[WIN] == 0x25 && sends[LINUX] == 1);
    assert(!dual_host_ack(&router, LINUX_CONN));
    assert(dual_host_ack(&router, WIN_CONN));
    assert(!dual_host_match_target(&router, 5));
}

static void disconnect_during_work(unsigned disconnected)
{
    setup();
    unsigned other = 1 - disconnected;
    uint16_t conn = router.host[disconnected].conn;
    dual_host_touch(&router);
    queue_match(disconnected);
    queue_match(other);
    router.host[disconnected].reply_len = 1;
    router.host[disconnected].awaiting_ack = true;

    dual_host_disconnect(&router, conn);
    assert(!dual_host_match_target(&router, disconnected));
    assert(dual_host_match_target(&router, other));
    assert(!dual_host_ack(&router, conn));

    assert(dual_host_connect(&router, disconnected, conn));   // handle reuse
    assert(!dual_host_ack(&router, conn));
    router.host[disconnected].ready = true;
    assert(!dual_host_match_target(&router, disconnected)); // old touch
    assert(!dual_host_flush(&router, 1, 100, mock_send));
    assert(sends[disconnected] == 0 && sends[other] == 1);

    dual_host_touch(&router);
    queue_match(disconnected);
    assert(!dual_host_flush(&router, 2, 100, mock_send));
    assert(sends[disconnected] == 1 && sends[other] == 1);

    dual_host_disconnect(&router, conn);
    dual_host_touch(&router); // target offline before this touch
    assert(!dual_host_match_target(&router, disconnected));
    assert(dual_host_match_target(&router, other));
    assert(!dual_host_flush(&router, 3, 100, mock_send));
    assert(sends[WIN] == 1 && sends[LINUX] == 1);
}

static void replies_and_expiry(void)
{
    setup();
    router.host[WIN].ready = false;
    router.host[WIN].ready_on_reply = true;
    router.host[WIN].reply[0] = 0x38;
    router.host[WIN].reply_len = 1;
    router.host[LINUX].reply[0] = 0xff; // rejected approval command
    router.host[LINUX].reply_len = 1;
    retry_win = true;
    assert(dual_host_flush(&router, 1, 100, mock_send));
    assert(!router.host[WIN].ready && sends[WIN] == 0);
    assert(last[LINUX] == 0xff && sends[LINUX] == 1);
    dual_host_touch(&router);
    assert(!dual_host_match_target(&router, WIN));

    retry_win = false;
    assert(!dual_host_flush(&router, 2, 100, mock_send));
    assert(router.host[WIN].ready && last[WIN] == 0x38 && sends[WIN] == 1);
    assert(!dual_host_match_target(&router, WIN)); // readiness came after touch
    dual_host_touch(&router);
    queue_match(WIN);
    assert(!dual_host_flush(&router, 100, 100, mock_send));
    assert(sends[WIN] == 1 && sends[LINUX] == 1);
}

static void route_change_discards_the_old_touch_and_retry(void)
{
    setup();
    dual_host_touch(&router);
    queue_match(WIN);
    queue_match(LINUX);
    dual_host_invalidate_touches(&router);
    assert(!dual_host_match_target(&router, WIN) && !dual_host_match_target(&router, LINUX));
    assert(!dual_host_flush(&router, 1, 100, mock_send));
    assert(sends[WIN] == 0 && sends[LINUX] == 0);
    dual_host_touch(&router);
    queue_match(LINUX);
    assert(!dual_host_flush(&router, 2, 100, mock_send));
    assert(sends[WIN] == 0 && sends[LINUX] == 1);
}

static void ota_requires_recovery_and_the_encrypted_owner(void)
{
    assert(!dual_host_ota_allowed(false, true, WIN_CONN, WIN_CONN));
    assert(!dual_host_ota_allowed(true, false, WIN_CONN, WIN_CONN));
    assert(!dual_host_ota_allowed(true, true, WIN_CONN, LINUX_CONN));
    assert(!dual_host_ota_allowed(true, true, DUAL_HOST_INVALID_CONN, DUAL_HOST_INVALID_CONN));
    assert(dual_host_ota_allowed(true, true, WIN_CONN, WIN_CONN));
}

int main(void)
{
    both_waiting_and_ack();
    disconnect_during_work(WIN);
    disconnect_during_work(LINUX);
    replies_and_expiry();
    route_change_discards_the_old_touch_and_retry();
    ota_requires_recovery_and_the_encrypted_owner();
    puts("dual host: routing, disconnect/handle reuse, offline, replies, retry, ACK, expiry and OTA owner gate passed");
    return 0;
}
