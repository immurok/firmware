/*
 * hs_ble.c — 模拟主机的 BLE 部分
 *
 *   扫描 "immurok IK-1" → 连接（初始参数取策略 init）→ Just Works 配对 + bond
 *   → 发现 immurok 服务并订阅 RSP（拿设备自己上报的 0xF0 参数帧做对照）
 *   → 之后外设每发一次连接参数更新请求，按 hs_policy 决定怎么回、怎么改。
 *
 * 外设的请求有两条路：
 *   - L2CAP Connection Parameter Update Request（CH592 的
 *     GAPRole_PeripheralConnParamUpdateReq 走的就是这条）
 *     → BLE_GAP_EVENT_L2CAP_UPDATE_REQ
 *   - LL Connection Parameters Request Procedure
 *     → BLE_GAP_EVENT_CONN_UPDATE_REQ
 * 两条都接。L2CAP 那条 NimBLE 只让应用选接受/拒绝，所以回调一律返回非 0
 * （NimBLE 于是不替我们改参数，并拼一个 REJECT 响应），再由
 * __wrap_ble_l2cap_sig_tx 把这个响应改写成策略要的结果或直接丢掉；参数更新
 * 由本文件自己择时发起。LL 那条没有「不回应」和「接受但不改」的表达方式，
 * 这两种模式下退化为拒绝，req 事件里 why 会标 "ll_no_such_rsp"。
 */
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "host/ble_hs.h"
#include "host/ble_gap.h"
#include "host/ble_gatt.h"
#include "host/ble_store.h"
#include "host/util/util.h"
#include "os/os_mbuf.h"

#include "hs_ble.h"
#include "hs_out.h"

/* immurok GATT（与 firmware/Profile/immurokservice.c 对齐；128-bit 小端） */
#define IMMUROK_UUID_SVC \
    BLE_UUID128_INIT(0xd9, 0x95, 0x65, 0xbe, 0xea, 0xe4, 0xfe, 0xb9, \
                     0xf9, 0x48, 0x68, 0x76, 0x19, 0x99, 0x52, 0x45)
#define IMMUROK_UUID_CMD \
    BLE_UUID128_INIT(0xe1, 0x86, 0x81, 0x77, 0x4e, 0x8d, 0x77, 0x8b, \
                     0x2c, 0x4b, 0x92, 0x39, 0x1f, 0x7e, 0x53, 0x8a)
#define IMMUROK_UUID_RSP \
    BLE_UUID128_INIT(0x89, 0xe2, 0x28, 0x60, 0x48, 0x70, 0xfc, 0xb3, \
                     0xd1, 0x44, 0xf6, 0x8c, 0x0d, 0x66, 0xa1, 0x76)
#define IMMUROK_ADV_NAME          "immurok IK-1"
#define IMMUROK_NTF_PARAM_UPDATE  0xF0   /* [F0][itvl:2 BE][lat:1][timeout:2 BE] */
#define IMMUROK_CMD_GET_CONN_PARAMS 0x03 /* rsp [03][00][itvl:2][lat:2][timeout:2] BE */

#define L2CAP_SIG_OP_UPDATE_RSP   0x13
#define L2CAP_UPDATE_RSP_LEN      6      /* code, id, len:2, result:2 */

#define CONNECT_TIMEOUT_MS   8000
#define ONESHOT_TIMEOUT_US   (15 * 1000 * 1000LL)   /* connect 命令等目标出现的上限 */
#define BLOCK_AFTER_FAIL_US  (5 * 1000 * 1000LL)    /* 连接失败后暂不重连该地址 */
#define BLOCK_AFTER_PAIR_US  (30 * 1000 * 1000LL)   /* 配对被拒（多半是已配对的槽） */
#define SEEN_MAX             16
#define SEEN_AGE_MAX_US      (60 * 1000 * 1000LL)

typedef enum { ST_IDLE = 0, ST_SCAN, ST_CONNECTING, ST_CONNECTED } st_t;

typedef struct {
    bool       used;
    ble_addr_t addr;
    bool       name_ok;
    int8_t     rssi;
    int64_t    last_us;
    int64_t    block_until_us;
} seen_t;

static struct {
    ble_addr_t addr;
    char       mac[18];
    uint16_t   h;
    int64_t    t_conn_us;
    uint32_t   req_n;        /* 本连接收到的参数请求数 */
    uint16_t   ovr_used;     /* 本连接已做的覆盖次数 */
    bool       encrypted;
    bool       ready;        /* immurok RSP 已订阅 */
    bool       repair_tried;
    uint16_t   svc_start, svc_end, cmd_h, rsp_h, cccd_h;
} s_c;

static SemaphoreHandle_t s_lock;       /* 递归锁：host 任务回调 / 串口命令 / esp_timer */
static hs_policy_t s_pol;
static st_t     s_state = ST_IDLE;
static bool     s_synced;
static uint8_t  s_own_addr_type;
static bool     s_auto = true;
static bool     s_scan_on;
static bool     s_oneshot;             /* connect 命令：连上一台就算数 */
static bool     s_has_target;          /* auto/oneshot 只认这个 MAC */
static uint8_t  s_target[6];
static int      s_rssi_min = -75;
static seen_t   s_seen[SEEN_MAX];

static esp_timer_handle_t s_apply_timer, s_ovr_timer, s_per_timer, s_oneshot_timer;
static hs_params_t s_pending;          /* apply 定时器到点要下发的参数 */
static bool        s_pending_ovr;      /* 下发后是否接着排覆盖 */

/* L2CAP 响应钩子（只在 host 任务里读写：回调置位 → 同一调用栈里紧接着发响应） */
static bool      s_rsp_armed;
static hs_mode_t s_rsp_action;
static uint32_t  s_rsp_hits;

static int gap_event_cb(struct ble_gap_event *event, void *arg);

#define LOCK()   xSemaphoreTakeRecursive(s_lock, portMAX_DELAY)
#define UNLOCK() xSemaphoreGiveRecursive(s_lock)

/* ---------- 小工具 ---------- */

static void mac_to_str(const ble_addr_t *a, char out[18])
{
    /* NimBLE addr.val 是小端，人类习惯大端展示 */
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             a->val[5], a->val[4], a->val[3], a->val[2], a->val[1], a->val[0]);
}

/* interval 单位 → "37.50" */
static const char *itvl_str(uint16_t u, char buf[12])
{
    uint32_t ms100 = (uint32_t)u * 125;
    snprintf(buf, 12, "%" PRIu32 ".%02" PRIu32, ms100 / 100, ms100 % 100);
    return buf;
}

/* 请求/目标参数（区间）→ JSON 片段 */
static const char *range_json(const hs_params_t *p, char *buf, size_t cap)
{
    char a[12], b[12];
    snprintf(buf, cap, "\"itvl_min_ms\":%s,\"itvl_max_ms\":%s,\"lat\":%u,\"to_ms\":%u",
             itvl_str(p->itvl_min, a), itvl_str(p->itvl_max, b),
             p->latency, (unsigned)p->timeout * 10);
    return buf;
}

/* 当前生效参数 → JSON 片段；取不到返回空串 */
static const char *cur_json(uint16_t h, char *buf, size_t cap)
{
    struct ble_gap_conn_desc d;
    buf[0] = '\0';
    if (ble_gap_conn_find(h, &d) == 0) {
        char a[12];
        snprintf(buf, cap, "\"itvl_ms\":%s,\"lat\":%u,\"to_ms\":%u",
                 itvl_str(d.conn_itvl, a), d.conn_latency,
                 (unsigned)d.supervision_timeout * 10);
    }
    return buf;
}

static uint32_t ms_since_conn(void)
{
    return (uint32_t)((esp_timer_get_time() - s_c.t_conn_us) / 1000);
}

/* 给状态灯用：LED 任务里不加锁读，读到过渡瞬间的旧值只差一拍 */
hs_led_state_t hs_ble_led_state(void)
{
    switch (s_state) {
    case ST_SCAN:       return HS_LED_SCAN;
    case ST_CONNECTING: return HS_LED_CONNECTING;
    case ST_CONNECTED:  return s_c.ready ? HS_LED_READY : HS_LED_CONNECTED;
    default:            return HS_LED_IDLE;
    }
}

static const char *state_name(void)
{
    switch (s_state) {
    case ST_SCAN:       return "scan";
    case ST_CONNECTING: return "connecting";
    case ST_CONNECTED:  return s_c.ready ? "ready" : (s_c.encrypted ? "encrypted" : "connected");
    default:            return "idle";
    }
}

/* ---------- 观察表 ---------- */

static seen_t *seen_find(const ble_addr_t *addr)
{
    for (int i = 0; i < SEEN_MAX; i++) {
        if (s_seen[i].used && ble_addr_cmp(&s_seen[i].addr, addr) == 0) return &s_seen[i];
    }
    return NULL;
}

static seen_t *seen_create(const ble_addr_t *addr)
{
    seen_t *victim = NULL;
    for (int i = 0; i < SEEN_MAX; i++) {
        if (!s_seen[i].used) { victim = &s_seen[i]; break; }
        if (victim == NULL || s_seen[i].last_us < victim->last_us) victim = &s_seen[i];
    }
    memset(victim, 0, sizeof(*victim));
    victim->used = true;
    victim->addr = *addr;
    return victim;
}

static void seen_block(const ble_addr_t *addr, int64_t us)
{
    seen_t *p = seen_find(addr);
    if (p != NULL) p->block_until_us = esp_timer_get_time() + us;
}

/* ---------- 扫描 / 连接 ---------- */

static void scan_sync(void)
{
    if (!s_synced || s_state == ST_CONNECTING || s_state == ST_CONNECTED) return;
    bool want = s_auto || s_scan_on || s_oneshot;
    if (!want) {
        if (ble_gap_disc_active()) ble_gap_disc_cancel();
        s_state = ST_IDLE;
        return;
    }
    if (ble_gap_disc_active()) { s_state = ST_SCAN; return; }
    struct ble_gap_disc_params dp = {
        .itvl = 96,                /* 60ms */
        .window = 48,              /* 30ms */
        .passive = 0,              /* 名字在 scan rsp 里 */
        .filter_duplicates = 0,
    };
    int rc = ble_gap_disc(s_own_addr_type, BLE_HS_FOREVER, &dp, gap_event_cb, NULL);
    if (rc == 0) {
        s_state = ST_SCAN;
    } else {
        s_state = ST_IDLE;
        hs_emit("warn", "\"msg\":\"scan_start_failed\",\"rc\":%d", rc);
    }
}

static void try_connect(seen_t *p)
{
    if (ble_gap_disc_cancel() != 0 && ble_gap_disc_active()) return;

    memset(&s_c, 0, sizeof(s_c));
    s_c.addr = p->addr;
    s_c.h = BLE_HS_CONN_HANDLE_NONE;
    mac_to_str(&p->addr, s_c.mac);

    struct ble_gap_conn_params cp = {
        .scan_itvl = 0x0010, .scan_window = 0x0010,
        .itvl_min = s_pol.init.itvl_min, .itvl_max = s_pol.init.itvl_max,
        .latency = s_pol.init.latency,
        .supervision_timeout = s_pol.init.timeout,
    };
    char rj[96];
    hs_emit("connecting", "\"mac\":\"%s\",\"rssi\":%d,%s", s_c.mac, p->rssi,
            range_json(&s_pol.init, rj, sizeof(rj)));
    s_state = ST_CONNECTING;
    int rc = ble_gap_connect(s_own_addr_type, &s_c.addr, CONNECT_TIMEOUT_MS,
                             &cp, gap_event_cb, NULL);
    if (rc != 0) {
        hs_emit("connect_fail", "\"mac\":\"%s\",\"rc\":%d", s_c.mac, rc);
        p->block_until_us = esp_timer_get_time() + BLOCK_AFTER_FAIL_US;
        s_state = ST_IDLE;
        scan_sync();
    }
}

static void handle_disc(const struct ble_gap_disc_desc *disc)
{
    struct ble_hs_adv_fields f;
    if (ble_hs_adv_parse_fields(&f, disc->data, disc->length_data) != 0) return;
    bool name_match = f.name != NULL && f.name_len == strlen(IMMUROK_ADV_NAME) &&
                      memcmp(f.name, IMMUROK_ADV_NAME, f.name_len) == 0;
    bool is_target = s_has_target && memcmp(disc->addr.val, s_target, 6) == 0;

    seen_t *p = seen_find(&disc->addr);
    if (p == NULL) {
        if (!name_match && !is_target) return;
        p = seen_create(&disc->addr);
    }
    p->rssi = disc->rssi;
    p->last_us = esp_timer_get_time();
    if (name_match) p->name_ok = true;

    if (s_state != ST_SCAN || !(s_auto || s_oneshot)) return;
    if (s_has_target) {
        if (!is_target) return;        /* 指定了 MAC：不看名字和信号 */
    } else {
        if (!p->name_ok || p->rssi < s_rssi_min) return;
    }
    if (p->last_us < p->block_until_us) return;
    try_connect(p);
}

/* ---------- 参数更新 ---------- */

static int do_update(const hs_params_t *p, const char *why)
{
    struct ble_gap_upd_params u = {
        .itvl_min = p->itvl_min, .itvl_max = p->itvl_max,
        .latency = p->latency, .supervision_timeout = p->timeout,
    };
    int rc = ble_gap_update_params(s_c.h, &u);
    char rj[96];
    /* rc=0 只表示请求已交给控制器；真正生效看随后的 params 事件 */
    hs_emit("update", "\"why\":\"%s\",\"dt\":%" PRIu32 ",%s,\"rc\":%d",
            why, ms_since_conn(), range_json(p, rj, sizeof(rj)), rc);
    return rc;
}

static void ovr_arm(void)
{
    if (s_pol.ovr_count == 0 || s_c.ovr_used >= s_pol.ovr_count) return;
    s_c.ovr_used++;
    esp_timer_stop(s_ovr_timer);
    uint64_t us = (uint64_t)s_pol.ovr_delay_ms * 1000;
    esp_timer_start_once(s_ovr_timer, us < 1000 ? 1000 : us);
}

static void apply_timer_cb(void *arg)
{
    (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED) {
        do_update(&s_pending, "request");
        if (s_pending_ovr) ovr_arm();
    }
    UNLOCK();
}

static void ovr_timer_cb(void *arg)
{
    (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED) do_update(&s_pol.ovr, "override");
    UNLOCK();
}

static void per_timer_cb(void *arg)
{
    (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED && s_pol.per_s != 0) do_update(&s_pol.per, "periodic");
    UNLOCK();
}

static void per_rearm(void)
{
    esp_timer_stop(s_per_timer);
    if (s_state == ST_CONNECTED && s_pol.per_s != 0) {
        esp_timer_start_periodic(s_per_timer, (uint64_t)s_pol.per_s * 1000000ull);
    }
}

static void timers_stop(void)
{
    esp_timer_stop(s_apply_timer);
    esp_timer_stop(s_ovr_timer);
    esp_timer_stop(s_per_timer);
}

/* 外设来要参数。返回值交回 NimBLE：0 = 接受（仅 LL 路径会用到），非 0 = 拒绝 */
static int handle_req(bool ll, const struct ble_gap_upd_params *peer,
                      struct ble_gap_upd_params *self)
{
    hs_params_t req = {
        .itvl_min = peer->itvl_min, .itvl_max = peer->itvl_max,
        .latency = peer->latency, .timeout = peer->supervision_timeout,
    };
    hs_decision_t d;
    uint32_t dt = ms_since_conn();
    s_c.req_n++;
    hs_led_flash(HS_LED_FLASH_REQ);
    hs_policy_decide(&s_pol, &req, dt, s_c.req_n, &d);

    if (!ll && s_rsp_armed) {
        /* 上一次的响应没经过钩子：NimBLE 版本的发包路径和预期不一致，
         * ignore / liar / subst / delay 都不可信 */
        hs_emit("warn", "\"msg\":\"l2cap_rsp_hook_missed\"");
    }

    if (ll && (d.rsp == HS_MODE_IGNORE || (d.rsp == HS_MODE_ACCEPT && !d.do_apply))) {
        d.rsp = HS_MODE_REJECT;
        d.do_apply = false;
        d.why = "ll_no_such_rsp";
    }

    char rj[96], ab[128];
    ab[0] = '\0';
    if (d.do_apply) {
        /* 把 apply 的键名加前缀，和请求的那组区分开 */
        char a[12], b[12];
        snprintf(ab, sizeof(ab),
                 ",\"apply_itvl_min_ms\":%s,\"apply_itvl_max_ms\":%s,\"apply_lat\":%u,\"apply_to_ms\":%u",
                 itvl_str(d.apply.itvl_min, a), itvl_str(d.apply.itvl_max, b),
                 d.apply.latency, (unsigned)d.apply.timeout * 10);
    }
    hs_emit("req", "\"n\":%" PRIu32 ",\"dt\":%" PRIu32 ",\"src\":\"%s\",%s,"
            "\"rsp\":\"%s\",\"why\":\"%s\",\"apply\":%s%s",
            s_c.req_n, dt, ll ? "ll" : "l2cap", range_json(&req, rj, sizeof(rj)),
            hs_mode_name(d.rsp), d.why, d.do_apply ? "true" : "false", ab);

    if (ll) {
        if (!d.do_apply) return BLE_ERR_CONN_PARMS;
        self->itvl_min = d.apply.itvl_min;
        self->itvl_max = d.apply.itvl_max;
        self->latency = d.apply.latency;
        self->supervision_timeout = d.apply.timeout;
        ovr_arm();
        return 0;
    }

    s_rsp_action = d.rsp;
    s_rsp_armed = true;
    if (d.do_apply) {
        s_pending = d.apply;
        s_pending_ovr = true;
        esp_timer_stop(s_apply_timer);
        /* 至少 1ms：让 L2CAP 响应先于 LL 更新出去，和真实主机的顺序一致 */
        uint64_t us = (uint64_t)s_pol.delay_ms * 1000;
        esp_timer_start_once(s_apply_timer, us < 1000 ? 1000 : us);
    }
    return BLE_ERR_CONN_PARMS;
}

/* 链接期替换 ble_l2cap_sig_tx（见 main/CMakeLists.txt 的 --wrap） */
int __real_ble_l2cap_sig_tx(uint16_t conn_handle, struct os_mbuf *txom);

int __wrap_ble_l2cap_sig_tx(uint16_t conn_handle, struct os_mbuf *txom)
{
    if (s_rsp_armed && txom != NULL &&
        OS_MBUF_PKTLEN(txom) == L2CAP_UPDATE_RSP_LEN &&
        txom->om_len >= 1 && txom->om_data[0] == L2CAP_SIG_OP_UPDATE_RSP) {
        s_rsp_armed = false;
        s_rsp_hits++;
        if (s_rsp_action == HS_MODE_IGNORE) {
            os_mbuf_free_chain(txom);          /* 本函数约定消费 txom */
            return 0;
        }
        uint8_t result[2] = { (s_rsp_action == HS_MODE_ACCEPT) ? 0x00 : 0x01, 0x00 };
        os_mbuf_copyinto(txom, 4, result, sizeof(result));
    }
    return __real_ble_l2cap_sig_tx(conn_handle, txom);
}

/* ---------- GATT：发现 immurok 服务并订阅 RSP ---------- */

static int subscribe_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                        struct ble_gatt_attr *attr, void *arg)
{
    (void)attr; (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED && conn_handle == s_c.h) {
        if (error->status == 0) {
            s_c.ready = true;
            hs_emit("ready", "\"mac\":\"%s\",\"dt\":%" PRIu32, s_c.mac, ms_since_conn());
        } else {
            hs_emit("warn", "\"msg\":\"subscribe_failed\",\"st\":%d", error->status);
        }
    }
    UNLOCK();
    return 0;
}

static int dsc_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       uint16_t chr_val_handle, const struct ble_gatt_dsc *dsc, void *arg)
{
    (void)chr_val_handle; (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED && conn_handle == s_c.h) {
        if (error->status == 0 && dsc != NULL) {
            if (ble_uuid_u16(&dsc->uuid.u) == BLE_GATT_DSC_CLT_CFG_UUID16) s_c.cccd_h = dsc->handle;
        } else if (error->status == BLE_HS_EDONE && s_c.cccd_h != 0) {
            uint8_t val[2] = { 0x01, 0x00 };
            int rc = ble_gattc_write_flat(s_c.h, s_c.cccd_h, val, 2, subscribe_cb, NULL);
            if (rc != 0) hs_emit("warn", "\"msg\":\"subscribe_failed\",\"rc\":%d", rc);
        } else {
            hs_emit("warn", "\"msg\":\"gatt_dsc_failed\",\"st\":%d", error->status);
        }
    }
    UNLOCK();
    return 0;
}

static int chr_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_chr *chr, void *arg)
{
    (void)arg;
    static const ble_uuid128_t cmd_uuid = IMMUROK_UUID_CMD;
    static const ble_uuid128_t rsp_uuid = IMMUROK_UUID_RSP;
    LOCK();
    if (s_state == ST_CONNECTED && conn_handle == s_c.h) {
        if (error->status == 0 && chr != NULL) {
            if (ble_uuid_cmp(&chr->uuid.u, &cmd_uuid.u) == 0)      s_c.cmd_h = chr->val_handle;
            else if (ble_uuid_cmp(&chr->uuid.u, &rsp_uuid.u) == 0) s_c.rsp_h = chr->val_handle;
        } else if (error->status == BLE_HS_EDONE && s_c.cmd_h != 0 && s_c.rsp_h != 0) {
            int rc = ble_gattc_disc_all_dscs(s_c.h, s_c.rsp_h, s_c.svc_end, dsc_disc_cb, NULL);
            if (rc != 0) hs_emit("warn", "\"msg\":\"gatt_dsc_failed\",\"rc\":%d", rc);
        } else {
            hs_emit("warn", "\"msg\":\"gatt_chr_failed\",\"st\":%d", error->status);
        }
    }
    UNLOCK();
    return 0;
}

static int svc_disc_cb(uint16_t conn_handle, const struct ble_gatt_error *error,
                       const struct ble_gatt_svc *service, void *arg)
{
    (void)arg;
    LOCK();
    if (s_state == ST_CONNECTED && conn_handle == s_c.h) {
        if (error->status == 0 && service != NULL) {
            s_c.svc_start = service->start_handle;
            s_c.svc_end = service->end_handle;
        } else if (error->status == BLE_HS_EDONE && s_c.svc_start != 0) {
            int rc = ble_gattc_disc_all_chrs(s_c.h, s_c.svc_start, s_c.svc_end, chr_disc_cb, NULL);
            if (rc != 0) hs_emit("warn", "\"msg\":\"gatt_chr_failed\",\"rc\":%d", rc);
        } else {
            /* 没有 immurok 服务也不断开：连接参数这部分照样能测 */
            hs_emit("warn", "\"msg\":\"immurok_service_not_found\",\"st\":%d", error->status);
        }
    }
    UNLOCK();
    return 0;
}

static void discover_start(void)
{
    static const ble_uuid128_t svc_uuid = IMMUROK_UUID_SVC;
    int rc = ble_gattc_disc_svc_by_uuid(s_c.h, &svc_uuid.u, svc_disc_cb, NULL);
    if (rc != 0) hs_emit("warn", "\"msg\":\"gatt_svc_failed\",\"rc\":%d", rc);
}

static void handle_notify(struct os_mbuf *om)
{
    uint8_t d[40];
    uint16_t len = OS_MBUF_PKTLEN(om);
    if (len > sizeof(d)) len = sizeof(d);
    os_mbuf_copydata(om, 0, len, d);

    char hex[sizeof(d) * 2 + 1];
    for (uint16_t i = 0; i < len; i++) snprintf(hex + i * 2, 3, "%02x", d[i]);
    hex[len * 2] = '\0';
    hs_emit("ntf", "\"hex\":\"%s\"", hex);

    /* 设备自己眼里的参数：和主机侧 params 事件对照，能抓到固件缓存值不同步 */
    char a[12];
    if (len >= 6 && d[0] == IMMUROK_NTF_PARAM_UPDATE) {
        hs_emit("dev_params", "\"src\":\"notify\",\"dt\":%" PRIu32 ",\"itvl_ms\":%s,\"lat\":%u,\"to_ms\":%u",
                ms_since_conn(), itvl_str((uint16_t)((d[1] << 8) | d[2]), a), d[3],
                (unsigned)((d[4] << 8) | d[5]) * 10);
    } else if (len >= 8 && d[0] == IMMUROK_CMD_GET_CONN_PARAMS && d[1] == 0x00) {
        hs_emit("dev_params", "\"src\":\"get\",\"dt\":%" PRIu32 ",\"itvl_ms\":%s,\"lat\":%u,\"to_ms\":%u",
                ms_since_conn(), itvl_str((uint16_t)((d[2] << 8) | d[3]), a),
                (unsigned)((d[4] << 8) | d[5]), (unsigned)((d[6] << 8) | d[7]) * 10);
    }
}

/* ---------- GAP ---------- */

static void security_start(void)
{
    int rc = ble_gap_security_initiate(s_c.h);
    if (rc != 0 && rc != BLE_HS_EALREADY) {
        hs_emit("warn", "\"msg\":\"security_initiate_failed\",\"rc\":%d", rc);
    }
}

static void on_connect(struct ble_gap_event *event)
{
    if (s_state != ST_CONNECTING) return;
    if (event->connect.status != 0) {
        hs_emit("connect_fail", "\"mac\":\"%s\",\"status\":%d", s_c.mac, event->connect.status);
        seen_block(&s_c.addr, BLOCK_AFTER_FAIL_US);
        s_state = ST_IDLE;
        scan_sync();
        return;
    }
    s_c.h = event->connect.conn_handle;
    s_c.t_conn_us = esp_timer_get_time();
    s_state = ST_CONNECTED;
    s_rsp_armed = false;
    if (s_oneshot) {
        s_oneshot = false;
        esp_timer_stop(s_oneshot_timer);
    }
    char cj[64];
    hs_emit("connected", "\"mac\":\"%s\",%s", s_c.mac, cur_json(s_c.h, cj, sizeof(cj)));
    per_rearm();
    /* MTU 交换：正式 App 都会做，CH592 在此之前不发 notification（qc-firmware 的经验） */
    ble_gattc_exchange_mtu(s_c.h, NULL, NULL);
    security_start();
}

static void on_enc_change(struct ble_gap_event *event)
{
    if (s_state != ST_CONNECTED || event->enc_change.conn_handle != s_c.h) return;
    struct ble_gap_conn_desc d;
    bool have = ble_gap_conn_find(s_c.h, &d) == 0;

    if (event->enc_change.status == 0) {
        s_c.encrypted = true;
        hs_emit("enc", "\"mac\":\"%s\",\"dt\":%" PRIu32 ",\"bonded\":%s", s_c.mac, ms_since_conn(),
                (have && d.sec_state.bonded) ? "true" : "false");
        if (!s_c.ready && s_c.svc_start == 0) discover_start();
        return;
    }
    if (!s_c.repair_tried && have) {
        /* 多半是本机留着 bond 而设备那头已经没了（出厂重置过）：删掉重配一次 */
        s_c.repair_tried = true;
        hs_emit("warn", "\"msg\":\"enc_failed_repairing\",\"status\":%d", event->enc_change.status);
        ble_store_util_delete_peer(&d.peer_id_addr);
        security_start();
        return;
    }
    /* 设备拒绝配对：当前槽已被别的主机配对（NO_PAIRING 模式）是最常见原因 */
    hs_emit("pair_fail", "\"mac\":\"%s\",\"status\":%d", s_c.mac, event->enc_change.status);
    hs_led_flash(HS_LED_FLASH_FAIL);
    seen_block(&s_c.addr, BLOCK_AFTER_PAIR_US);
    ble_gap_terminate(s_c.h, BLE_ERR_REM_USER_CONN_TERM);
}

static void on_disconnect(struct ble_gap_event *event)
{
    int reason = event->disconnect.reason;
    /* NimBLE 把 HCI 原因码加了 0x200 偏移：0x208 = 监督超时，0x213 = 对端主动断开 */
    int hci = (reason >= BLE_HS_ERR_HCI_BASE && reason < BLE_HS_ERR_HCI_BASE + 0x100)
              ? reason - BLE_HS_ERR_HCI_BASE : -1;
    hs_emit("disconnected", "\"mac\":\"%s\",\"dt\":%" PRIu32 ",\"reason\":%d,\"hci\":%d,\"reqs\":%" PRIu32,
            s_c.mac, ms_since_conn(), reason, hci, s_c.req_n);
    hs_led_flash(HS_LED_FLASH_FAIL);
    timers_stop();
    s_rsp_armed = false;
    memset(&s_c, 0, sizeof(s_c));
    s_c.h = BLE_HS_CONN_HANDLE_NONE;
    s_state = ST_IDLE;
    scan_sync();
}

static int gap_event_cb(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    int ret = 0;
    LOCK();
    switch (event->type) {
    case BLE_GAP_EVENT_DISC:
        handle_disc(&event->disc);
        break;

    case BLE_GAP_EVENT_CONNECT:
        on_connect(event);
        break;

    case BLE_GAP_EVENT_DISCONNECT:
        on_disconnect(event);
        break;

    case BLE_GAP_EVENT_ENC_CHANGE:
        on_enc_change(event);
        break;

    case BLE_GAP_EVENT_L2CAP_UPDATE_REQ:
    case BLE_GAP_EVENT_CONN_UPDATE_REQ:
        if (s_state == ST_CONNECTED && event->conn_update_req.conn_handle == s_c.h) {
            ret = handle_req(event->type == BLE_GAP_EVENT_CONN_UPDATE_REQ,
                             event->conn_update_req.peer_params,
                             event->conn_update_req.self_params);
        }
        break;

    case BLE_GAP_EVENT_CONN_UPDATE:
        if (s_state == ST_CONNECTED && event->conn_update.conn_handle == s_c.h) {
            /* 主机侧看到的真实生效值（status!=0 时是更新失败，值为旧值） */
            char cj[64];
            hs_emit("params", "\"dt\":%" PRIu32 ",\"status\":%d,%s", ms_since_conn(),
                    event->conn_update.status, cur_json(s_c.h, cj, sizeof(cj)));
        }
        break;

    case BLE_GAP_EVENT_NOTIFY_RX:
        if (s_state == ST_CONNECTED) handle_notify(event->notify_rx.om);
        break;

    case BLE_GAP_EVENT_REPEAT_PAIRING: {
        /* 设备那头还留着我们的旧 bond：删掉本机这份，重新配对 */
        struct ble_gap_conn_desc d;
        if (ble_gap_conn_find(event->repeat_pairing.conn_handle, &d) == 0) {
            ble_store_util_delete_peer(&d.peer_id_addr);
        }
        ret = BLE_GAP_REPEAT_PAIRING_RETRY;
        break;
    }

    default:
        break;
    }
    UNLOCK();
    return ret;
}

/* ---------- 串口命令入口 ---------- */

void hs_ble_policy_get(hs_policy_t *out)
{
    LOCK();
    *out = s_pol;
    UNLOCK();
}

void hs_ble_policy_set(const hs_policy_t *in)
{
    LOCK();
    bool per_changed = in->per_s != s_pol.per_s;
    s_pol = *in;
    if (per_changed) per_rearm();
    UNLOCK();
}

const char *hs_ble_set_auto(bool on)
{
    LOCK();
    s_auto = on;
    scan_sync();
    UNLOCK();
    return NULL;
}

const char *hs_ble_set_scan(bool on)
{
    LOCK();
    s_scan_on = on;
    scan_sync();
    UNLOCK();
    return NULL;
}

const char *hs_ble_set_target(const uint8_t *mac_val)
{
    LOCK();
    s_has_target = mac_val != NULL;
    if (mac_val != NULL) memcpy(s_target, mac_val, 6);
    UNLOCK();
    return NULL;
}

const char *hs_ble_set_rssi_min(int rssi)
{
    LOCK();
    s_rssi_min = rssi;
    UNLOCK();
    return NULL;
}

static void oneshot_timer_cb(void *arg)
{
    (void)arg;
    LOCK();
    if (s_oneshot && s_state != ST_CONNECTING && s_state != ST_CONNECTED) {
        s_oneshot = false;
        hs_emit("connect_fail", "\"reason\":\"not_found\"");
        scan_sync();
    }
    UNLOCK();
}

const char *hs_ble_connect(const uint8_t *mac_val)
{
    const char *err = NULL;
    LOCK();
    if (!s_synced) {
        err = "ble_not_ready";
    } else if (s_state == ST_CONNECTING || s_state == ST_CONNECTED) {
        err = "busy";
    } else {
        if (mac_val != NULL) {
            s_has_target = true;
            memcpy(s_target, mac_val, 6);
        }
        /* 手动 connect 无视之前的失败冷却 */
        for (int i = 0; i < SEEN_MAX; i++) s_seen[i].block_until_us = 0;
        s_oneshot = true;
        esp_timer_stop(s_oneshot_timer);
        esp_timer_start_once(s_oneshot_timer, ONESHOT_TIMEOUT_US);
        scan_sync();
    }
    UNLOCK();
    return err;
}

const char *hs_ble_disconnect(void)
{
    const char *err = NULL;
    LOCK();
    if (s_state == ST_CONNECTING) {
        ble_gap_conn_cancel();
    } else if (s_state == ST_CONNECTED) {
        if (ble_gap_terminate(s_c.h, BLE_ERR_REM_USER_CONN_TERM) != 0) err = "terminate_failed";
    } else {
        err = "not_connected";
    }
    UNLOCK();
    return err;
}

const char *hs_ble_unpair(void)
{
    return ble_store_clear() == 0 ? NULL : "store_clear_failed";
}

const char *hs_ble_update(const hs_params_t *p, const char *why)
{
    const char *err = NULL;
    LOCK();
    if (s_state != ST_CONNECTED)   err = "not_connected";
    else if (do_update(p, why) != 0) err = "update_failed";   /* rc 见同时发出的 update 事件 */
    UNLOCK();
    return err;
}

const char *hs_ble_write_cmd(const uint8_t *data, size_t len)
{
    const char *err = NULL;
    LOCK();
    if (s_state != ST_CONNECTED || !s_c.ready) {
        err = "not_ready";
    } else if (ble_gattc_write_flat(s_c.h, s_c.cmd_h, data, (uint16_t)len, NULL, NULL) != 0) {
        err = "write_failed";
    }
    UNLOCK();
    return err;
}

void hs_ble_emit_status(void)
{
    LOCK();
    char tgt[18] = "any";
    if (s_has_target) {
        ble_addr_t a = { 0 };
        memcpy(a.val, s_target, 6);
        mac_to_str(&a, tgt);
    }
    if (s_state == ST_CONNECTED) {
        char cj[64];
        cur_json(s_c.h, cj, sizeof(cj));
        hs_emit("status", "\"state\":\"%s\",\"auto\":%s,\"scan\":%s,\"target\":\"%s\",\"rssi_min\":%d,"
                "\"mac\":\"%s\",\"dt\":%" PRIu32 ",\"reqs\":%" PRIu32 ",\"rsp_hook_hits\":%" PRIu32 "%s%s",
                state_name(), s_auto ? "true" : "false", s_scan_on ? "true" : "false", tgt, s_rssi_min,
                s_c.mac, ms_since_conn(), s_c.req_n, s_rsp_hits, cj[0] ? "," : "", cj);
    } else {
        hs_emit("status", "\"state\":\"%s\",\"auto\":%s,\"scan\":%s,\"target\":\"%s\",\"rssi_min\":%d,"
                "\"rsp_hook_hits\":%" PRIu32,
                state_name(), s_auto ? "true" : "false", s_scan_on ? "true" : "false", tgt, s_rssi_min,
                s_rsp_hits);
    }
    UNLOCK();
}

void hs_ble_emit_list(void)
{
    LOCK();
    int64_t now = esp_timer_get_time();
    for (int i = 0; i < SEEN_MAX; i++) {
        const seen_t *p = &s_seen[i];
        if (!p->used || now - p->last_us > SEEN_AGE_MAX_US) continue;
        char mac[18];
        mac_to_str(&p->addr, mac);
        hs_emit("dev", "\"mac\":\"%s\",\"rssi\":%d,\"age_ms\":%lld,\"name_ok\":%s,\"blocked\":%s",
                mac, p->rssi, (long long)((now - p->last_us) / 1000),
                p->name_ok ? "true" : "false", now < p->block_until_us ? "true" : "false");
    }
    UNLOCK();
}

/* ---------- host ---------- */

static void on_sync(void)
{
    int rc = ble_hs_util_ensure_addr(0);
    if (rc == 0) rc = ble_hs_id_infer_auto(0, &s_own_addr_type);
    if (rc != 0) {
        hs_emit("warn", "\"msg\":\"addr_infer_failed\",\"rc\":%d", rc);
        return;
    }
    LOCK();
    s_synced = true;
    scan_sync();
    UNLOCK();
}

static void on_reset(int reason)
{
    LOCK();
    s_synced = false;
    s_state = ST_IDLE;
    timers_stop();
    UNLOCK();
    hs_emit("warn", "\"msg\":\"nimble_reset\",\"reason\":%d", reason);
}

static void host_task(void *param)
{
    (void)param;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

extern void ble_store_config_init(void);

static void timer_new(esp_timer_cb_t cb, const char *name, esp_timer_handle_t *out)
{
    const esp_timer_create_args_t a = { .callback = cb, .name = name };
    ESP_ERROR_CHECK(esp_timer_create(&a, out));
}

void hs_ble_init(void)
{
    s_lock = xSemaphoreCreateRecursiveMutex();
    hs_policy_default(&s_pol);
    s_c.h = BLE_HS_CONN_HANDLE_NONE;

    timer_new(apply_timer_cb, "hs_apply", &s_apply_timer);
    timer_new(ovr_timer_cb, "hs_ovr", &s_ovr_timer);
    timer_new(per_timer_cb, "hs_per", &s_per_timer);
    timer_new(oneshot_timer_cb, "hs_oneshot", &s_oneshot_timer);

    ESP_ERROR_CHECK(nimble_port_init());
    ble_store_config_init();

    ble_hs_cfg.sync_cb = on_sync;
    ble_hs_cfg.reset_cb = on_reset;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    /* 和 immurok 固件一致：Just Works + bonding（固件 DEFAULT_MITM_MODE=FALSE、
     * IO cap = NoInputNoOutput） */
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 0;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_io_cap = BLE_SM_IO_CAP_NO_IO;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;

    nimble_port_freertos_init(host_task);
}
