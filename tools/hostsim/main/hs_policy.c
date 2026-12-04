#include <stdlib.h>
#include <string.h>
#include "hs_policy.h"

/* 毫秒 → interval 单位（×1.25ms） */
#define ITVL_MS(ms)   ((uint16_t)(((ms) * 100) / 125))
#define TO_MS(ms)     ((uint16_t)((ms) / 10))

static const char *const k_mode_names[HS_MODE__COUNT] = {
    "accept", "reject", "ignore", "liar", "subst",
};
static const char *const k_pick_names[HS_PICK__COUNT] = {
    "range", "min", "max",
};

const char *hs_mode_name(hs_mode_t m)
{
    return (m < HS_MODE__COUNT) ? k_mode_names[m] : "?";
}

bool hs_mode_parse(const char *s, hs_mode_t *out)
{
    for (int i = 0; i < HS_MODE__COUNT; i++) {
        if (strcmp(s, k_mode_names[i]) == 0) { *out = (hs_mode_t)i; return true; }
    }
    return false;
}

const char *hs_pick_name(hs_pick_t k)
{
    return (k < HS_PICK__COUNT) ? k_pick_names[k] : "?";
}

bool hs_pick_parse(const char *s, hs_pick_t *out)
{
    for (int i = 0; i < HS_PICK__COUNT; i++) {
        if (strcmp(s, k_pick_names[i]) == 0) { *out = (hs_pick_t)i; return true; }
    }
    return false;
}

void hs_policy_default(hs_policy_t *p)
{
    memset(p, 0, sizeof(*p));
    /* 初始参数：interval 30–50ms、latency 0、timeout 720ms。
     * 720ms 是固件注释里记录的 macOS 默认值，也正好低于固件的
     * PARAM_OK_CONN_TIMEOUT(2000ms)，建链后固件一定会走 Phase 1 来要参数。 */
    p->init  = (hs_params_t){ ITVL_MS(30), ITVL_MS(50), 0, TO_MS(720) };
    p->mode  = HS_MODE_ACCEPT;
    p->pick  = HS_PICK_RANGE;
    p->subst = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 0, TO_MS(2000) };
    p->clamp_lat_max = HS_CLAMP_LAT_OFF;
    p->ovr   = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 22, TO_MS(2000) };
    p->per   = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 0, TO_MS(720) };
}

const char *hs_policy_preset_names(void)
{
    return "normal macos27 reject ignore liar capped reset";
}

bool hs_policy_preset(hs_policy_t *p, const char *name)
{
    hs_policy_t n;
    hs_policy_default(&n);

    if (strcmp(name, "normal") == 0) {
        /* 有求必应 */
    } else if (strcmp(name, "macos27") == 0) {
        /* 依据 firmware/APP/include/hidkbd.h「POST-OVERRIDE PARAM RE-REQUEST」
         * 一节记录的实测行为做的近似，不是 macOS 的精确复刻：
         *   - 初始 15ms / 0 / 720ms
         *   - 服务发现期间（这里取 3s）拒绝带 latency 的请求，latency=0 的照给
         *   - 应请求改完 ~1.7s 后用自己的 HID 键盘参数 15ms / 22 / 2000ms 覆盖一次
         *   - 之后再来要就给，并保持 */
        n.init         = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 0, TO_MS(720) };
        n.busy_ms      = 3000;
        n.ovr_delay_ms = 1700;
        n.ovr_count    = 1;
        n.ovr          = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 22, TO_MS(2000) };
    } else if (strcmp(name, "reject") == 0) {
        n.mode = HS_MODE_REJECT;
    } else if (strcmp(name, "ignore") == 0) {
        n.mode = HS_MODE_IGNORE;
    } else if (strcmp(name, "liar") == 0) {
        n.mode = HS_MODE_LIAR;
    } else if (strcmp(name, "capped") == 0) {
        /* 接受，但 latency 最多给 4（低于固件 MIN_ACCEPTABLE_SLAVE_LATENCY=5）、
         * timeout 最多给 2000ms */
        n.clamp_lat_max = 4;
        n.clamp_to_max  = TO_MS(2000);
    } else if (strcmp(name, "reset") == 0) {
        /* 有求必应，但每 60s 把参数打回 15ms / 0 / 720ms */
        n.per_s = 60;
        n.per   = (hs_params_t){ ITVL_MS(15), ITVL_MS(15), 0, TO_MS(720) };
    } else {
        return false;
    }
    *p = n;
    return true;
}

static uint16_t u16_max(uint16_t a, uint16_t b) { return a > b ? a : b; }
static uint16_t u16_min(uint16_t a, uint16_t b) { return a < b ? a : b; }

void hs_policy_decide(const hs_policy_t *p, const hs_params_t *req,
                      uint32_t ms_since_conn, uint32_t req_index,
                      hs_decision_t *out)
{
    memset(out, 0, sizeof(*out));
    out->apply = *req;

    if (p->reject_n != 0 && req_index <= p->reject_n) {
        out->rsp = HS_MODE_REJECT;
        out->why = "rejectn";
        return;
    }
    if (p->busy_ms != 0 && ms_since_conn < p->busy_ms && req->latency > 0) {
        out->rsp = HS_MODE_REJECT;
        out->why = "busy";
        return;
    }

    out->why = "mode";
    switch (p->mode) {
    case HS_MODE_REJECT:
        out->rsp = HS_MODE_REJECT;
        return;
    case HS_MODE_IGNORE:
        out->rsp = HS_MODE_IGNORE;
        return;
    case HS_MODE_LIAR:
        out->rsp = HS_MODE_ACCEPT;
        return;
    case HS_MODE_SUBST:
        out->rsp = HS_MODE_ACCEPT;
        out->do_apply = true;
        out->apply = p->subst;
        return;
    case HS_MODE_ACCEPT:
    default:
        break;
    }

    hs_params_t a = *req;
    if (p->clamp_itvl_min != 0) {
        a.itvl_min = u16_max(a.itvl_min, p->clamp_itvl_min);
        a.itvl_max = u16_max(a.itvl_max, p->clamp_itvl_min);
    }
    if (p->clamp_itvl_max != 0) {
        a.itvl_min = u16_min(a.itvl_min, p->clamp_itvl_max);
        a.itvl_max = u16_min(a.itvl_max, p->clamp_itvl_max);
    }
    if (p->clamp_lat_max != HS_CLAMP_LAT_OFF) {
        a.latency = u16_min(a.latency, p->clamp_lat_max);
    }
    if (p->clamp_to_min != 0) a.timeout = u16_max(a.timeout, p->clamp_to_min);
    if (p->clamp_to_max != 0) a.timeout = u16_min(a.timeout, p->clamp_to_max);

    if (p->pick == HS_PICK_MIN)      a.itvl_max = a.itvl_min;
    else if (p->pick == HS_PICK_MAX) a.itvl_min = a.itvl_max;

    out->rsp = HS_MODE_ACCEPT;
    out->do_apply = true;
    out->apply = a;
}

bool hs_parse_u32(const char *s, uint32_t *out)
{
    if (s == NULL || *s == '\0') return false;
    uint64_t v = 0;
    for (const char *c = s; *c; c++) {
        if (*c < '0' || *c > '9') return false;
        v = v * 10 + (uint64_t)(*c - '0');
        if (v > 0xFFFFFFFFull) return false;
    }
    *out = (uint32_t)v;
    return true;
}

bool hs_parse_ms100(const char *s, uint32_t *out)
{
    if (s == NULL || *s == '\0') return false;
    uint64_t whole = 0;
    uint32_t frac = 0;
    int ndig = 0, nfrac = 0;
    const char *c = s;
    for (; *c >= '0' && *c <= '9'; c++, ndig++) {
        whole = whole * 10 + (uint64_t)(*c - '0');
        if (whole > 1000000) return false;
    }
    if (*c == '.') {
        c++;
        for (; *c >= '0' && *c <= '9'; c++, nfrac++) {
            if (nfrac >= 2) return false;       /* 最多两位小数（1.25 的倍数够用） */
            frac = frac * 10 + (uint32_t)(*c - '0');
        }
        if (nfrac == 0) return false;
        if (nfrac == 1) frac *= 10;
    }
    if (*c != '\0' || ndig == 0) return false;
    *out = (uint32_t)(whole * 100 + frac);
    return true;
}

/* 百分之一毫秒 → interval 单位（四舍五入到最近的 1.25ms） */
static bool ms100_to_itvl(uint32_t ms100, uint16_t *out)
{
    uint32_t u = (ms100 + 62) / 125;
    if (u < 6 || u > 3200) return false;        /* 7.5ms – 4000ms */
    *out = (uint16_t)u;
    return true;
}

bool hs_parse_params(const char *itvl, const char *lat, const char *to_ms,
                     hs_params_t *out)
{
    char buf[32];
    if (itvl == NULL || strlen(itvl) >= sizeof(buf)) return false;
    strcpy(buf, itvl);

    uint32_t lo100, hi100;
    char *dash = strchr(buf, '-');
    if (dash != NULL) {
        *dash = '\0';
        if (!hs_parse_ms100(buf, &lo100) || !hs_parse_ms100(dash + 1, &hi100)) return false;
    } else {
        if (!hs_parse_ms100(buf, &lo100)) return false;
        hi100 = lo100;
    }

    hs_params_t p;
    if (!ms100_to_itvl(lo100, &p.itvl_min) || !ms100_to_itvl(hi100, &p.itvl_max)) return false;
    if (p.itvl_min > p.itvl_max) return false;

    uint32_t v;
    if (!hs_parse_u32(lat, &v) || v > 499) return false;
    p.latency = (uint16_t)v;

    if (!hs_parse_u32(to_ms, &v) || v < 100 || v > 32000) return false;
    p.timeout = (uint16_t)(v / 10);

    *out = p;
    return true;
}

bool hs_params_timeout_ok(const hs_params_t *p)
{
    /* timeout×10ms > (1+lat) × itvl_max×1.25ms × 2  ⇔  timeout×4 > (1+lat)×itvl_max */
    return (uint32_t)p->timeout * 4u > (1u + p->latency) * (uint32_t)p->itvl_max;
}
