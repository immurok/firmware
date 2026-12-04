/*
 * hs_policy — 主机侧连接参数策略（纯逻辑，不依赖 ESP-IDF，可在 PC 上单测）
 *
 * 单位与 BLE 规范一致：interval ×1.25ms，latency = 可跳过的连接事件数，
 * timeout ×10ms。串口命令里用毫秒，由 hs_parse_params() 换算。
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    uint16_t itvl_min;   /* ×1.25ms */
    uint16_t itvl_max;   /* ×1.25ms */
    uint16_t latency;
    uint16_t timeout;    /* ×10ms */
} hs_params_t;

/* 收到外设的参数更新请求后怎么办 */
typedef enum {
    HS_MODE_ACCEPT = 0,  /* 回「接受」，按外设要的参数改（过 clamp/pick）       */
    HS_MODE_REJECT,      /* 回「拒绝」，参数不动                                 */
    HS_MODE_IGNORE,      /* 不回应（主机协议栈卡死），参数不动                   */
    HS_MODE_LIAR,        /* 回「接受」，但参数不动                               */
    HS_MODE_SUBST,       /* 回「接受」，但改成主机自己的参数（subst）            */
    HS_MODE__COUNT
} hs_mode_t;

/* ACCEPT 模式下，外设给的是区间 [min,max]，主机落在哪 */
typedef enum {
    HS_PICK_RANGE = 0,   /* 原样把区间交给控制器挑 */
    HS_PICK_MIN,
    HS_PICK_MAX,
    HS_PICK__COUNT
} hs_pick_t;

typedef struct {
    hs_params_t init;          /* 建链时用的初始参数 */

    hs_mode_t   mode;
    hs_pick_t   pick;
    hs_params_t subst;         /* HS_MODE_SUBST 用 */
    uint32_t    delay_ms;      /* 回应之后隔多久才真正发起参数更新（L2CAP 路径） */

    /* ACCEPT 模式下对外设请求的裁剪；0 = 不裁（lat_max 用 0xFFFF 表示不裁） */
    uint16_t    clamp_itvl_min;
    uint16_t    clamp_itvl_max;
    uint16_t    clamp_lat_max;
    uint16_t    clamp_to_min;
    uint16_t    clamp_to_max;

    /* 建链后 busy_ms 内，latency>0 的请求一律拒绝（模拟「服务发现期间不给
     * slave latency」）；0 = 关 */
    uint32_t    busy_ms;
    /* 每条连接的前 reject_n 个请求一律拒绝；0 = 关 */
    uint32_t    reject_n;

    /* 覆盖：应外设请求改完参数后，隔 ovr_delay_ms 主机再自作主张改成 ovr。
     * 每条连接最多 ovr_count 次；0 = 关 */
    uint32_t    ovr_delay_ms;
    uint16_t    ovr_count;
    hs_params_t ovr;

    /* 周期性重置：每 per_s 秒主机主动把参数改成 per；0 = 关 */
    uint32_t    per_s;
    hs_params_t per;
} hs_policy_t;

#define HS_CLAMP_LAT_OFF 0xFFFF

typedef struct {
    hs_mode_t   rsp;        /* 实际回应：只会是 ACCEPT / REJECT / IGNORE */
    bool        do_apply;   /* 是否发起参数更新 */
    hs_params_t apply;      /* do_apply 时要用的参数 */
    const char *why;        /* "mode" / "busy" / "rejectn" */
} hs_decision_t;

/* 决策。ms_since_conn = 建链至今毫秒；req_index 从 1 起 */
void hs_policy_decide(const hs_policy_t *p, const hs_params_t *req,
                      uint32_t ms_since_conn, uint32_t req_index,
                      hs_decision_t *out);

void        hs_policy_default(hs_policy_t *p);
/* 预设；名字不认识返回 false（p 不变） */
bool        hs_policy_preset(hs_policy_t *p, const char *name);
const char *hs_policy_preset_names(void);

const char *hs_mode_name(hs_mode_t m);
bool        hs_mode_parse(const char *s, hs_mode_t *out);
const char *hs_pick_name(hs_pick_t k);
bool        hs_pick_parse(const char *s, hs_pick_t *out);

/* "<itvl_ms>[-<itvl_max_ms>] <latency> <timeout_ms>" 三个词 → 参数。
 * 只做规范范围检查（interval 7.5–4000ms，latency 0–499，timeout 100–32000ms）；
 * timeout 与 interval/latency 的搭配关系另用 hs_params_timeout_ok() 查。 */
bool hs_parse_params(const char *itvl, const char *lat, const char *to_ms,
                     hs_params_t *out);
/* 毫秒字符串（最多两位小数）→ 百分之一毫秒；失败返回 false */
bool hs_parse_ms100(const char *s, uint32_t *out);
/* 非负整数；失败返回 false */
bool hs_parse_u32(const char *s, uint32_t *out);

/* 规范要求 timeout > (1+latency) × itvl_max × 2 */
bool hs_params_timeout_ok(const hs_params_t *p);
