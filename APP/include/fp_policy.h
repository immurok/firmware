/*
 * 指纹槽位管理的策略判定（纯函数，主机可测）。
 *
 * 背景（2026-09-19 审计 M4）：切换指纹（page FP_SWITCH_SLOT）计入
 * fp_user_bitmap()，ENROLL_START / DELETE_FP / FACTORY_RESET 按「位图非零」
 * 挂指纹门，而切换指纹匹配永远走切槽复位、绝不进门。用户删掉最后一枚认证
 * 指纹后设备只剩切换指纹：三个管理命令永久 WAIT_FP，触摸只会重启，只能
 * 硬件长按重置。首次登记也曾允许先登记切换指纹，同样落进这个死角。
 *
 * 规则（用户 2026-09-19 选定）：
 *   1. 存在切换指纹时，禁止删除最后一枚认证指纹
 *   2. 不存在认证指纹时，禁止录入切换指纹
 * 两条合起来保证：只要切换指纹在，至少有一枚认证指纹能过门。
 *
 * 判定在命令收到时就做（回 INVALID_PARAM），不让用户为注定失败的操作摸指纹。
 */
#ifndef FP_POLICY_H
#define FP_POLICY_H

#include <stdint.h>
#include <stdbool.h>
#include "fingerprint.h"   /* FP_SWITCH_SLOT */

/* 用户位图去掉切换指纹位 = 认证指纹位图 */
static inline uint16_t fp_policy_auth_bits(uint16_t ubm)
{
    return (uint16_t)(ubm & (uint16_t)~(1u << FP_SWITCH_SLOT));
}

static inline bool fp_policy_delete_allowed(uint16_t ubm, uint8_t fid)
{
    if (fid == FP_SWITCH_SLOT)
        return true;                                   /* 切换指纹随时可删 */
    bool has_switch = (ubm >> FP_SWITCH_SLOT) & 1u;
    bool last_auth  = fp_policy_auth_bits(ubm) == (uint16_t)(1u << fid);
    return !(has_switch && last_auth);
}

/* 管理命令（ENROLL_START / DELETE_FP / FACTORY_RESET）要不要挂指纹门：
 * 有认证指纹才挂。切换指纹永远过不了门，只剩它时挂门等于把设备锁死
 * （1.8.2 升上来的设备可能就停在这个状态，规则 1/2 只防新进入）。
 * 没有认证指纹时门本来就不可能通过，跳过它不降低安全性。 */
static inline bool fp_policy_gate_required(uint16_t ubm)
{
    return fp_policy_auth_bits(ubm) != 0;
}

static inline bool fp_policy_enroll_allowed(uint16_t ubm, uint8_t fid)
{
    if (fid != FP_SWITCH_SLOT)
        return true;                                   /* 认证指纹随时可录 */
    return fp_policy_auth_bits(ubm) != 0;              /* 先有认证指纹才能录切换指纹 */
}

/* 登记查重（1.8.9 引入，1.9.4 收窄）：本次采集在库里命中了别的槽位，要不要
 * 中止登记。
 *
 * 查重要防的是「同一根手指既是切换指纹又是认证指纹」：一次触摸落到哪个槽
 * 由模组决定，于是时而切主机、时而认证。这只发生在认证槽 ↔ 切换槽之间。
 * 两个认证槽存同一根手指没有语义冲突（命中哪个都是认证通过），而且对识别
 * 率差的用户有用：同一根手指按不同姿势/干湿状态各录一遍。所以只拒跨类别。
 * 命中正在登记的槽位本身不算重复（StoreChar 会覆盖它）。 */
static inline bool fp_policy_enroll_duplicate(uint8_t enroll_slot, uint16_t hit_slot)
{
    if (hit_slot == enroll_slot)
        return false;
    return (enroll_slot == FP_SWITCH_SLOT) != (hit_slot == FP_SWITCH_SLOT);
}

/* SEARCH returns a two-byte slot and a two-byte diagnostic score, both big-endian. */
static inline bool fp_decode_search_result(uint8_t ack, const uint8_t *data, uint16_t len,
                                          fp_search_result_t *result)
{
    if(ack != FP_ACK_SUCCESS || len != 4) return false;
    result->page_id = ((uint16_t)data[0] << 8) | data[1];
    result->match_score = ((uint16_t)data[2] << 8) | data[3];
    return result->page_id < FP_SLOT_MAX;
}

/* A successful sensor reply must identify a currently enrolled user slot. */
static inline bool fp_policy_enrolled_slot(uint16_t bitmap, uint16_t slot)
{
    return slot < FP_SLOT_MAX && (bitmap & (1u << slot)) != 0;
}

/* 登记第 n 次采集（从 1 数）之前模组该处于哪个注册逻辑模式：前
 * FP_ENROLL_SPREAD 次要求换位置（mode 1），之后不做区域控制（mode 0）。
 * 现在 FP_ENROLL_SPREAD == FP_ENROLL_CAPTURES，进模板的每一次都是 mode 1。 */
static inline uint8_t fp_policy_enroll_mode(uint8_t capture_no)
{
    return (capture_no <= FP_ENROLL_SPREAD) ? FP_ENROLL_LOGIC_MODE : FP_ENROLL_LAST_MODE;
}

/* AUTH_REVOKE 收到时，传感器上可能还压着手指（或有一次搜索在跑）。那次触摸
 * 发生在撤销之前，不能拿来满足之后的请求，所以要先看到抬指。怎么等：
 *   NONE     模块已断电且 TOUCH 为低：传感器上没有手指，下一次触摸必是新的
 *   INFLIGHT touch-reset / 异步 PS_Sleep 在跑：它们要等到 sleep ack 才放手，
 *            而按着时 R599S 不应答 PS_Sleep，本身就是在等抬指，不要插手
 *   POLL     模块通电：转入 WAIT_LIFT 轮询（连续两次「无手指」）
 *   RESET    模块断电但 TOUCH 为高：触摸刚到、还没开始搜，走 touch-reset 吃掉 */
typedef enum { FP_REVOKE_NONE, FP_REVOKE_INFLIGHT, FP_REVOKE_POLL, FP_REVOKE_RESET } fp_revoke_lift_t;

static inline fp_revoke_lift_t fp_policy_revoke_lift(bool sleep_in_flight, bool powered, bool touch_high)
{
    if (sleep_in_flight)
        return FP_REVOKE_INFLIGHT;
    if (powered)
        return FP_REVOKE_POLL;      /* 通电时 TOUCH 引脚不可信，不看它 */
    return touch_high ? FP_REVOKE_RESET : FP_REVOKE_NONE;
}

#endif /* FP_POLICY_H */
