/*
 * 短监督超时期间的「不睡眠」持有（纯逻辑，主机可测：test/test_timeout_hold_policy.c）。
 *
 * macOS 会不定期把 HID 键盘的监督超时重置成 720ms，设备随后把它谈回 6000ms。
 * 这几秒里容错余量很小，所以让 MCU 保持清醒（持有一份 g_sleep_inhibit），谈回
 * 长超时再放开。
 *
 * 2026-12-01 之前这份持有写成了「每次回调加一、恢复时减一」：
 *   - macOS 连发两次 720ms（11.2ms → 15ms）再谈回 6000ms，计数剩 1，设备不再睡眠
 *     直到断连，110mAh 电池 15–20 小时耗尽（用户日志四次掉电都是这个序列）；
 *   - 长超时回调无条件减一，会减掉指纹模块供电持有的那一份；
 *   - 主机拒绝改回长超时、或每次都回应但仍给短超时，持有没有出口。
 *
 * 现在的规则：
 *   - 持有是一个状态，最多一份；释放时只减自己加过的那一份。
 *   - 协商放弃（主机拒绝 / 连续不回应 / 回应了 TIMEOUT_HOLD_ANSWER_MAX 次仍然短）
 *     就释放，宁可在短超时链路上睡，也不为保链路把电池耗尽。
 *   - 放弃后不再持有也不再请求，直到超时恢复、断连，或长操作显式重新开放。
 *
 * 「短超时下睡眠会断连」本身是引入时的假设，没有实测依据（见 firmware/CLAUDE.md）。
 */
#ifndef TIMEOUT_HOLD_POLICY_H
#define TIMEOUT_HOLD_POLICY_H

#include <stdint.h>
#include <stdbool.h>

/* 一段短超时期间，主机「回应了我们的请求但给的仍是短超时」最多容忍几次。
 * 主机自己改参数不计（macOS 的正常重置会连发 2–3 次短超时）。用户日志里一段内
 * 最多见到 1 次；5 与 POST_OVERRIDE_RETRY_MAX 同量级，按 3–5s 一轮约 20s 内收手。 */
#define TIMEOUT_HOLD_ANSWER_MAX  5

typedef struct {
    uint8_t held;           /* 1 = 本模块持有一份 g_sleep_inhibit */
    uint8_t short_answers;  /* 本段短超时内「回应了仍然短」的次数，封顶于上限 */
} timeout_hold_t;

/* 协商放弃时调用（可重复调用）。 */
static inline void timeout_hold_release(timeout_hold_t *h, volatile uint8_t *inhibit)
{
    if(!h->held) return;
    h->held = 0;
    if(*inhibit > 0) (*inhibit)--;
}

/* 本段短超时已到上限：不要再向主机请求。 */
static inline bool timeout_hold_given_up(const timeout_hold_t *h)
{
    return h->short_answers >= TIMEOUT_HOLD_ANSWER_MAX;
}

/* 参数更新回调。timeout_ok：新超时 >= PARAM_OK_CONN_TIMEOUT；answered：这次回调
 * 之前我们发过请求（否则是主机自己改的）。 */
static inline void timeout_hold_on_params(timeout_hold_t *h, volatile uint8_t *inhibit,
                                          bool timeout_ok, bool answered)
{
    if(timeout_ok)
    {
        h->short_answers = 0;
        timeout_hold_release(h, inhibit);
        return;
    }
    if(answered && !timeout_hold_given_up(h)) h->short_answers++;
    if(timeout_hold_given_up(h))
    {
        timeout_hold_release(h, inhibit);
        return;
    }
    if(!h->held)
    {
        h->held = 1;
        (*inhibit)++;
    }
}

/* 长操作（配对 / 签名）显式要参数：重新给一轮预算。不持有，等回调来了再说。 */
static inline void timeout_hold_reopen(timeout_hold_t *h)
{
    h->short_answers = 0;
}

/* 断连：放掉自己那一份，状态清零。 */
static inline void timeout_hold_reset(timeout_hold_t *h, volatile uint8_t *inhibit)
{
    timeout_hold_release(h, inhibit);
    h->short_answers = 0;
}

#endif /* TIMEOUT_HOLD_POLICY_H */
