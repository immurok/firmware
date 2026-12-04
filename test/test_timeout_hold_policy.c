/*
 * 短监督超时期间的「不睡眠」持有（timeout_hold_policy.h）。
 *
 * 起因（2026-12-01 用户报告电池消耗异常）：hiddev.c 的参数更新回调原来每收到一次
 * timeout < 2000ms 的参数就 g_sleep_inhibit++，恢复时只减一次。macOS 会连发两次
 * 720ms（11.2ms → 15ms）再让设备谈回 6000ms，于是计数剩 1，设备不再睡眠直到断连，
 * 110mAh 电池 15–20 小时耗尽。用户日志里四次掉电的起点都是这个序列。
 *
 * 这里的 inhibit 就是固件里的 g_sleep_inhibit：一个多方共用的引用计数（指纹模块
 * 供电、QC 自检也各持一份），所以每个用例都同时看「本模块的那一份」和「别人的那
 * 一份有没有被动到」。
 */
#include "timeout_hold_policy.h"
#include "test_main.h"

#define SHORT    false   /* timeout < PARAM_OK_CONN_TIMEOUT */
#define OK       true
#define OWN      false   /* 主机自己改的参数 */
#define ANSWERED true    /* 我们发过请求之后来的回调 */

static void test_double_short_then_ok_releases(void)
{
    /* 用户日志 2026-11-25 10:32:38：720 / 720 / 6000 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 1, "第一次短超时：持有");
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 1, "第二次短超时：不重复加");
    timeout_hold_on_params(&h, &inhibit, OK, ANSWERED);
    CHECK(inhibit == 0, "谈回长超时：归零（原来剩 1）");
}

static void test_triple_short_then_ok_releases(void)
{
    /* 用户日志 2026-11-26 02:03:14：720 / 720（应答）/ 720 / 6000 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 1, "三次短超时仍只持一份");
    timeout_hold_on_params(&h, &inhibit, OK, ANSWERED);
    CHECK(inhibit == 0, "谈回长超时：归零");
}

static void test_ok_without_hold_does_not_steal(void)
{
    /* firmware/CLAUDE.md 记的旧隐患：长超时回调无条件减一，会减掉指纹模块那一份 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 1;   /* 指纹模块供电中 */
    timeout_hold_on_params(&h, &inhibit, OK, OWN);
    CHECK(inhibit == 1, "没持有就不减");
    timeout_hold_on_params(&h, &inhibit, OK, ANSWERED);
    CHECK(inhibit == 1, "连着来也不减");
}

static void test_coexists_with_other_holders(void)
{
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    inhibit++;             /* 指纹上电 */
    CHECK(inhibit == 2, "两份并存");
    timeout_hold_on_params(&h, &inhibit, OK, ANSWERED);
    CHECK(inhibit == 1, "只放掉自己那一份");
    inhibit--;             /* 指纹断电 */
    CHECK(inhibit == 0, "指纹那份由它自己放");
}

static void test_release_on_give_up(void)
{
    /* 主机拒绝 / 不回应，协商放弃：放它去睡，重复调用无副作用 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 1;   /* 别人持有的一份 */
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 2, "短超时：持有");
    timeout_hold_release(&h, &inhibit);
    CHECK(inhibit == 1, "放弃：释放");
    timeout_hold_release(&h, &inhibit);
    CHECK(inhibit == 1, "再放一次不动别人的");
}

static void test_answered_but_still_short_is_capped(void)
{
    /* 主机每次都回应但一直给短超时：到上限就不再坚持 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    for (int i = 1; i < TIMEOUT_HOLD_ANSWER_MAX; i++) {
        timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
        CHECK(inhibit == 1, "上限之内保持清醒");
        CHECK(!timeout_hold_given_up(&h), "上限之内继续请求");
    }
    timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(inhibit == 0, "到上限：释放");
    CHECK(timeout_hold_given_up(&h), "到上限：不再请求");

    /* 放弃之后主机再怎么改短超时都不重新持有 */
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(inhibit == 0, "放弃后不再持有");
    CHECK(timeout_hold_given_up(&h), "放弃后保持放弃");
}

static void test_own_changes_do_not_count(void)
{
    /* 主机自己连改多少次都不算「回应了仍然短」，否则正常的周期性重置会被误判 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    for (int i = 0; i < 3 * TIMEOUT_HOLD_ANSWER_MAX; i++)
        timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 1, "仍持有一份");
    CHECK(!timeout_hold_given_up(&h), "没有放弃");
}

static void test_ok_reopens_after_give_up(void)
{
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    for (int i = 0; i < TIMEOUT_HOLD_ANSWER_MAX; i++)
        timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(timeout_hold_given_up(&h), "前提：已放弃");

    timeout_hold_on_params(&h, &inhibit, OK, OWN);
    CHECK(!timeout_hold_given_up(&h), "长超时回来：重新开放");
    CHECK(inhibit == 0, "长超时下不持有");
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    CHECK(inhibit == 1, "下一段短超时照常持有");
}

static void test_reopen_for_long_op(void)
{
    /* 长操作（配对 / 签名）显式要参数：重新给一轮预算，但不凭空持有 */
    timeout_hold_t h = {0};
    uint8_t inhibit = 0;
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    for (int i = 0; i < TIMEOUT_HOLD_ANSWER_MAX; i++)
        timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    timeout_hold_reopen(&h);
    CHECK(!timeout_hold_given_up(&h), "重新开放");
    CHECK(inhibit == 0, "重新开放本身不持有");
    timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(inhibit == 1, "回调来了才持有");
}

static void test_reset_on_disconnect(void)
{
    /* 断连：放掉自己那份并清状态；QC 自检那份留着（hidkbd.c 不再整体清零时也成立） */
    timeout_hold_t h = {0};
    uint8_t inhibit = 1;   /* QC 自检 */
    timeout_hold_on_params(&h, &inhibit, SHORT, OWN);
    for (int i = 1; i < TIMEOUT_HOLD_ANSWER_MAX; i++)
        timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(inhibit == 2, "前提：持有中");
    timeout_hold_reset(&h, &inhibit);
    CHECK(inhibit == 1, "断连：只放自己那份");

    /* 新连接从零开始计 */
    timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(inhibit == 2, "新连接照常持有");
    CHECK(!timeout_hold_given_up(&h), "新连接的预算是满的");

    /* 放弃状态下断连也要清 */
    for (int i = 0; i < TIMEOUT_HOLD_ANSWER_MAX; i++)
        timeout_hold_on_params(&h, &inhibit, SHORT, ANSWERED);
    CHECK(timeout_hold_given_up(&h), "前提：已放弃");
    timeout_hold_reset(&h, &inhibit);
    CHECK(!timeout_hold_given_up(&h), "断连清掉放弃状态");
    CHECK(inhibit == 1, "QC 那份始终没动");
}

int main(void)
{
    RUN(test_double_short_then_ok_releases);
    RUN(test_triple_short_then_ok_releases);
    RUN(test_ok_without_hold_does_not_steal);
    RUN(test_coexists_with_other_holders);
    RUN(test_release_on_give_up);
    RUN(test_answered_but_still_short_is_capped);
    RUN(test_own_changes_do_not_count);
    RUN(test_ok_reopens_after_give_up);
    RUN(test_reopen_for_long_op);
    RUN(test_reset_on_disconnect);
    TEST_MAIN_END;
}
