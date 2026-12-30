/*
 * M4（2026-09-19 审计）：切换指纹（page 5）计入 fp_user_bitmap()，三个管理命令
 * 按「位图非零」挂门，而切换指纹匹配永远走切槽复位不进门。删掉最后一枚认证
 * 指纹后设备只剩切换指纹，ENROLL/DELETE/FACTORY_RESET 永久 WAIT_FP，只能长按。
 *
 * 用户定的规则（2026-09-19）：
 *   1. 存在切换指纹时，禁止删除最后一枚认证指纹
 *   2. 不存在认证指纹时，禁止录入切换指纹
 */
#include "fp_policy.h"
#include "test_main.h"

#define B(n) ((uint16_t)(1u << (n)))
#define SW   B(FP_SWITCH_SLOT)

static void test_auth_bits_exclude_switch(void)
{
    CHECK(fp_policy_auth_bits(SW) == 0, "only switch finger -> no auth fingers");
    CHECK(fp_policy_auth_bits(B(0) | SW) == B(0), "switch bit masked out");
    CHECK(fp_policy_auth_bits(B(0) | B(3)) == (B(0) | B(3)), "auth bits pass through");
}

static void test_delete_last_auth_with_switch_refused(void)
{
    CHECK(!fp_policy_delete_allowed(B(0) | SW, 0), "0 is the last auth finger and switch exists -> refuse");
    CHECK(!fp_policy_delete_allowed(B(4) | SW, 4), "same for finger 4");
}

static void test_delete_allowed_cases(void)
{
    CHECK(fp_policy_delete_allowed(B(0), 0), "no switch finger: deleting the last auth finger is allowed");
    CHECK(fp_policy_delete_allowed(B(0) | B(1) | SW, 0), "another auth finger remains -> allowed");
    CHECK(fp_policy_delete_allowed(B(0) | SW, FP_SWITCH_SLOT), "deleting the switch finger itself is always allowed");
    CHECK(fp_policy_delete_allowed(SW, FP_SWITCH_SLOT), "only switch finger left, delete it -> allowed");
    CHECK(fp_policy_delete_allowed(B(0) | B(1), 1), "two auth fingers, no switch -> allowed");
}

static void test_enroll_switch_without_auth_refused(void)
{
    CHECK(!fp_policy_enroll_allowed(0, FP_SWITCH_SLOT), "empty device: switch finger first -> refuse");
    CHECK(!fp_policy_enroll_allowed(SW, FP_SWITCH_SLOT), "no auth finger (only switch): refuse");
}

static void test_enroll_allowed_cases(void)
{
    CHECK(fp_policy_enroll_allowed(B(0), FP_SWITCH_SLOT), "one auth finger exists -> switch finger allowed");
    CHECK(fp_policy_enroll_allowed(0, 0), "empty device: auth finger 0 allowed");
    CHECK(fp_policy_enroll_allowed(B(0), 1), "second auth finger allowed");
    CHECK(fp_policy_enroll_allowed(SW, 0), "only switch finger present: enrolling an auth finger allowed");
}

/* 复审补充：三处管理命令的门要看「有没有认证指纹」，不是「位图非零」。
 * 只剩切换指纹的设备（1.8.2 升上来的）否则永远过不了门。 */
static void test_gate_required_only_with_auth_finger(void)
{
    CHECK(!fp_policy_gate_required(0), "empty device: no gate");
    CHECK(!fp_policy_gate_required(SW), "only switch finger: no gate (it can never pass one)");
    CHECK(fp_policy_gate_required(B(0)), "one auth finger: gate");
    CHECK(fp_policy_gate_required(B(2) | SW), "auth + switch: gate");
}

/* 1.9.4：查重只拒「认证槽 ↔ 切换槽」。同一根手指录进两个认证槽放行。 */
static void test_enroll_duplicate_only_across_kinds(void)
{
    CHECK(!fp_policy_enroll_duplicate(1, 0), "auth slot 1, hit auth slot 0 -> allowed");
    CHECK(!fp_policy_enroll_duplicate(0, 4), "auth slot 0, hit auth slot 4 -> allowed");
    CHECK(fp_policy_enroll_duplicate(FP_SWITCH_SLOT, 0), "switch slot, hit an auth slot -> refuse");
    CHECK(fp_policy_enroll_duplicate(FP_SWITCH_SLOT, 4), "switch slot, hit auth slot 4 -> refuse");
    CHECK(fp_policy_enroll_duplicate(2, FP_SWITCH_SLOT), "auth slot, hit the switch slot -> refuse");
    CHECK(!fp_policy_enroll_duplicate(3, 3), "re-enrolling auth slot 3, hit itself -> not a duplicate");
    CHECK(!fp_policy_enroll_duplicate(FP_SWITCH_SLOT, FP_SWITCH_SLOT), "re-enrolling the switch slot, hit itself -> not a duplicate");
}

static void test_sensor_scores(void)
{
    const uint16_t scores[] = {0, 1, 99, 100, 149, 150, 385};
    uint8_t data[4] = {0, FP_SWITCH_SLOT, 0, 0};
    fp_search_result_t hit;
    for(size_t i = 0; i < sizeof(scores) / sizeof(scores[0]); i++) {
        data[2] = (uint8_t)(scores[i] >> 8);
        data[3] = (uint8_t)scores[i];
        CHECK(fp_decode_search_result(FP_ACK_SUCCESS, data, 4, &hit), "sensor match accepted");
        CHECK(hit.page_id == FP_SWITCH_SLOT && hit.match_score == scores[i], "diagnostic score preserved");
        CHECK(fp_policy_enroll_duplicate(0, hit.page_id), "switch/auth conflict at any score");
    }
    CHECK(!fp_decode_search_result(FP_ACK_NOT_FOUND, data, 4, &hit), "sensor rejected");
    CHECK(!fp_decode_search_result(FP_ACK_SUCCESS, data, 3, &hit), "short result");
    CHECK(!fp_decode_search_result(FP_ACK_SUCCESS, data, 5, &hit), "long result");
    data[1] = FP_SLOT_MAX;
    CHECK(!fp_decode_search_result(FP_ACK_SUCCESS, data, 4, &hit), "out-of-range result");
}

static void test_sensor_match_slot(void)
{
    CHECK(fp_policy_enrolled_slot(1, 0), "enrolled slot zero");
    CHECK(fp_policy_enrolled_slot(1u << FP_SWITCH_SLOT, FP_SWITCH_SLOT), "enrolled switch slot");
    CHECK(!fp_policy_enrolled_slot(1, 1), "empty slot");
    CHECK(!fp_policy_enrolled_slot(0, 0), "empty database");
    CHECK(!fp_policy_enrolled_slot(0xFFFF, FP_SLOT_MAX), "outside user slots");
    CHECK(!fp_policy_enrolled_slot(0xFFFF, 0xFFFF), "invalid sensor slot");
}

static void test_enroll_mode_per_capture(void)
{
    CHECK(fp_policy_enroll_mode(1) == 1, "capture 1 spread");
    CHECK(fp_policy_enroll_mode(FP_ENROLL_SPREAD) == 1, "last spread capture still mode 1");
    CHECK(fp_policy_enroll_mode(FP_ENROLL_SPREAD + 1) == 0, "past the spread captures: no area control");
    CHECK(fp_policy_enroll_mode(FP_ENROLL_CAPTURES) == 1, "every template capture is mode 1");
    CHECK(FP_ENROLL_SPREAD <= FP_ENROLL_CAPTURES, "spread captures are template captures");
    CHECK(FP_ENROLL_STEPS == 9, "9 presses in total");
    CHECK(FP_ENROLL_CAPTURES <= 12, "module has 12 feature buffers per template");
}

/* 1.9.7：AUTH_REVOKE 之前就压着的手指不能满足之后的请求。 */
static void test_revoke_lift(void)
{
    CHECK(fp_policy_revoke_lift(false, false, false) == FP_REVOKE_NONE, "off + no finger -> nothing to wait for");
    CHECK(fp_policy_revoke_lift(false, false, true) == FP_REVOKE_RESET, "off + finger just landed -> consume it");
    CHECK(fp_policy_revoke_lift(false, true, false) == FP_REVOKE_POLL, "powered: TOUCH low is not proof of lift");
    CHECK(fp_policy_revoke_lift(false, true, true) == FP_REVOKE_POLL, "powered + touch -> poll for lift");
    CHECK(fp_policy_revoke_lift(true, true, true) == FP_REVOKE_INFLIGHT, "sleep in flight already waits for lift");
    CHECK(fp_policy_revoke_lift(true, false, true) == FP_REVOKE_INFLIGHT, "sleep in flight wins over reset");
}

int main(void)
{
    RUN(test_revoke_lift);
    RUN(test_sensor_scores);
    RUN(test_sensor_match_slot);
    RUN(test_enroll_mode_per_capture);
    RUN(test_enroll_duplicate_only_across_kinds);
    RUN(test_gate_required_only_with_auth_finger);
    RUN(test_auth_bits_exclude_switch);
    RUN(test_delete_last_auth_with_switch_refused);
    RUN(test_delete_allowed_cases);
    RUN(test_enroll_switch_without_auth_refused);
    RUN(test_enroll_allowed_cases);
    TEST_MAIN_END;
}
