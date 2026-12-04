/*
 * hs_policy 的 PC 侧单元测试（不需要 ESP-IDF）：
 *   cc -Wall -Wextra -I../main -o test_policy test_policy.c ../main/hs_policy.c && ./test_policy
 */
#include <stdio.h>
#include <string.h>
#include "hs_policy.h"

static int s_fail;
#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); s_fail++; } } while (0)

/* 固件的两种请求（hidkbd.h：30–60ms，timeout 6000ms；Phase 1 latency=0，Phase 2 latency=20） */
static const hs_params_t PHASE1 = { 24, 48, 0, 600 };
static const hs_params_t PHASE2 = { 24, 48, 20, 600 };

static void test_parse(void)
{
    uint32_t v;
    CHECK(hs_parse_ms100("7.5", &v) && v == 750);
    CHECK(hs_parse_ms100("11.25", &v) && v == 1125);
    CHECK(hs_parse_ms100("30", &v) && v == 3000);
    CHECK(!hs_parse_ms100("", &v));
    CHECK(!hs_parse_ms100("1.", &v));
    CHECK(!hs_parse_ms100("1.234", &v));
    CHECK(!hs_parse_ms100("abc", &v));
    CHECK(!hs_parse_ms100("-5", &v));
    CHECK(!hs_parse_u32("12x", &v));
    CHECK(!hs_parse_u32("99999999999", &v));

    hs_params_t p;
    CHECK(hs_parse_params("30-60", "20", "6000", &p));
    CHECK(p.itvl_min == 24 && p.itvl_max == 48 && p.latency == 20 && p.timeout == 600);
    CHECK(hs_parse_params("15", "0", "720", &p));
    CHECK(p.itvl_min == 12 && p.itvl_max == 12 && p.latency == 0 && p.timeout == 72);
    CHECK(hs_parse_params("7.5", "0", "100", &p) && p.itvl_min == 6);
    CHECK(hs_parse_params("4000", "499", "32000", &p) && p.itvl_max == 3200 && p.timeout == 3200);
    CHECK(!hs_parse_params("5", "0", "720", &p));        /* interval 低于 7.5ms */
    CHECK(!hs_parse_params("4001.25", "0", "720", &p));
    CHECK(!hs_parse_params("60-30", "0", "720", &p));    /* 区间反了 */
    CHECK(!hs_parse_params("30", "500", "720", &p));
    CHECK(!hs_parse_params("30", "0", "90", &p));
    CHECK(!hs_parse_params("30", "0", "32010", &p));
    CHECK(!hs_parse_params("30-", "0", "720", &p));

    /* 固件要的 60ms×21×2 = 2520ms < 6000ms：合规；15ms/22/600ms 不合规 */
    CHECK(hs_params_timeout_ok(&PHASE2));
    hs_params_t bad = { 12, 12, 22, 60 };
    CHECK(!hs_params_timeout_ok(&bad));
}

static void test_modes(void)
{
    hs_policy_t p;
    hs_decision_t d;

    hs_policy_default(&p);
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_ACCEPT && d.do_apply);
    CHECK(memcmp(&d.apply, &PHASE2, sizeof(PHASE2)) == 0);
    CHECK(strcmp(d.why, "mode") == 0);

    p.mode = HS_MODE_REJECT;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_REJECT && !d.do_apply);

    p.mode = HS_MODE_IGNORE;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_IGNORE && !d.do_apply);

    p.mode = HS_MODE_LIAR;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_ACCEPT && !d.do_apply);

    p.mode = HS_MODE_SUBST;
    p.subst = (hs_params_t){ 12, 12, 22, 200 };
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_ACCEPT && d.do_apply);
    CHECK(d.apply.itvl_min == 12 && d.apply.latency == 22 && d.apply.timeout == 200);
}

static void test_clamp_pick(void)
{
    hs_policy_t p;
    hs_decision_t d;

    hs_policy_default(&p);
    p.clamp_lat_max = 4;
    p.clamp_to_max = 200;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.do_apply && d.apply.latency == 4 && d.apply.timeout == 200);
    CHECK(d.apply.itvl_min == 24 && d.apply.itvl_max == 48);

    hs_policy_default(&p);
    p.clamp_lat_max = 0;            /* 0 是「最多给 0」，不是「不裁」 */
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.apply.latency == 0);

    hs_policy_default(&p);
    p.clamp_itvl_max = 12;          /* 主机最多给 15ms */
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.apply.itvl_min == 12 && d.apply.itvl_max == 12);

    hs_policy_default(&p);
    p.clamp_itvl_min = 80;          /* 主机最少 100ms */
    p.clamp_to_min = 1000;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.apply.itvl_min == 80 && d.apply.itvl_max == 80 && d.apply.timeout == 1000);

    hs_policy_default(&p);
    p.pick = HS_PICK_MIN;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.apply.itvl_min == 24 && d.apply.itvl_max == 24);
    p.pick = HS_PICK_MAX;
    hs_policy_decide(&p, &PHASE2, 1000, 1, &d);
    CHECK(d.apply.itvl_min == 48 && d.apply.itvl_max == 48);
}

static void test_gates(void)
{
    hs_policy_t p;
    hs_decision_t d;

    hs_policy_default(&p);
    p.busy_ms = 3000;
    hs_policy_decide(&p, &PHASE1, 1000, 1, &d);       /* latency=0：busy 期间也给 */
    CHECK(d.rsp == HS_MODE_ACCEPT && d.do_apply);
    hs_policy_decide(&p, &PHASE2, 1000, 2, &d);
    CHECK(d.rsp == HS_MODE_REJECT && !d.do_apply && strcmp(d.why, "busy") == 0);
    hs_policy_decide(&p, &PHASE2, 3000, 3, &d);       /* 边界：到点即放行 */
    CHECK(d.rsp == HS_MODE_ACCEPT && d.do_apply);

    hs_policy_default(&p);
    p.reject_n = 2;
    hs_policy_decide(&p, &PHASE1, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_REJECT && strcmp(d.why, "rejectn") == 0);
    hs_policy_decide(&p, &PHASE1, 6000, 2, &d);
    CHECK(d.rsp == HS_MODE_REJECT);
    hs_policy_decide(&p, &PHASE1, 11000, 3, &d);
    CHECK(d.rsp == HS_MODE_ACCEPT && d.do_apply);

    /* rejectn 优先于 mode：ignore 模式下前 N 个仍是明确拒绝 */
    p.mode = HS_MODE_IGNORE;
    hs_policy_decide(&p, &PHASE1, 1000, 1, &d);
    CHECK(d.rsp == HS_MODE_REJECT);
    hs_policy_decide(&p, &PHASE1, 11000, 3, &d);
    CHECK(d.rsp == HS_MODE_IGNORE);
}

static void test_presets(void)
{
    hs_policy_t p;
    char names[128];
    strcpy(names, hs_policy_preset_names());
    for (char *t = strtok(names, " "); t != NULL; t = strtok(NULL, " ")) {
        hs_policy_default(&p);
        CHECK(hs_policy_preset(&p, t));
        /* 预设里主机自己发起的参数都得是规范允许的组合，否则控制器会拒 */
        CHECK(hs_params_timeout_ok(&p.init));
        CHECK(hs_params_timeout_ok(&p.subst));
        CHECK(hs_params_timeout_ok(&p.ovr));
        CHECK(hs_params_timeout_ok(&p.per));
    }
    hs_policy_default(&p);
    p.mode = HS_MODE_LIAR;
    CHECK(!hs_policy_preset(&p, "nope"));
    CHECK(p.mode == HS_MODE_LIAR);                      /* 失败不改动 */

    CHECK(hs_policy_preset(&p, "macos27"));
    CHECK(p.busy_ms == 3000 && p.ovr_count == 1 && p.ovr.latency == 22);
    CHECK(hs_policy_preset(&p, "normal"));              /* 预设是整体替换，不残留 */
    CHECK(p.busy_ms == 0 && p.ovr_count == 0 && p.mode == HS_MODE_ACCEPT);

    hs_mode_t m;
    hs_pick_t k;
    CHECK(hs_mode_parse("liar", &m) && m == HS_MODE_LIAR);
    CHECK(!hs_mode_parse("fixed", &m));
    CHECK(hs_pick_parse("max", &k) && k == HS_PICK_MAX);
    CHECK(strcmp(hs_mode_name(HS_MODE_SUBST), "subst") == 0);
}

int main(void)
{
    test_parse();
    test_modes();
    test_clamp_pick();
    test_gates();
    test_presets();
    if (s_fail) { printf("%d FAILED\n", s_fail); return 1; }
    printf("all policy tests passed\n");
    return 0;
}
