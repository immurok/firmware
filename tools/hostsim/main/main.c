/*
 * hostsim — ESP32-S3 模拟主机，用来调 immurok 固件的连接参数协商
 *
 * 上行：一行一条纯文本命令。下行：一行一个 JSON 事件。
 * 每条命令恰好以一个 ok 或 err 事件收尾（带数据的命令先发数据事件再发 ok）。
 * 命令表见 README.md。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_system.h"

#include "hs_ble.h"
#include "hs_out.h"
#include "hs_policy.h"

#define HS_FW_VERSION "0.1.0"
#define HS_LINE_MAX   256
#define HS_ARGV_MAX   8

static void ok(const char *cmd)
{
    hs_emit("ok", "\"cmd\":\"%s\"", cmd);
}

static void err(const char *cmd, const char *code)
{
    hs_emit("err", "\"cmd\":\"%s\",\"code\":\"%s\"", cmd, code);
}

/* BLE 层返回 NULL = 成功 */
static void finish(const char *cmd, const char *e)
{
    if (e == NULL) ok(cmd);
    else           err(cmd, e);
}

/* "AA:BB:CC:DD:EE:FF"（大端展示）→ NimBLE addr.val（小端） */
static bool parse_mac(const char *s, uint8_t out_val[6])
{
    unsigned b[6];
    char tail;
    if (sscanf(s, "%2x:%2x:%2x:%2x:%2x:%2x%c",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &tail) != 6) return false;
    for (int i = 0; i < 6; i++) out_val[5 - i] = (uint8_t)b[i];
    return true;
}

static bool parse_onoff(const char *s, bool *out)
{
    if (strcmp(s, "on") == 0)  { *out = true;  return true; }
    if (strcmp(s, "off") == 0) { *out = false; return true; }
    return false;
}

static int parse_hex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = strlen(s);
    if (n == 0 || (n & 1) || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        char pair[3] = { s[i * 2], s[i * 2 + 1], '\0' };
        char tail;
        if (sscanf(pair, "%2x%c", &v, &tail) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)(n / 2);
}

/* argv[at..at+2] = <itvl_ms>[-<max>] <lat> <timeout_ms>。
 * 返回 NULL = 成功，否则错误码 */
static const char *take_params(int argc, char **argv, int at, hs_params_t *out)
{
    if (argc < at + 3) return "usage";
    if (!hs_parse_params(argv[at], argv[at + 1], argv[at + 2], out)) return "bad_param";
    /* 规范要求 timeout > (1+latency)×itvl_max×2；不满足的组合 NimBLE 和控制器
     * 都不会下发，与其让它在运行时静默失败，不如在这里就说清楚 */
    if (!hs_params_timeout_ok(out)) return "timeout_rule";
    return NULL;
}

static void itvl_fmt(uint16_t u, char buf[12])
{
    unsigned ms100 = (unsigned)u * 125;
    snprintf(buf, 12, "%u.%02u", ms100 / 100, ms100 % 100);
}

static void emit_params(const char *name, const hs_params_t *p)
{
    char a[12], b[12];
    itvl_fmt(p->itvl_min, a);
    itvl_fmt(p->itvl_max, b);
    hs_emit("policy_params", "\"name\":\"%s\",\"itvl_min_ms\":%s,\"itvl_max_ms\":%s,\"lat\":%u,\"to_ms\":%u",
            name, a, b, p->latency, (unsigned)p->timeout * 10);
}

static void emit_policy(void)
{
    hs_policy_t p;
    hs_ble_policy_get(&p);
    char a[12], b[12];
    itvl_fmt(p.clamp_itvl_min, a);
    itvl_fmt(p.clamp_itvl_max, b);
    hs_emit("policy", "\"mode\":\"%s\",\"pick\":\"%s\",\"delay_ms\":%u,\"busy_ms\":%u,\"reject_n\":%u,"
            "\"ovr_delay_ms\":%u,\"ovr_count\":%u,\"per_s\":%u,"
            "\"clamp_itvl_min_ms\":%s,\"clamp_itvl_max_ms\":%s,\"clamp_lat_max\":%d,"
            "\"clamp_to_min_ms\":%u,\"clamp_to_max_ms\":%u",
            hs_mode_name(p.mode), hs_pick_name(p.pick), (unsigned)p.delay_ms, (unsigned)p.busy_ms,
            (unsigned)p.reject_n, (unsigned)p.ovr_delay_ms, p.ovr_count, (unsigned)p.per_s,
            a, b, p.clamp_lat_max == HS_CLAMP_LAT_OFF ? -1 : (int)p.clamp_lat_max,
            (unsigned)p.clamp_to_min * 10, (unsigned)p.clamp_to_max * 10);
    emit_params("init", &p.init);
    emit_params("subst", &p.subst);
    emit_params("override", &p.ovr);
    emit_params("periodic", &p.per);
}

static const char *cmd_clamp(int argc, char **argv, hs_policy_t *p)
{
    if (argc == 2 && strcmp(argv[1], "off") == 0) {
        p->clamp_itvl_min = p->clamp_itvl_max = 0;
        p->clamp_lat_max = HS_CLAMP_LAT_OFF;
        p->clamp_to_min = p->clamp_to_max = 0;
        return NULL;
    }
    if (argc != 3) return "usage";
    const char *key = argv[1];
    uint32_t v;
    if (strcmp(key, "itvl_min") == 0 || strcmp(key, "itvl_max") == 0) {
        if (!hs_parse_ms100(argv[2], &v)) return "bad_param";
        uint32_t u = (v + 62) / 125;
        if (u < 6 || u > 3200) return "bad_param";
        if (strcmp(key, "itvl_min") == 0) p->clamp_itvl_min = (uint16_t)u;
        else                              p->clamp_itvl_max = (uint16_t)u;
    } else if (strcmp(key, "lat_max") == 0) {
        if (!hs_parse_u32(argv[2], &v) || v > 499) return "bad_param";
        p->clamp_lat_max = (uint16_t)v;
    } else if (strcmp(key, "to_min") == 0 || strcmp(key, "to_max") == 0) {
        if (!hs_parse_u32(argv[2], &v) || v < 100 || v > 32000) return "bad_param";
        if (strcmp(key, "to_min") == 0) p->clamp_to_min = (uint16_t)(v / 10);
        else                            p->clamp_to_max = (uint16_t)(v / 10);
    } else {
        return "bad_param";
    }
    return NULL;
}

/* 只改策略的命令：成功返回 NULL 并已写入 *p */
static const char *policy_cmd(int argc, char **argv, hs_policy_t *p, bool *handled)
{
    const char *c = argv[0];
    uint32_t v;
    *handled = true;

    if (strcmp(c, "preset") == 0) {
        if (argc != 2) return "usage";
        return hs_policy_preset(p, argv[1]) ? NULL : "bad_param";
    }
    if (strcmp(c, "mode") == 0) {
        if (argc != 2) return "usage";
        return hs_mode_parse(argv[1], &p->mode) ? NULL : "bad_param";
    }
    if (strcmp(c, "pick") == 0) {
        if (argc != 2) return "usage";
        return hs_pick_parse(argv[1], &p->pick) ? NULL : "bad_param";
    }
    if (strcmp(c, "init") == 0)  return take_params(argc, argv, 1, &p->init);
    if (strcmp(c, "subst") == 0) return take_params(argc, argv, 1, &p->subst);
    if (strcmp(c, "delay") == 0) {
        if (argc != 2 || !hs_parse_u32(argv[1], &v)) return "usage";
        p->delay_ms = v;
        return NULL;
    }
    if (strcmp(c, "busy") == 0) {
        if (argc != 2 || !hs_parse_u32(argv[1], &v)) return "usage";
        p->busy_ms = v;
        return NULL;
    }
    if (strcmp(c, "rejectn") == 0) {
        if (argc != 2 || !hs_parse_u32(argv[1], &v)) return "usage";
        p->reject_n = v;
        return NULL;
    }
    if (strcmp(c, "clamp") == 0) return cmd_clamp(argc, argv, p);
    if (strcmp(c, "override") == 0) {
        /* override off | override <delay_ms> <itvl> <lat> <to_ms> [count=1] */
        if (argc == 2 && strcmp(argv[1], "off") == 0) { p->ovr_count = 0; return NULL; }
        if (argc < 5 || !hs_parse_u32(argv[1], &v)) return "usage";
        hs_params_t o;
        const char *e = take_params(argc, argv, 2, &o);
        if (e != NULL) return e;
        uint32_t n = 1;
        if (argc >= 6 && (!hs_parse_u32(argv[5], &n) || n == 0 || n > 0xFFFF)) return "bad_param";
        p->ovr_delay_ms = v;
        p->ovr = o;
        p->ovr_count = (uint16_t)n;
        return NULL;
    }
    if (strcmp(c, "periodic") == 0) {
        /* periodic off | periodic <秒> <itvl> <lat> <to_ms> */
        if (argc == 2 && strcmp(argv[1], "off") == 0) { p->per_s = 0; return NULL; }
        if (argc < 5 || !hs_parse_u32(argv[1], &v) || v == 0 || v > 86400) return "usage";
        hs_params_t o;
        const char *e = take_params(argc, argv, 2, &o);
        if (e != NULL) return e;
        p->per_s = v;
        p->per = o;
        return NULL;
    }
    *handled = false;
    return NULL;
}

static void handle(int argc, char **argv)
{
    const char *c = argv[0];
    bool on;

    if (strcmp(c, "ping") == 0) {
        ok(c);
    } else if (strcmp(c, "help") == 0) {
        hs_emit("help", "\"cmds\":\"ping status policy list scan auto target rssi connect disconnect unpair "
                "update fix unfix getparams cmd preset mode pick init subst delay busy rejectn clamp "
                "override periodic reboot\",\"presets\":\"%s\",\"modes\":\"accept reject ignore liar subst\"",
                hs_policy_preset_names());
        ok(c);
    } else if (strcmp(c, "status") == 0) {
        hs_ble_emit_status();
        ok(c);
    } else if (strcmp(c, "policy") == 0) {
        emit_policy();
        ok(c);
    } else if (strcmp(c, "list") == 0) {
        hs_ble_emit_list();
        ok(c);
    } else if (strcmp(c, "scan") == 0 || strcmp(c, "auto") == 0) {
        if (argc != 2 || !parse_onoff(argv[1], &on)) { err(c, "usage"); return; }
        finish(c, c[0] == 's' ? hs_ble_set_scan(on) : hs_ble_set_auto(on));
    } else if (strcmp(c, "target") == 0) {
        uint8_t mac[6];
        if (argc == 2 && strcmp(argv[1], "any") == 0)   finish(c, hs_ble_set_target(NULL));
        else if (argc == 2 && parse_mac(argv[1], mac))  finish(c, hs_ble_set_target(mac));
        else                                            err(c, "usage");
    } else if (strcmp(c, "rssi") == 0) {
        char *end;
        long v = (argc == 2) ? strtol(argv[1], &end, 10) : 0;
        if (argc != 2 || *end != '\0' || v < -127 || v > 0) { err(c, "usage"); return; }
        finish(c, hs_ble_set_rssi_min((int)v));
    } else if (strcmp(c, "connect") == 0) {
        uint8_t mac[6];
        if (argc == 1)                                  finish(c, hs_ble_connect(NULL));
        else if (argc == 2 && parse_mac(argv[1], mac))  finish(c, hs_ble_connect(mac));
        else                                            err(c, "usage");
    } else if (strcmp(c, "disconnect") == 0) {
        finish(c, hs_ble_disconnect());
    } else if (strcmp(c, "unpair") == 0) {
        finish(c, hs_ble_unpair());
    } else if (strcmp(c, "update") == 0) {
        /* 主机主动改参数，立即下发 */
        hs_params_t p;
        const char *e = take_params(argc, argv, 1, &p);
        finish(c, e != NULL ? e : hs_ble_update(&p, "manual"));
    } else if (strcmp(c, "fix") == 0) {
        /* 固定参数：先把模式切成 reject（之后外设怎么要都不给），再立即改到指定值。
         * 没连上时只切模式并把 init 也设成这组值，下次建链就用它。 */
        hs_params_t p;
        const char *e = take_params(argc, argv, 1, &p);
        if (e != NULL) { err(c, e); return; }
        hs_policy_t pol;
        hs_ble_policy_get(&pol);
        pol.mode = HS_MODE_REJECT;
        pol.init = p;
        hs_ble_policy_set(&pol);
        e = hs_ble_update(&p, "fix");
        finish(c, (e != NULL && strcmp(e, "not_connected") == 0) ? NULL : e);
    } else if (strcmp(c, "unfix") == 0) {
        hs_policy_t pol;
        hs_ble_policy_get(&pol);
        pol.mode = HS_MODE_ACCEPT;
        hs_ble_policy_set(&pol);
        ok(c);
    } else if (strcmp(c, "getparams") == 0) {
        /* 问设备它自己眼里的当前参数（GET_CONN_PARAMS 0x03），结果以 dev_params 事件返回 */
        static const uint8_t q[1] = { 0x03 };
        finish(c, hs_ble_write_cmd(q, sizeof(q)));
    } else if (strcmp(c, "cmd") == 0) {
        /* 往 immurok CMD 特征写任意字节（十六进制），响应以 ntf 事件返回 */
        uint8_t buf[64];
        int n = (argc == 2) ? parse_hex(argv[1], buf, sizeof(buf)) : -1;
        if (n < 0) { err(c, "usage"); return; }
        finish(c, hs_ble_write_cmd(buf, (size_t)n));
    } else if (strcmp(c, "reboot") == 0) {
        ok(c);
        vTaskDelay(pdMS_TO_TICKS(100));
        esp_restart();
    } else {
        hs_policy_t pol;
        bool handled;
        hs_ble_policy_get(&pol);
        const char *e = policy_cmd(argc, argv, &pol, &handled);
        if (!handled) { err(c, "unknown_cmd"); return; }
        if (e == NULL) hs_ble_policy_set(&pol);
        finish(c, e);
    }
}

static void console_task(void *arg)
{
    (void)arg;
    static char line[HS_LINE_MAX];
    for (;;) {
        hs_read_line(line, sizeof(line));
        char *argv[HS_ARGV_MAX];
        int argc = 0;
        for (char *tok = strtok(line, " \t"); tok != NULL && argc < HS_ARGV_MAX;
             tok = strtok(NULL, " \t")) {
            argv[argc++] = tok;
        }
        if (argc > 0) handle(argc, argv);
    }
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    /* 串口是协议通道，压掉 INFO 级日志噪音（错误仍可见；上位机忽略非 JSON 行） */
    esp_log_level_set("*", ESP_LOG_WARN);

    hs_out_init();
    hs_emit("hello", "\"fw\":\"%s\",\"what\":\"immurok hostsim\"", HS_FW_VERSION);
    hs_ble_init();
    hs_led_init(hs_ble_led_state);
    xTaskCreate(console_task, "hs_console", 6144, NULL, 5, NULL);
}
