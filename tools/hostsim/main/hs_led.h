/*
 * hs_led — 板载 WS2812 状态灯（YD-ESP32-S3 / YD-ESP32-23：GPIO48）
 *
 *   白 常亮   空闲（没在扫描）
 *   蓝 慢闪   扫描中
 *   黄 常亮   正在连接
 *   青 常亮   已连接，配对 / 服务发现中
 *   绿 常亮   ready（RSP 已订阅）
 *   紫 闪一下 收到固件的连接参数请求
 *   红 闪一下 断开 / 配对失败
 */
#pragma once

typedef enum {
    HS_LED_IDLE = 0,
    HS_LED_SCAN,
    HS_LED_CONNECTING,
    HS_LED_CONNECTED,
    HS_LED_READY,
} hs_led_state_t;

typedef enum {
    HS_LED_FLASH_REQ = 0,   /* 紫 */
    HS_LED_FLASH_FAIL,      /* 红 */
} hs_led_flash_t;

/* 起 LED 任务。任务每 50ms 调一次 get_state 取当前状态 */
void hs_led_init(hs_led_state_t (*get_state)(void));

/* 短暂盖过状态色闪一下。任意任务可调，不阻塞 */
void hs_led_flash(hs_led_flash_t what);
