/*
 * hs_led — 板载 WS2812 状态灯，RMT 直接驱动（不引外部组件）
 */
#include "hs_led.h"

#include <stdbool.h>
#include <stdint.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/rmt_tx.h"
#include "esp_timer.h"

/* YD-ESP32-S3（板上丝印 YD-ESP32-23）的 RGB 灯在 GPIO48。
 * 板上 "RGB" 焊盘默认断开的批次要先短接，否则灯不亮。 */
#ifndef HS_LED_GPIO
#define HS_LED_GPIO            48
#endif
#ifndef HS_LED_BRIGHTNESS_PCT
#define HS_LED_BRIGHTNESS_PCT  5
#endif

#define LED_TICK_MS      50
#define LED_BLINK_MS     500     /* 扫描：亮 500 / 灭 500 */
#define LED_FLASH_MS     200
#define RMT_RES_HZ       10000000   /* 0.1us 一格 */

#define LVL  ((uint8_t)((255 * HS_LED_BRIGHTNESS_PCT + 50) / 100))

typedef struct { uint8_t r, g, b; } rgb_t;

static const rgb_t C_OFF     = { 0,   0,   0   };
static const rgb_t C_WHITE   = { LVL, LVL, LVL };
static const rgb_t C_BLUE    = { 0,   0,   LVL };
static const rgb_t C_YELLOW  = { LVL, LVL, 0   };
static const rgb_t C_CYAN    = { 0,   LVL, LVL };
static const rgb_t C_GREEN   = { 0,   LVL, 0   };
static const rgb_t C_MAGENTA = { LVL, 0,   LVL };
static const rgb_t C_RED     = { LVL, 0,   0   };

static rmt_channel_handle_t s_chan;
static rmt_encoder_handle_t s_enc;
static hs_led_state_t (*s_get_state)(void);

/* flash：写入方只置这两个量，LED 任务读。偶尔读到半新半旧只会闪错一次颜色 */
static volatile int64_t s_flash_until_us;
static volatile uint8_t s_flash_what;

static void led_write(rgb_t c)
{
    static rgb_t last = { 0xFF, 0xFF, 0xFF };
    if (c.r == last.r && c.g == last.g && c.b == last.b) return;
    last = c;

    uint8_t grb[3] = { c.g, c.r, c.b };
    rmt_transmit_config_t cfg = { .loop_count = 0 };
    if (rmt_transmit(s_chan, s_enc, grb, sizeof(grb), &cfg) == ESP_OK) {
        rmt_tx_wait_all_done(s_chan, 100);
    }
}

static void led_task(void *arg)
{
    (void)arg;
    for (;;) {
        int64_t now = esp_timer_get_time();
        rgb_t c;
        if (now < s_flash_until_us) {
            c = (s_flash_what == HS_LED_FLASH_REQ) ? C_MAGENTA : C_RED;
        } else {
            switch (s_get_state()) {
            case HS_LED_SCAN:
                c = ((now / 1000 / LED_BLINK_MS) & 1) ? C_OFF : C_BLUE;
                break;
            case HS_LED_CONNECTING: c = C_YELLOW; break;
            case HS_LED_CONNECTED:  c = C_CYAN;   break;
            case HS_LED_READY:      c = C_GREEN;  break;
            default:                c = C_WHITE;  break;
            }
        }
        led_write(c);
        vTaskDelay(pdMS_TO_TICKS(LED_TICK_MS));
    }
}

void hs_led_flash(hs_led_flash_t what)
{
    s_flash_what = (uint8_t)what;
    s_flash_until_us = esp_timer_get_time() + LED_FLASH_MS * 1000LL;
}

void hs_led_init(hs_led_state_t (*get_state)(void))
{
    s_get_state = get_state;

    rmt_tx_channel_config_t ch = {
        .gpio_num = HS_LED_GPIO,
        .clk_src = RMT_CLK_SRC_DEFAULT,
        .resolution_hz = RMT_RES_HZ,
        .mem_block_symbols = 64,
        .trans_queue_depth = 1,
    };
    /* WS2812：0 码 0.3us 高 + 0.9us 低，1 码 0.9us 高 + 0.3us 低；发完线保持低即复位 */
    rmt_bytes_encoder_config_t enc = {
        .bit0 = { .level0 = 1, .duration0 = 3, .level1 = 0, .duration1 = 9 },
        .bit1 = { .level0 = 1, .duration0 = 9, .level1 = 0, .duration1 = 3 },
        .flags.msb_first = 1,
    };
    /* 灯只是指示，起不来不该拖垮主功能 */
    if (rmt_new_tx_channel(&ch, &s_chan) != ESP_OK) return;
    if (rmt_new_bytes_encoder(&enc, &s_enc) != ESP_OK) return;
    if (rmt_enable(s_chan) != ESP_OK) return;

    xTaskCreate(led_task, "hs_led", 3072, NULL, 2, NULL);
}
