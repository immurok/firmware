#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "hs_out.h"

#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#else
#include "driver/uart.h"
#include "driver/uart_vfs.h"
#endif

static SemaphoreHandle_t s_tx_mtx;

int64_t hs_now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

void hs_out_init(void)
{
    s_tx_mtx = xSemaphoreCreateMutex();

    /* 控制台默认只有 stdout 可用；stdin 必须装驱动并把 VFS 切到驱动模式，
     * 否则 fgetc(stdin) 恒返回 EOF。 */
#if CONFIG_ESP_CONSOLE_USB_SERIAL_JTAG
    usb_serial_jtag_driver_config_t cfg = USB_SERIAL_JTAG_DRIVER_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(usb_serial_jtag_driver_install(&cfg));
    usb_serial_jtag_vfs_use_driver();
    usb_serial_jtag_vfs_set_rx_line_endings(ESP_LINE_ENDINGS_LF);
    usb_serial_jtag_vfs_set_tx_line_endings(ESP_LINE_ENDINGS_LF);
#else
    ESP_ERROR_CHECK(uart_driver_install(CONFIG_ESP_CONSOLE_UART_NUM, 1024, 0, 0, NULL, 0));
    uart_vfs_dev_use_driver(CONFIG_ESP_CONSOLE_UART_NUM);
    uart_vfs_dev_port_set_rx_line_endings(CONFIG_ESP_CONSOLE_UART_NUM, ESP_LINE_ENDINGS_LF);
    uart_vfs_dev_port_set_tx_line_endings(CONFIG_ESP_CONSOLE_UART_NUM, ESP_LINE_ENDINGS_LF);
#endif
    setvbuf(stdin, NULL, _IONBF, 0);
}

void hs_emit(const char *ev, const char *fmt, ...)
{
    /* static + 锁内格式化：调用方有 NimBLE host 任务和 esp_timer 任务，栈都不宽裕 */
    static char body[512];
    long long t = (long long)hs_now_ms();
    xSemaphoreTake(s_tx_mtx, portMAX_DELAY);
    body[0] = '\0';
    if (fmt != NULL) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(body, sizeof(body), fmt, ap);
        va_end(ap);
    }
    if (body[0] != '\0') printf("{\"ev\":\"%s\",\"t\":%lld,%s}\n", ev, t, body);
    else                 printf("{\"ev\":\"%s\",\"t\":%lld}\n", ev, t);
    fflush(stdout);
    xSemaphoreGive(s_tx_mtx);
}

void hs_read_line(char *buf, size_t cap)
{
    size_t pos = 0;
    bool overflow = false;
    for (;;) {
        int c = fgetc(stdin);
        if (c == EOF) {                 /* 驱动模式下会阻塞，EOF 只是保险 */
            vTaskDelay(pdMS_TO_TICKS(20));
            continue;
        }
        if (c == '\r') continue;
        if (c == '\n') {
            if (overflow) {
                hs_emit("err", "\"code\":\"line_too_long\"");
                pos = 0;
                overflow = false;
                continue;
            }
            if (pos == 0) continue;
            buf[pos] = '\0';
            return;
        }
        if (pos < cap - 1) buf[pos++] = (char)c;
        else overflow = true;
    }
}
