/*
 * hs_ble — BLE central：扫描/连接/配对 immurok，并按策略应对它的连接参数请求
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "hs_policy.h"
#include "hs_led.h"

void hs_ble_init(void);

/* 策略读写（整体拷贝，线程安全）。set 之后周期性重置定时器立即按新值重排 */
void hs_ble_policy_get(hs_policy_t *out);
void hs_ble_policy_set(const hs_policy_t *in);

/* 以下返回 NULL 表示成功，否则是错误码字符串（给 err 事件用） */
const char *hs_ble_set_auto(bool on);            /* 自动连接符合条件的设备 */
const char *hs_ble_set_scan(bool on);            /* 只扫描、不自动连 */
const char *hs_ble_set_target(const uint8_t *mac_val /* NULL = 任意 */);
const char *hs_ble_set_rssi_min(int rssi);
const char *hs_ble_connect(const uint8_t *mac_val /* NULL = 信号最强的一台 */);
const char *hs_ble_disconnect(void);
const char *hs_ble_unpair(void);                 /* 清掉本机存的所有 bond */
const char *hs_ble_update(const hs_params_t *p, const char *why);
const char *hs_ble_write_cmd(const uint8_t *data, size_t len);

hs_led_state_t hs_ble_led_state(void);          /* 状态灯取当前状态 */

void hs_ble_emit_status(void);
void hs_ble_emit_list(void);
