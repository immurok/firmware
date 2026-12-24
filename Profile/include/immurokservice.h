/*
 * immurok Custom GATT Service Header
 * v2.0 - Simplified protocol (no pairing, fingerprint-gated writes)
 */

#ifndef IMMUROKSERVICE_H
#define IMMUROKSERVICE_H

#ifdef __cplusplus
extern "C" {
#endif

#include "CONFIG.h"

// Maximum lengths
#define IMMUROK_CMD_MAX_LEN     64
#define IMMUROK_RSP_MAX_LEN     64

// Attribute indices
#define IMMUROK_SERVICE_IDX     0
#define IMMUROK_CMD_DECL_IDX    1
#define IMMUROK_CMD_VALUE_IDX   2
#define IMMUROK_RSP_DECL_IDX    3
#define IMMUROK_RSP_VALUE_IDX   4
#define IMMUROK_RSP_CCC_IDX     5

// Command codes (v3.0 protocol — ECDH pairing)
#define IMMUROK_CMD_GET_STATUS      0x01
#define IMMUROK_CMD_GET_BATT_RAW    0x02    // returns [OK, mv_lo, mv_hi, pct, adc_lo, adc_hi]
// 实际连接参数（链路层当前生效值，非 PPCP 愿望值）。
// -> [0x03][0x00][interval:2 BE][latency:2 BE][timeout:2 BE]
// 单位与 BLE 原生一致：interval ×1.25ms、latency 事件数、timeout ×10ms。
// 字节序与 0xF0 PARAM_UPDATE 通知一致（BE）；响应采用 [cmd][status][data]
// 双前缀风格（同 SLOT_STATUS，新命令一律用这个格式）。
#define IMMUROK_CMD_GET_CONN_PARAMS 0x03
#define IMMUROK_CMD_ENROLL_START    0x10
#define IMMUROK_CMD_ENROLL_CANCEL  0x11
#define IMMUROK_CMD_DELETE_FP       0x12
#define IMMUROK_CMD_FP_LIST         0x13
// 指纹诊断模式（1.9.5+）。载荷 [on:1]，应答 [OK]。开着的时候每次触摸的结果
// 用 IMMUROK_NTF_FP_DIAG 上报，主动匹配不再发 0x21（不解锁、不切主机）。
// 60 秒自动失效，App 在调试页开着时定期重发续期；断连即关。
#define IMMUROK_CMD_FP_DIAG         0x14
// 指纹识别调节（1.9.6+）。载荷 [op:1]：
//   0xFF 查询 → [OK][relaxed]，不过门
//   0 / 1 关 / 开「提高识别度」（分数门槛 150 → 100）→ [WAIT_FP]，指纹通过后
//         落盘并回 1 字节状态（与其它指纹门命令相同）
// 旧固件回 UNKNOWN_CMD，App 据此隐藏开关。
#define IMMUROK_CMD_FP_TUNE         0x15
#define IMMUROK_CMD_FP_MATCH_ACK    0x22
// MCU → App: [0x24][code][ack][slot][score:2 LE][ms:2 LE]，仅诊断模式下发。
//   code: FP_DIAG_*（见 hidkbd.c）；ack: 模组原始确认码；ms: 触摸起算的耗时
#define IMMUROK_NTF_FP_DIAG         0x24
#define IMMUROK_NTF_SCREEN_UNLOCK   0x25  // signed match, screen only
#define IMMUROK_CMD_ROUTE_READ      0x50
#define IMMUROK_CMD_ROUTE_WRITE     0x51
#define IMMUROK_CMD_CREDENTIAL_CONFIRM 0x52
#define IMMUROK_CMD_MANAGEMENT_CANCEL  0x53
#define IMMUROK_CANCEL_UNLINK_COMMITTED 0x01
#define IMMUROK_CANCEL_DELETE_COMMITTED 0x02
#define IMMUROK_CANCEL_DELETE_FAILED  0x03
// MCU → App. No payload. App decides based on current screen state:
//   locked   → ignore (in case it follows a 0x21 unlock notify)
//   unlocked → trigger system lock (drop preceding 0x21 if any)
#define IMMUROK_CMD_LOCK_REQUEST    0x23
#define IMMUROK_CMD_PAIR_INIT       0x30
#define IMMUROK_CMD_PAIR_CONFIRM    0x31
#define IMMUROK_CMD_PAIR_STATUS     0x32
#define IMMUROK_CMD_AUTH_REQUEST    0x33
// PAIR_INIT 收到后，固件等待按设备按钮，期间会通知：
//   [0x34, 0x00] 等待按钮超时 (30s)
//   [0x34, 0x01] 用户已按按钮，ECDH 计算开始
//   [0x34, 0x02] 用户长按取消
#define IMMUROK_NTF_PAIR_BUTTON     0x34
// 撤销一切已有的指纹授权（1.9.7+）：三类冷却期、挂起的指纹门 / AUTH_REQUEST、
// 缓存待重发的 0x21。之后要通过认证必须有一次新的触摸，已压着的手指得先抬起。
// 成功回 [0x35][0x00]。应答带命令码且通知按序到达，主机可把它当屏障：在它之前
// 收到的结果都属于旧请求，之后的才属于新请求。登记中 / OTA / 运算中回 [0xFD]，
// 此时什么都没撤销。旧固件回 [0xFF]。
#define IMMUROK_CMD_AUTH_REVOKE     0x35
#define IMMUROK_CMD_FACTORY_RESET   0x36
#define IMMUROK_CMD_GATE_CANCEL    0x37
#define IMMUROK_CMD_CHALLENGE      0x38  // Challenge-response device verification

// 双主机槽位（spec docs/superpowers/specs/2026-08-03-dual-host-design.md）
// 刻意不扩展 GET_STATUS —— 它的响应格式两个 app 都在按下标解析，加字段风险高。
#define IMMUROK_CMD_SLOT_STATUS    0x39  // -> [0x39][OK][bitmap][active]
#define IMMUROK_CMD_SLOT_PIN_ISSUE 0x3A  // 主机1 签发 PIN: [nonce:8][ct:4][tag:8]
#define IMMUROK_CMD_SLOT_PAIR      0x3B  // 主机2 提交: [host_pub:33][proof:8]
#define IMMUROK_CMD_SLOT_CLEAR     0x3C  // 清除调用方自己所在的槽

// QC 量产自检（qc/ik1-selftest-proposal.md v2；qc-firmware qc_proto.h 对齐）
#define IMMUROK_CMD_QC_SELFTEST    0x40  // 未配对且未过检才接受
#define IMMUROK_NTF_QC_RESULT      0x41  // [0x41][pass][bitmap][mv:2][fw:3]
#define IMMUROK_CMD_QC_GET         0x42  // -> [0x42][0x00][qc_done]
#define IMMUROK_CMD_QC_CLEAR       0x43  // 返修复测清标志（仅未配对）
#define IMMUROK_CMD_QC_SHUTDOWN    0x44  // QC 板已读结果，请设备收尾关机

// Keystore commands
#define IMMUROK_CMD_KEY_COUNT      0x60
#define IMMUROK_CMD_KEY_READ       0x61
#define IMMUROK_CMD_KEY_WRITE      0x62
#define IMMUROK_CMD_KEY_DELETE     0x63
#define IMMUROK_CMD_KEY_COMMIT     0x64

// SSH crypto commands
#define IMMUROK_CMD_KEY_SIGN       0x65  // ECDSA sign (FP gated)
#define IMMUROK_CMD_KEY_GETPUB     0x66  // Get public key from private
#define IMMUROK_CMD_KEY_GENERATE   0x67  // Generate keypair (FP gated)
#define IMMUROK_CMD_KEY_RESULT     0x68  // Read result buffer (chunked)
#define IMMUROK_CMD_KEY_OTP_GET   0x69  // TOTP compute on-device (FP gated)

// Response codes
#define IMMUROK_RSP_OK              0x00
#define IMMUROK_RSP_WAIT_FP         0x11
#define IMMUROK_RSP_BUSY            0xFD
#define IMMUROK_RSP_INVALID_PARAM   0xFE
#define IMMUROK_RSP_UNKNOWN_CMD     0xFF

// 双主机
#define IMMUROK_RSP_SLOT_FULL       0xF5  // 两个槽都已占用
#define IMMUROK_RSP_PIN_BAD         0xF6  // proof 不符，响应第 3 字节为剩余次数
#define IMMUROK_RSP_PIN_NONE        0xF7  // 无有效 PIN / 已过期

// QC
#define IMMUROK_RSP_QC_REFUSED      0xF0  // 已配对/已过检，拒绝 QC 命令

// Callback function types
typedef void (*immurokCommandCB_t)(uint16_t connHandle, uint8_t *pData, uint8_t len);
typedef void (*immurokCccChangeCB_t)(uint8_t enabled);  // CCCD notify enable/disable

// Callback structure
typedef struct {
    immurokCommandCB_t pfnCommandCB;    // Command received callback
    immurokCccChangeCB_t pfnCccChangeCB; // CCCD write callback (app connected/disconnected)
} immurokServiceCBs_t;

/*********************************************************************
 * API Functions
 */

/**
 * @fn      ImmurokService_AddService
 * @brief   Add the immurok service to GATT server
 * @return  SUCCESS or error code
 */
bStatus_t ImmurokService_AddService(void);

/**
 * @fn      ImmurokService_RegisterAppCBs
 * @brief   Register application callbacks
 * @param   appCBs - pointer to callback structure
 * @return  SUCCESS or FAILURE
 */
bStatus_t ImmurokService_RegisterAppCBs(immurokServiceCBs_t *appCBs);

/**
 * @fn      ImmurokService_SetConnHandle
 * @brief   Set the connection handle for notifications
 * @param   connHandle - connection handle
 */
void ImmurokService_SetConnHandle(uint16_t connHandle);

/**
 * @fn      ImmurokService_SendResponse
 * @brief   Send response notification to host
 * @param   pData - response data
 * @param   len - data length
 * @return  SUCCESS or error code
 */
bStatus_t ImmurokService_SendResponse(uint8_t *pData, uint8_t len);

/**
 * 发送队列满时应答不丢，留在服务层等重发（说明见 immurokservice.c）。
 *   ImmurokApp_RspDeferred     应用层实现：有一条应答排上了，请起重试事件
 *   ImmurokService_FlushPending 重试事件里调；tick 非 0 计入次数上限；返回 1 = 稍后再来
 */
void    ImmurokApp_RspDeferred(void);
uint8_t ImmurokService_FlushPending(uint8_t tick);

/**
 * @fn      ImmurokService_HandleConnStatusCB
 * @brief   Handle connection status changes
 * @param   connHandle - connection handle
 * @param   changeType - type of change
 */
void ImmurokService_HandleConnStatusCB(uint16_t connHandle, uint8_t changeType);
#ifdef IMMUROK_DUAL_HOST
bStatus_t ImmurokService_SendTo(uint16_t conn, const uint8_t *data, uint8_t len);
#endif

#ifdef __cplusplus
}
#endif

#endif /* IMMUROKSERVICE_H */
