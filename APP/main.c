/********************************** (C) COPYRIGHT *******************************
 * File Name          : main.c
 * Author             : WCH
 * Version            : V1.0
 * Date               : 2020/08/06
 * Description        :
 *********************************************************************************
 * Copyright (c) 2021 Nanjing Qinheng Microelectronics Co., Ltd.
 * Attention: This software (modified or not) and binary are used for
 * microcontroller manufactured by Nanjing Qinheng Microelectronics.
 *******************************************************************************/

/******************************************************************************/
#include "CONFIG.h"
#include "HAL.h"
#include <stdarg.h>
#include "hiddev.h"
#include "hidkbd.h"
#include "version.h"
#include "fingerprint.h"
#include "immurok_ble_init.h"
#include "dual_host.h"
#ifndef ROM_CFG_VERSION
#define ROM_CFG_VERSION ROM_CFG_VERISON
#endif
#ifdef IMMUROK_DUAL_HOST
#include "slot_meta.h"
#include "dual_config.h"
#include "immurok_security.h"
uint8_t g_dual_host_pair_slot;
uint8_t g_dual_host_bitmap;
bool g_dual_host_active;
#ifdef IMMUROK_DUAL_HOST_OTA
bool g_dual_host_recovery;
#endif
#endif
#include "immurok_slots.h"
#include "hardware_pins.h"
#include "factory_test.h"
#include "immurok_snv.h"
#include "immurok_scratch.h"
#include "qc_test.h"
#include "ws2812.h"

#ifdef DEBUG
// Lightweight printf replacement — minimal stack usage (~32 bytes vs ~128 for vsnprintf).
// Handles: %d %u %x %X %02X %04X %08X %s %c %% %p and width/zero-pad for integers.
// Stack-critical: called from deep BLE stack callbacks with only 512B total stack.

static void _put(const char *s, int len)
{
    extern int _write(int, char *, int);
    _write(1, (char *)s, len);
}

static void _putc(char c) { _put(&c, 1); }

static void _puts(const char *s)
{
    const char *p = s;
    while(*p) p++;
    _put(s, p - s);
}

static void _putnum(unsigned long v, int base, int width, int zero, int upper)
{
    char tmp[12];  // max 10 digits for 32-bit + sign + null
    int i = 0;
    if(v == 0) { tmp[i++] = '0'; }
    else {
        while(v) {
            int d = v % base;
            tmp[i++] = d < 10 ? '0' + d : (upper ? 'A' : 'a') + d - 10;
            v /= base;
        }
    }
    while(i < width) tmp[i++] = zero ? '0' : ' ';
    // reverse
    for(int j = i - 1; j >= 0; j--) _putc(tmp[j]);
}

int dbg_printf(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int n = 0;

    while(*fmt)
    {
        if(*fmt != '%') { _putc(*fmt++); n++; continue; }
        fmt++;  // skip '%'

        // Parse flags and width
        int zero = 0, width = 0;
        if(*fmt == '0') { zero = 1; fmt++; }
        while(*fmt >= '0' && *fmt <= '9') { width = width * 10 + (*fmt - '0'); fmt++; }
        // Skip 'l' modifier
        if(*fmt == 'l') fmt++;

        switch(*fmt)
        {
        case 'd': {
            int v = va_arg(ap, int);
            if(v < 0) { _putc('-'); n++; v = -v; }
            _putnum((unsigned long)v, 10, width, zero, 0);
            break;
        }
        case 'u':
            _putnum(va_arg(ap, unsigned int), 10, width, zero, 0);
            break;
        case 'x':
            _putnum(va_arg(ap, unsigned int), 16, width, zero, 0);
            break;
        case 'X':
            _putnum(va_arg(ap, unsigned int), 16, width, zero, 1);
            break;
        case 'p':
            _puts("0x");
            _putnum(va_arg(ap, unsigned int), 16, 8, 1, 0);
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            _puts(s ? s : "(null)");
            break;
        }
        case 'c':
            _putc((char)va_arg(ap, int));
            break;
        case '%':
            _putc('%');
            break;
        case '\0':
            goto done;
        default:
            _putc('%'); _putc(*fmt);
            break;
        }
        fmt++;
        n++;
    }
done:
    va_end(ap);
    return n;
}
#endif

// GPIO interrupt flags (defined in hidkbd.c, set in BTN_TOUCH_IRQHandler;
// also declared in hidkbd.h which main.c includes — listed here for clarity)
extern volatile uint8_t g_touch_irq_flag;
extern volatile uint8_t g_btn_irq_flag;
#if HAS_TAMPER_DETECT
extern volatile uint8_t g_tamper_irq_flag;
#endif
// hidEmu task ID (needed to fire events from main loop)
extern uint8_t hidEmuTaskId;

/*********************************************************************
 * GLOBAL TYPEDEFS
 */
__attribute__((aligned(4))) uint32_t MEM_BUF[BLE_MEMHEAP_SIZE / 4];

#if(defined(BLE_MAC)) && (BLE_MAC == TRUE)
const uint8_t MacAddr[6] = {0x84, 0xC2, 0xE4, 0x03, 0x02, 0x02};
#endif

/*********************************************************************
 * @fn      Main_Circulation
 *
 * @brief   Main loop
 *
 * Runs from Flash (.text), NOT __HIGH_CODE. The flash-power-down/wake handling
 * lives inside the BLE lib's LowPower_Sleep (RAM-resident); its caller
 * CH59x_LowPower (SLEEP.c) is itself plain .text and already executes from
 * Flash immediately after wake — proof that Flash is ready before control
 * returns up to this loop. Keeping the loop in Flash frees ~96B of RAM
 * (.highcode) needed by the VER6 tamper feature; the only cost is a few flash
 * wait-states per loop iteration (negligible vs BLE/radio timing).
 *
 * @return  none
 */
__attribute__((noinline))
void Main_Circulation()
{
    while(1)
    {
        TMOS_SystemProcess();

        // Check GPIO interrupt flags and fire TMOS events immediately.
        // Safe to call tmos_set_event here (main context, not ISR).
        // QC 自检期间触摸/按键标志留给 qc_test_tick 消费：走正常流程的话
        // 触摸会起一次指纹搜索、按键长按 3s 会触发出厂重置，都不是自检要的。
#if HAS_QC_TEST
        if(g_qc_running)
            ;
        else
#endif
        {
            if(g_touch_irq_flag)
            {
                g_touch_irq_flag = 0;
#if HAS_FACTORY_TEST
                if(g_factory_case_open)
                    ;                                // hold: ignore
                else
#endif
                tmos_set_event(hidEmuTaskId, TOUCH_SCAN_EVT);
            }
            if(g_btn_irq_flag)
            {
                g_btn_irq_flag = 0;
                tmos_set_event(hidEmuTaskId, BUTTON_SCAN_EVT);
            }
        }
#if HAS_TAMPER_DETECT
        if(g_tamper_irq_flag)
        {
            g_tamper_irq_flag = 0;
            PRINT("TAMPER: ANTI_OPEN rising edge\n");
            if(tamper_should_wipe())
                tamper_run_cleanup();   // never returns (halts blinking red)
            else
                factory_case_open_enter();   // unpaired: hold (adv off, red slow blink)
        }
#endif
#if HAS_QC_TEST
        if(g_qc_start_req)
        {
            g_qc_start_req = 0;
            qc_test_run();   // 跑自动项后返回，进人工阶段（等触摸+按键）
        }
        qc_test_tick();      // 事件式处理等触摸+按键/结果/关机（BLE 稳定）
#endif

        WWDG_SetCounter(0);  // 喂狗：计数器清零
    }
}

/*********************************************************************
 * @fn      main
 *
 * @brief   Main function
 *
 * @return  none
 */
int main(void)
{
#if(defined(DCDC_ENABLE)) && (DCDC_ENABLE == TRUE)
    PWR_DCDCCfg(ENABLE);
#endif
    SetSysClock(CLK_SOURCE_PLL_60MHz);
#if(defined(HAL_SLEEP)) && (HAL_SLEEP == TRUE)
    GPIOA_ModeCfg(GPIO_Pin_All, GPIO_ModeIN_PU);
    GPIOB_ModeCfg(GPIO_Pin_All, GPIO_ModeIN_PU);
#if HAS_VBAT_ADC
    // VBAT divider pin (AIN4) sits at VBAT/4 ≈ 0.9-1.05V, right in the CMOS
    // input buffer's shoot-through band. Left as a plain floating digital input
    // that costs ~30µA (measured 2026-09-21: shorting R2 so the pin sits at
    // VBAT dropped the sleep floor by 30µA; the old "~55µA vs IN_PD" note here
    // was the same effect, misattributed to spurious wakeups). IN_PD avoids it
    // but discharges C7 every time, forcing a 500ms RC settle per measurement.
    // Instead: keep the pin floating for the ADC and switch off its digital
    // input buffer (R32_PIN_CONFIG2 / RB_PIN_PA4_15_DIS) — no shoot-through,
    // C7 stays charged, no settle.
    GPIOA_ModeCfg(PIN_VBAT, GPIO_ModeIN_Floating);
    GPIOA_PinCfg(PIN_VBAT, DISABLE);
#endif
#ifdef PIN_ANTI_OPEN
#if HAS_TAMPER_DETECT
    // VER6: ANTI_OPEN is driven by a high-impedance external divider (open≈3V via
    // Q2→R16; closed 0V). FLOAT the pin (undo the blanket GPIOB IN_PU above) so the
    // divider sets the level — IN_PD would collapse the high-Z "open" to ~0.2V and
    // detection would never fire.
    GPIOB_ModeCfg(PIN_ANTI_OPEN, GPIO_ModeIN_Floating);
#else
    // VER5: tamper switch shorts PB10 to GND when closed; the blanket GPIOB IN_PU
    // above would leak ~73µA through the closed switch. Force pull-down so the pin
    // and PD sit at the same potential — no leakage.
    GPIOB_ModeCfg(PIN_ANTI_OPEN, GPIO_ModeIN_PD);
#endif
#endif
#endif
#ifdef DEBUG
    // UART3: PA5 TX, PA4 RX, 115200 baud (debug output)
    GPIOA_SetBits(GPIO_Pin_5);
    GPIOA_ModeCfg(GPIO_Pin_5, GPIO_ModeOut_PP_5mA);  // TX
    R32_PA_PU &= ~GPIO_Pin_5;  // Clear pull-up on TX (left over from sleep all-pin-pullup)
    GPIOA_ModeCfg(GPIO_Pin_4, GPIO_ModeIN_PU);       // RX
    UART3_DefInit();

#endif

#if HAS_WS2812
    ws2812_init();
#endif

#if HAS_RGB_LED
    LED_RGB_Init();
    LED_BLUE_On();
    DelayMs(200);   // Blue flash once = system startup（原为红，红留给错误态，
                    // 避免切槽重启时的开机红闪被误当成故障）
    LED_BLUE_Off();
#endif

#ifdef IMMUROK_DUAL_HOST_OTA
    // The external user button is distinct from the internal ISP BOOT pad.
    // Sample it before starting BLE. Keep it held through the boot flash.
    BTN_SetMode(GPIO_ModeIN_PU);
    g_dual_host_recovery = BTN_ReadPin() == 0;
#if HAS_RGB_LED
    if(g_dual_host_recovery) {
        DelayMs(150);
        LED_BLUE_On();
        DelayMs(200);
        LED_BLUE_Off();
    }
#endif
#endif

    // Initialize fingerprint module
    extern uint16_t g_cached_fp_bitmap;
    int fp_ret = fp_init();
    if(fp_ret == FP_OK) {
        PRINT("Fingerprint module OK\n");
        // Cache bitmap before power off (used by GET_STATUS without blocking)
        fp_get_fingerprint_bitmap(&g_cached_fp_bitmap);
        // Single-slot: no orphan cleanup needed (PSAutoEnroll is atomic)
        // Power off after init - will be powered on when needed (touch detected)
        fp_power_off();
        PRINT("Fingerprint power management enabled\n");
    } else {
        // Module returned unexpected info (missing / not responding / bad ack).
        // Blink the red LED rapidly to signal startup failure.
        PRINT("Fingerprint init failed: %d\n", fp_ret);
#if HAS_RGB_LED
        for (int i = 0; i < 6; i++) {
            LED_RED_On();
            DelayMs(120);
            LED_RED_Off();
            DelayMs(120);
            WWDG_SetCounter(0);  // Feed watchdog during blocking blink
        }
#endif
        fp_power_off();
    }

    // Touch INT input (active high). Idle default is IN_PD for all HW revs —
    // fp_power_on() toggles to Floating for R599S during active sensor use.
    TOUCH_SetMode(GPIO_ModeIN_PD);
    // chip id 低 8 位：9 = CH592A，SDK 的 SNV 写回调对它走整块 4KB 读改写，
    // 与按槽分区的 SNV（immurok_snv.h）冲突；真机上必须看到不是 9。
    PRINT("%s [fw:" FW_VERSION_STRING ".%04X build:%s %s chip:%02X]\n", VER_LIB, FW_BUILD_NUMBER,
          __DATE__, __TIME__, (unsigned)((*(volatile uint32_t *)ROM_CFG_VERSION) & 0xFF));
    // 双主机：每个槽用不同的 BLE 地址，两台主机各自维护独立 bond。
    // 空白标记页 = 槽 1 = 出厂 MAC，与出货固件行为一致。
    // bond 存储（SNV）也按槽分区，见 immurok_snv.h。老设备两槽的 bond 都在
    // 槽 1 的区里，首次开机搬一份到槽 2 的区；必须在库初始化之前做。借
    // work_buf 的 1024 偏移当缓冲：immurok_slots_slot2_occupied() 自己用
    // 头 64B，两者不能重叠。
    {
        uint8_t slot_mac[6];
#ifdef IMMUROK_DUAL_HOST
        // Setup still uses one link and the switch finger. Both slots share
        // one device address and bond store so each host can reconnect after
        // the reboot that enables concurrent mode.
        uint8_t peer[6], type;
        uint8_t flags = slot_meta_flags();
        dual_config_load();
        if(!(flags & SLOT_META_DUAL_PROVISIONED) && dual_config_revision())
            dual_config_reset();
        immurok_security_init();
        uint8_t revoked = dual_config_revoked();
        for(uint8_t slot = IMMUROK_SLOT_1; slot <= IMMUROK_SLOT_2; ++slot) {
            if((revoked & (1u << (slot - 1))) && immurok_security_slot_occupied(slot)) {
                int result = immurok_security_slot_clear(slot);
#ifdef IMMUROK_DUAL_HOST_OTA
                if(result) g_dual_host_recovery = false;
#endif
                (void)result;
            }
        }
        bool slot1 = !(revoked & 1) && immurok_security_slot_occupied(IMMUROK_SLOT_1) &&
                     slot_meta_get_peer(IMMUROK_SLOT_1, &type, peer) == 0;
        if(slot1 && !(flags & SLOT_META_FLAG_DUAL_SLOT_1)) {
            // Stock wrote the peer only after link encryption. Preserve the
            // existing key and bond and tag this configuration as adopted.
            slot1 = slot_meta_set_dual_peer(IMMUROK_SLOT_1, type, peer) == 0;
        }
        bool slot2 = !(revoked & 2) && (flags & SLOT_META_FLAG_DUAL_SLOT_2) &&
                     immurok_security_slot_occupied(IMMUROK_SLOT_2) &&
                     slot_meta_get_peer(IMMUROK_SLOT_2, NULL, peer) == 0;
        g_dual_host_bitmap = (slot1 ? 1 : 0) | (slot2 ? 2 : 0);
        g_dual_host_pair_slot = dual_config_take_pair_window();
#ifdef IMMUROK_DUAL_HOST_OTA
        if(g_dual_host_recovery) g_dual_host_pair_slot = 0;
#endif
        uint8_t active = g_dual_host_pair_slot ? g_dual_host_pair_slot :
                         (slot1 || !slot2 ? IMMUROK_SLOT_1 : IMMUROK_SLOT_2);
        if(immurok_slots_active() != active) immurok_slots_set_active(active);
        bool marker_ok = immurok_slots_active() == active;
        if(!marker_ok) g_dual_host_pair_slot = 0;
        immurok_security_load_active_slot();
        g_dual_host_active = !g_dual_host_pair_slot && (slot1 || slot2);
#ifdef IMMUROK_DUAL_HOST_OTA
        // Stock rollback uses the compatible first-slot MAC and bond area.
        if(!slot1 || !marker_ok) g_dual_host_recovery = false;
        if(g_dual_host_recovery) g_dual_host_active = false;
#endif
        immurok_ble_slot_mac(IMMUROK_SLOT_1, slot_mac);
        immurok_BLEInit(IMMUROK_SLOT_1, slot_mac);
#else
        uint8_t slot = immurok_slots_active();
        int mig = immurok_snv_migrate(immurok_slots_slot2_occupied(),
                                      immurok_keystore_work_buf + 1024,
                                      sizeof(immurok_keystore_work_buf) - 1024);
        if(mig) PRINT("SNV migrate: %d\n", mig);
        immurok_ble_slot_mac(slot, slot_mac);
        immurok_BLEInit(slot, slot_mac);
#endif
    }
    HAL_Init();
    // 32k 晶振的内置负载 / 驱动按 BOM 显式设置（LSE_LOAD_CAP 注释里有来龙去脉）。
    // HAL_Init 已用复位默认值起振，这里只是换档，发生在任何 BLE 连接之前。
    LSECFG_Capacitance(LSE_LOAD_CAP);
    LSECFG_Current(LSE_DRIVE_CURRENT);
    // 驱动常驻 200%，不按手册那样起振后自动降档（2026-09-27 决定：余量优先，待实测功耗后再议）。
    // rd 版回读寄存器确认生效：C_LOAD 档 = 高 4 位（+12pF），I_TUNE = 低 2 位（3 = 200%）。
    PRINT("X32K %02X %dpF i%d\n", R8_XT32K_TUNE,
          (R8_XT32K_TUNE >> 4) + 12, R8_XT32K_TUNE & RB_XT32K_I_TUNE);
    GAPRole_PeripheralInit();
    HidDev_Init();
    HidEmu_Init();  // LED task registered here → blue blink starts
#ifdef DEBUG
    // BLE library gates UART3 clock during init — restore it for debug output
    sys_safe_access_enable();
    R8_SLP_CLK_OFF0 &= ~RB_SLP_CLK_UART3;
    sys_safe_access_disable();
#endif

    // 打印上次复位原因
    PRINT("Reset status: 0x%02X\n", R8_RESET_STATUS & 0x07);

    // 看门狗：初始化并启用
    WWDG_SetCounter(0);
    WWDG_ClearFlag();
    WWDG_ResetCfg(ENABLE);
    PRINT("Watchdog enabled\n");

    Main_Circulation();
}

/******************************** endfile @ main ******************************/
