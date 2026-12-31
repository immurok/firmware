/*
 * immurok Keystore Module Implementation for CH592F
 * SSH, OTP, and API key storage in DataFlash
 *
 * DataFlash layout (24KB usable: 0x0000-0x5FFF):
 *   Block 0 (0x0000-0x0FFF): Security data (112B) + SSH section
 *   Block 1-3 (0x1000-0x3FFF): OTP section (133 entries)
 *   Block 4-5 (0x4000-0x5FFF): API section (51 entries)
 *   0x6000: OTA ImageFlag (page 0 of block 6, OTA_DATAFLASH_ADD)
 *   0x6F00: tamper case_opened flag (last page of block 6, see tamper.c)
 *   0x7000-0x73FF: BLE SNV, per host slot (0x7000 slot 1, 0x7200 slot 2; immurok_snv.h)
 */

#include "immurok_keystore.h"
#include "immurok_rng.h"
#include "immurok_entropy.h"
#include "immurok_ssh_crypto.h"
#include "monocypher.h"
#include "immurok_scratch.h"
#include "CH59x_common.h"
#include "CONFIG.h"
#include "../LIB/uECC.h"
#include "immurok_ecc_fast.h"
extern void uECC_set_watchdog_cb(void (*cb)(void));
#include "totp_core.h"
#include <string.h>
#include <stdio.h>

// ============================================================================
// DataFlash Address Layout
// ============================================================================

// Security data occupies 0x0000-0x006F (112 bytes, storage_v3_t)
#define SSH_HEADER_ADDR     0x0070
#define SSH_ENTRIES_ADDR    0x007C  // SSH_HEADER_ADDR + sizeof(keystore_header_t)

#define OTP_HEADER_ADDR     0x1000
#define OTP_ENTRIES_ADDR    0x100C  // OTP_HEADER_ADDR + sizeof(keystore_header_t)

#define API_HEADER_ADDR     0x4000
#define API_ENTRIES_ADDR    0x400C  // API_HEADER_ADDR + sizeof(keystore_header_t)

#define SSH_EXT_BASE_ADDR   0x7400
#define SSH_EXT_PAGE_SIZE   256
#define SSH_EXT_RECORD_SIZE 160
#define SSH_EXT_MAGIC       0x584B5353UL
#define SSH_EXT_ALG_OFFSET  4
#define SSH_EXT_DATA_OFFSET 8
#define SSH_EXT_CHECKSUM_OFFSET (SSH_EXT_DATA_OFFSET + SSH_EXT_RECORD_SIZE)

// Block boundaries for erase operations
#define SSH_BLOCK_START     0x0000  // Block 0 (shared with security data)
#define OTP_BLOCK_START     0x1000  // Blocks 1-3
#define API_BLOCK_START     0x4000  // Blocks 4-5

// ============================================================================
// Static State
// ============================================================================

// 4KB work buffer for read-modify-write operations (also used by immurok_security.c)
#ifdef IMMUROK_HOST_TEST
uint8_t immurok_keystore_work_buf[4096] __attribute__((aligned(4)));
#else
uint8_t immurok_keystore_work_buf[4096] __attribute__((section(".stack_guard"), aligned(4)));
#endif

/* 双主机借用了 work_buf 的头 288 字节当临时 scratch（见
 * APP/include/immurok_scratch.h）。keystore 的块操作会用掉整块，两者
 * 不得同时在飞行中。DEBUG 下用这个标志把违规抓在测试阶段而不是现场。 */
static uint8_t s_scratch_busy = 0;

void immurok_scratch_mark_busy(uint8_t busy) { s_scratch_busy = busy; }
int  immurok_scratch_is_busy(void) { return s_scratch_busy != 0; }

/* 嵌套泵 TMOS 的深度，见 immurok_scratch.h。 */
volatile uint8_t g_tmos_nested = 0;

#ifdef TMOS_NESTED_DIAG
immurok_nest_diag_t g_nest_diag;

int immurok_tmos_nested_at(uint8_t site)
{
    static uint8_t streak[NEST_SITE_COUNT];
    int yes = 0;

    if (g_tmos_nested != 0) {
        yes = 1;
        if (g_nest_diag.hits[site] != 0xFF) g_nest_diag.hits[site]++;
    } else if (g_nest_diag.force_left && (g_nest_diag.force_mask & (1u << site))) {
        yes = 1;
        g_nest_diag.force_left--;
        if (g_nest_diag.forced[site] != 0xFF) g_nest_diag.forced[site]++;
    }
    if (yes) {
        if (streak[site] != 0xFF) streak[site]++;
        if (streak[site] > g_nest_diag.streak_max) g_nest_diag.streak_max = streak[site];
    } else {
        streak[site] = 0;
    }
    return yes;
}
#endif

void immurok_scratch_assert_free(const char *who)
{
#ifdef DEBUG
    if (s_scratch_busy) {
        PRINT("!! work_buf conflict: %s while dual-host scratch live\n", who);
    }
#else
    (void)who;
#endif
}

// Staging buffer for incoming entry data (largest entry = 160B for API)
static uint8_t s_stage_buf[160] __attribute__((aligned(4)));
static uint8_t s_stage_cat = 0xFF;   // Category being staged
static uint8_t s_stage_idx = 0xFF;   // Index being staged

// Cached headers (avoid repeated reads)
static keystore_header_t s_headers[KEYSTORE_CAT_COUNT] __attribute__((aligned(4)));
static uint8_t s_initialized = 0;

// Result buffer for SSH crypto operations (signature/public key)
static uint8_t s_result_buf[96];
static uint8_t s_result_len = 0;

// Static buffers for ECC operations (avoid stack overflow in TMOS task)
static uint8_t s_ecc_privkey[48] __attribute__((aligned(4)));
static uint8_t s_ecc_entry[112] __attribute__((aligned(4)));  // 16B name + 64B pubkey + 32B privkey
static uint8_t s_ssh_ext_count = 0;
static uint8_t s_ssh_ext_corrupt = 0;
static uint8_t s_stage_is_ext = 0;
static uint8_t s_stage_algorithm = KEYSTORE_SSH_ALG_P256;

static int get_section_params(uint8_t cat,
                              uint32_t *header_addr, uint32_t *entries_addr,
                              uint16_t *entry_size, uint16_t *max_entries,
                              uint32_t *magic);
static uint32_t compute_entries_checksum(uint32_t entries_addr, uint16_t count,
                                         uint16_t entry_size);

// ECC 长循环里的喂狗回调（immurok_ecc_fast.c 用）。只喂狗，不泵 TMOS。
//
// 以前这里每次回调泵一次 TMOS_SystemProcess()，想在 ~2s 的阻塞里保住 BLE 链路。实测保不住
// （2000ms 超时下算完即断），还带来嵌套派发的重入和栈深问题。现在标量乘从 RAM 执行，一次
// 运算只有几百毫秒，远小于 supervision timeout，不需要中途服务链路；而且标量乘期间
// work_buf 里放着正在执行的代码，绝不能让别的任务插进来用它。
void immurok_wdt_kick(void)
{
    WWDG_SetCounter(0);
}

// uECC 的随机源：1.8.3 起是 immurok_rng（SHA-256 池式 DRBG），熵由
// immurok_entropy_reseed() 采集。原来直接用 tmos_rand()（种子 SysTick，
// 开机几乎相同）——审计 H4。ECDH 临时私钥、SSH 私钥、ECDSA 的 k 都从这里取；
// 每次用之前 reseed 一轮。（确定性签名 RFC 6979 评估过，2026-09-19 决定暂不做。）

// ============================================================================
// Internal Helpers
// ============================================================================

static uint32_t calc_checksum(const uint8_t *data, uint16_t len)
{
    uint32_t sum = 0;
    for (uint16_t i = 0; i < len; i++) {
        sum += data[i];
        sum = (sum << 1) | (sum >> 31);
    }
    return sum;
}

static int ssh_ext_record_data_len(uint8_t algorithm)
{
    switch (algorithm) {
    case KEYSTORE_SSH_ALG_P384: return 160;
    case KEYSTORE_SSH_ALG_ED25519: return 80;
    default: return -1;
    }
}

static int ssh_ext_page_load(uint8_t ext_idx, uint8_t *algorithm)
{
    if (ext_idx >= KEYSTORE_SSH_EXT_MAX)
        return -1;

    uint32_t addr = SSH_EXT_BASE_ADDR + (uint32_t)ext_idx * SSH_EXT_PAGE_SIZE;
    uint32_t saved = __risc_v_disable_irq();
    EEPROM_READ(addr, immurok_keystore_work_buf, SSH_EXT_CHECKSUM_OFFSET + 4);
    __risc_v_enable_irq(saved);

    uint32_t magic;
    uint32_t expected_checksum;
    memcpy(&magic, immurok_keystore_work_buf, sizeof(magic));
    memcpy(&expected_checksum,
           &immurok_keystore_work_buf[SSH_EXT_CHECKSUM_OFFSET],
           sizeof(expected_checksum));
    uint8_t alg = immurok_keystore_work_buf[SSH_EXT_ALG_OFFSET];
    if (magic != SSH_EXT_MAGIC || ssh_ext_record_data_len(alg) < 0 ||
        expected_checksum != calc_checksum(immurok_keystore_work_buf,
                                           SSH_EXT_CHECKSUM_OFFSET))
        return -1;

    if (algorithm)
        *algorithm = alg;
    return 0;
}

static void ssh_ext_scan(void)
{
    s_ssh_ext_count = 0;
    s_ssh_ext_corrupt = 0;

    for (uint8_t i = 0; i < KEYSTORE_SSH_EXT_MAX; i++) {
        uint32_t addr = SSH_EXT_BASE_ADDR + (uint32_t)i * SSH_EXT_PAGE_SIZE;
        uint32_t magic = 0;
        uint32_t saved = __risc_v_disable_irq();
        EEPROM_READ(addr, &magic, sizeof(magic));
        __risc_v_enable_irq(saved);

        if (magic == 0xFFFFFFFFUL)
            break;
        if (ssh_ext_page_load(i, NULL) != 0) {
            s_ssh_ext_corrupt = 1;
            PRINT("SSH extension page %d is corrupt\n", i);
            break;
        }
        s_ssh_ext_count++;
    }
}

static uint32_t ssh_checksum_update(uint32_t sum, const uint8_t *data,
                                    uint16_t len)
{
    for (uint16_t i = 0; i < len; i++) {
        sum += data[i];
        sum = (sum << 1) | (sum >> 31);
    }
    return sum;
}

static uint32_t ssh_combined_checksum(void)
{
    uint32_t checksum = s_headers[KEYSTORE_CAT_SSH].checksum;

    if (!s_ssh_ext_count)
        return checksum;

    uint32_t header_addr, entries_addr, magic;
    uint16_t entry_size, max_entries;
    if (get_section_params(KEYSTORE_CAT_SSH, &header_addr, &entries_addr,
                           &entry_size, &max_entries, &magic) != 0)
        return 0;
    (void)header_addr;
    (void)max_entries;
    (void)magic;

    checksum = compute_entries_checksum(entries_addr,
                                         s_headers[KEYSTORE_CAT_SSH].count,
                                         entry_size);
    for (uint8_t i = 0; i < s_ssh_ext_count; i++) {
        uint32_t addr = SSH_EXT_BASE_ADDR + (uint32_t)i * SSH_EXT_PAGE_SIZE;
        uint32_t saved = __risc_v_disable_irq();
        EEPROM_READ(addr, immurok_keystore_work_buf, SSH_EXT_CHECKSUM_OFFSET);
        __risc_v_enable_irq(saved);
        checksum = ssh_checksum_update(checksum, immurok_keystore_work_buf,
                                       SSH_EXT_CHECKSUM_OFFSET);
    }
    return checksum;
}

static int ssh_ext_page_write(uint8_t ext_idx, uint8_t algorithm,
                              const uint8_t record[SSH_EXT_RECORD_SIZE])
{
    if (ext_idx >= KEYSTORE_SSH_EXT_MAX ||
        ssh_ext_record_data_len(algorithm) < 0)
        return -1;

    uint8_t *page = immurok_keystore_work_buf;
    memset(page, 0xFF, SSH_EXT_PAGE_SIZE);
    uint32_t magic = SSH_EXT_MAGIC;
    memcpy(page, &magic, sizeof(magic));
    page[SSH_EXT_ALG_OFFSET] = algorithm;
    page[5] = page[6] = page[7] = 0;
    memcpy(&page[SSH_EXT_DATA_OFFSET], record, SSH_EXT_RECORD_SIZE);
    uint32_t checksum = calc_checksum(page, SSH_EXT_CHECKSUM_OFFSET);
    memcpy(&page[SSH_EXT_CHECKSUM_OFFSET], &checksum, sizeof(checksum));

    uint32_t addr = SSH_EXT_BASE_ADDR + (uint32_t)ext_idx * SSH_EXT_PAGE_SIZE;
    uint32_t saved = __risc_v_disable_irq();
    uint8_t erase_ret = EEPROM_ERASE(addr, SSH_EXT_PAGE_SIZE);
    uint8_t write_ret = (erase_ret == 0)
        ? EEPROM_WRITE(addr, page, SSH_EXT_PAGE_SIZE) : 1;
    __risc_v_enable_irq(saved);
    return (erase_ret == 0 && write_ret == 0) ? 0 : -1;
}

static int ssh_ext_page_erase(uint8_t ext_idx)
{
    if (ext_idx >= KEYSTORE_SSH_EXT_MAX)
        return -1;
    uint32_t addr = SSH_EXT_BASE_ADDR + (uint32_t)ext_idx * SSH_EXT_PAGE_SIZE;
    uint32_t saved = __risc_v_disable_irq();
    uint8_t ret = EEPROM_ERASE(addr, SSH_EXT_PAGE_SIZE);
    __risc_v_enable_irq(saved);
    return ret == 0 ? 0 : -1;
}

// Get section parameters by category
static int get_section_params(uint8_t cat,
                              uint32_t *header_addr, uint32_t *entries_addr,
                              uint16_t *entry_size, uint16_t *max_entries,
                              uint32_t *magic)
{
    switch (cat) {
    case KEYSTORE_CAT_SSH:
        *header_addr = SSH_HEADER_ADDR;
        *entries_addr = SSH_ENTRIES_ADDR;
        *entry_size = KEYSTORE_SSH_ENTRY_SIZE;
        *max_entries = KEYSTORE_SSH_MAX;
        *magic = KEYSTORE_MAGIC_SSH;
        return 0;
    case KEYSTORE_CAT_OTP:
        *header_addr = OTP_HEADER_ADDR;
        *entries_addr = OTP_ENTRIES_ADDR;
        *entry_size = KEYSTORE_OTP_ENTRY_SIZE;
        *max_entries = KEYSTORE_OTP_MAX;
        *magic = KEYSTORE_MAGIC_OTP;
        return 0;
    case KEYSTORE_CAT_API:
        *header_addr = API_HEADER_ADDR;
        *entries_addr = API_ENTRIES_ADDR;
        *entry_size = KEYSTORE_API_ENTRY_SIZE;
        *max_entries = KEYSTORE_API_MAX;
        *magic = KEYSTORE_MAGIC_API;
        return 0;
    default:
        return -1;
    }
}

// Compute checksum over all entries in a section
static uint32_t compute_entries_checksum(uint32_t entries_addr, uint16_t count,
                                         uint16_t entry_size)
{
    uint32_t sum = 0;
    uint32_t total_bytes = (uint32_t)count * entry_size;
    uint32_t offset = 0;

    while (offset < total_bytes) {
        uint16_t chunk = (total_bytes - offset > sizeof(immurok_keystore_work_buf))
                         ? sizeof(immurok_keystore_work_buf) : (uint16_t)(total_bytes - offset);
        // IRQ-disable around EEPROM_READ — same defense-in-depth as
        // save_security_data. Inline reads under the wrong execution context
        // can fault into the IAP bootloader on this chip.
        {
            uint32_t saved = __risc_v_disable_irq();
            EEPROM_READ(entries_addr + offset, immurok_keystore_work_buf, chunk);
            __risc_v_enable_irq(saved);
        }
        for (uint16_t i = 0; i < chunk; i++) {
            sum += immurok_keystore_work_buf[i];
            sum = (sum << 1) | (sum >> 31);
        }
        offset += chunk;
    }
    return sum;
}

// Read a header from DataFlash and validate
static int load_header(uint8_t cat)
{
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    keystore_header_t hdr __attribute__((aligned(4)));
    EEPROM_READ(h_addr, &hdr, sizeof(hdr));

    if (hdr.magic != magic || hdr.count > max_e) {
        // Uninitialized or corrupt - treat as empty
        s_headers[cat].magic = magic;
        s_headers[cat].count = 0;
        s_headers[cat].reserved = 0;
        s_headers[cat].checksum = 0;
        return 0;
    }

    // Verify checksum if entries exist
    if (hdr.count > 0) {
        uint32_t cs = compute_entries_checksum(e_addr, hdr.count, e_size);
        if (cs != hdr.checksum) {
            PRINT("Keystore[%d]: checksum mismatch\n", cat);
            s_headers[cat].magic = magic;
            s_headers[cat].count = 0;
            s_headers[cat].reserved = 0;
            s_headers[cat].checksum = 0;
            return 0;
        }
    }

    s_headers[cat] = hdr;
    return 0;
}

// Write header to DataFlash using read-modify-write on its block
static int save_header(uint8_t cat)
{
    immurok_scratch_assert_free("keystore save_header");
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    // Determine which block the header lives in
    uint32_t block_base = h_addr & ~0xFFF;

    // 从读出整块到写回，全程关中断：这期间 work_buf 里是待写回的那一块，中断现场
    // （LLE 一进来就压 128 字节）若落进 work_buf 顶部，会被原样写回 Flash。Flash 例程
    // 自己本来就各自关着中断跑，这里只是把它们之间微秒级的空档也盖住。
    uint32_t saved = __risc_v_disable_irq();
    EEPROM_READ(block_base, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);

    // Patch header in buffer
    uint16_t offset_in_block = h_addr - block_base;
    memcpy(&immurok_keystore_work_buf[offset_in_block], &s_headers[cat], sizeof(keystore_header_t));

    // Erase and rewrite block
    WWDG_SetCounter(0);
    EEPROM_ERASE(block_base, EEPROM_BLOCK_SIZE);
    WWDG_SetCounter(0);
    EEPROM_WRITE(block_base, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
    __risc_v_enable_irq(saved);

    return 0;
}

// Write an entry to DataFlash using read-modify-write on its block(s).
// Handles entries that span a 4KB block boundary (e.g. OTP idx>=44, API idx>=25).
// Also updates header count and checksum if needed.
static int write_entry(uint8_t cat, uint16_t idx, const uint8_t *entry_data)
{
    immurok_scratch_assert_free("keystore write_entry");
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    uint32_t entry_addr = e_addr + (uint32_t)idx * e_size;
    uint32_t entry_block = entry_addr & ~0xFFF;
    uint32_t header_block = h_addr & ~0xFFF;
    uint16_t off_in_block = entry_addr - entry_block;
    uint16_t first_chunk = EEPROM_BLOCK_SIZE - off_in_block;  // bytes until block end
    uint8_t  crosses_block = (first_chunk < e_size) ? 1 : 0;

    // --- First block (always needed) ---
    // 读改写全程关中断，理由同 save_header。
    uint32_t saved = __risc_v_disable_irq();
    EEPROM_READ(entry_block, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
    uint16_t copy1 = crosses_block ? first_chunk : e_size;
    memcpy(&immurok_keystore_work_buf[off_in_block], entry_data, copy1);

    // If header is in the same block, patch it too
    if (entry_block == header_block) {
        uint16_t h_off = h_addr - header_block;
        memcpy(&immurok_keystore_work_buf[h_off], &s_headers[cat], sizeof(keystore_header_t));
    }

    WWDG_SetCounter(0);
    EEPROM_ERASE(entry_block, EEPROM_BLOCK_SIZE);
    WWDG_SetCounter(0);
    EEPROM_WRITE(entry_block, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
    __risc_v_enable_irq(saved);

    // --- Second block (only if entry crosses boundary) ---
    if (crosses_block) {
        uint32_t next_block = entry_block + EEPROM_BLOCK_SIZE;
        uint16_t copy2 = e_size - first_chunk;
        saved = __risc_v_disable_irq();
        EEPROM_READ(next_block, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
        memcpy(&immurok_keystore_work_buf[0], entry_data + first_chunk, copy2);
        WWDG_SetCounter(0);
        EEPROM_ERASE(next_block, EEPROM_BLOCK_SIZE);
        WWDG_SetCounter(0);
        EEPROM_WRITE(next_block, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
        __risc_v_enable_irq(saved);
    }

    // header 在另一块时不在这里存：两个调用者（commit / delete）随后都会重算校验和
    // 再调 save_header。原来这里嵌套调的那一次不但多擦一遍，还把调用栈又加深 48 字节，
    // 正是它让 Flash 例程的栈帧落进 work_buf 末尾、写坏块尾 12 字节（2026-11-26 审计）。
    return 0;
}

// ============================================================================
// Public API
// ============================================================================

void immurok_keystore_init(void)
{
    if (s_initialized)
        return;

    PRINT("Keystore init...\n");

    uECC_set_rng(immurok_rng_fill);
    uECC_set_watchdog_cb(immurok_wdt_kick);
    immurok_entropy_reseed();   // 开机播种；每次生成密钥前还会再采一轮

    for (uint8_t i = 0; i < KEYSTORE_CAT_COUNT; i++) {
        load_header(i);
        PRINT("  [%d] count=%d\n", i, s_headers[i].count);
    }
    ssh_ext_scan();

    s_stage_cat = 0xFF;
    s_stage_idx = 0xFF;
    s_stage_is_ext = 0;
    s_result_len = 0;
    s_initialized = 1;
}

int immurok_keystore_count(uint8_t cat)
{
    if (cat >= KEYSTORE_CAT_COUNT)
        return -1;
    if (cat == KEYSTORE_CAT_SSH) {
        if (s_ssh_ext_corrupt)
            return -1;
        return s_headers[cat].count + s_ssh_ext_count;
    }
    return s_headers[cat].count;
}

uint32_t immurok_keystore_checksum(uint8_t cat)
{
    if (cat >= KEYSTORE_CAT_COUNT)
        return 0;
    if (cat == KEYSTORE_CAT_SSH) {
        if (s_ssh_ext_corrupt)
            return 0;
        return ssh_combined_checksum();
    }
    return s_headers[cat].checksum;
}

int immurok_keystore_read(uint8_t cat, uint8_t idx, uint8_t offset,
                          uint8_t *buf, uint8_t len)
{
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    if (cat == KEYSTORE_CAT_SSH && idx >= s_headers[cat].count) {
        if (s_ssh_ext_corrupt || idx >= s_headers[cat].count + s_ssh_ext_count)
            return -1;
        uint8_t algorithm;
        uint8_t ext_idx = idx - s_headers[cat].count;
        if (ssh_ext_page_load(ext_idx, &algorithm) != 0 ||
            (uint16_t)offset + len > ssh_ext_record_data_len(algorithm))
            return -1;
        memcpy(buf, &immurok_keystore_work_buf[SSH_EXT_DATA_OFFSET + offset], len);
        return 0;
    }

    if (idx >= s_headers[cat].count || (uint16_t)offset + len > e_size)
        return -1;

    uint32_t addr = e_addr + (uint32_t)idx * e_size + offset;
    EEPROM_READ(addr, buf, len);
    return 0;
}

int immurok_keystore_ssh_algorithm(uint8_t idx)
{
    if (s_ssh_ext_corrupt)
        return -1;
    if (idx < s_headers[KEYSTORE_CAT_SSH].count)
        return KEYSTORE_SSH_ALG_P256;
    if (idx >= s_headers[KEYSTORE_CAT_SSH].count + s_ssh_ext_count)
        return -1;

    uint8_t algorithm;
    if (ssh_ext_page_load(idx - s_headers[KEYSTORE_CAT_SSH].count,
                          &algorithm) != 0)
        return -1;
    return algorithm;
}

int immurok_keystore_stage(uint8_t cat, uint8_t idx, uint8_t offset,
                           const uint8_t *data, uint8_t len)
{
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    if (cat == KEYSTORE_CAT_SSH &&
        ((idx == 0xFF && s_headers[cat].count >= KEYSTORE_SSH_MAX) ||
         (idx != 0xFF && idx >= s_headers[cat].count)))
        return -1;

    if ((uint16_t)offset + len > e_size)
        return -1;

    // Start new staging if category/index changed.
    // For updates to an existing entry (idx != 0xFF and idx < count): preload
    // current entry from flash so partial writes preserve fields the App
    // can't see (OTP secret[32], SSH privkey[32]). Otherwise the buffer is
    // zeroed and a partial KEY_WRITE chain (e.g. App rewrites only name +
    // service for OTP rename) silently nukes the hidden secret on commit.
    if (s_stage_is_ext || s_stage_cat != cat || s_stage_idx != idx) {
        if (idx != 0xFF && idx < s_headers[cat].count) {
            // IRQ-disable around EEPROM_READ — same defense-in-depth as
            // save_security_data / write_entry / save_header / etc. Without
            // it this read can fault into the IAP bootloader on certain
            // execution contexts → silent reboot → FP module left in unknown
            // power state → user sees "FP stuck during enroll/identify".
            // (1.2.8 introduced this read for partial-write rename safety
            // but didn't add the wrapper. 1.2.10 closes the loop.)
            uint32_t saved = __risc_v_disable_irq();
            EEPROM_READ(e_addr + (uint32_t)idx * e_size, s_stage_buf, e_size);
            __risc_v_enable_irq(saved);
            // Zero any tail beyond e_size (s_stage_buf is sized for max entry)
            if (e_size < sizeof(s_stage_buf)) {
                memset(&s_stage_buf[e_size], 0, sizeof(s_stage_buf) - e_size);
            }
        } else {
            memset(s_stage_buf, 0, sizeof(s_stage_buf));
        }
        s_stage_cat = cat;
        s_stage_idx = idx;
        s_stage_is_ext = 0;
        s_stage_algorithm = KEYSTORE_SSH_ALG_P256;
    }

    memcpy(&s_stage_buf[offset], data, len);
    return 0;
}

int immurok_keystore_stage_ext(uint8_t idx, uint8_t algorithm, uint8_t offset,
                               const uint8_t *data, uint8_t len)
{
    int data_len = ssh_ext_record_data_len(algorithm);
    uint8_t ext_idx;

    if (s_ssh_ext_corrupt || data_len < 0 ||
        (uint16_t)offset + len > (uint16_t)data_len)
        return -1;

    if (idx == 0xFF) {
        if (s_headers[KEYSTORE_CAT_SSH].count + s_ssh_ext_count >=
                KEYSTORE_SSH_TOTAL_MAX)
            return -1;
        ext_idx = s_ssh_ext_count;
    } else {
        if (idx < s_headers[KEYSTORE_CAT_SSH].count ||
            idx >= s_headers[KEYSTORE_CAT_SSH].count + s_ssh_ext_count)
            return -1;
        ext_idx = idx - s_headers[KEYSTORE_CAT_SSH].count;
    }

    if (!s_stage_is_ext || s_stage_cat != KEYSTORE_CAT_SSH ||
        s_stage_idx != idx || s_stage_algorithm != algorithm) {
        if (idx != 0xFF) {
            uint8_t stored_algorithm;
            if (ssh_ext_page_load(ext_idx, &stored_algorithm) != 0 ||
                stored_algorithm != algorithm)
                return -1;
            memcpy(s_stage_buf,
                   &immurok_keystore_work_buf[SSH_EXT_DATA_OFFSET],
                   SSH_EXT_RECORD_SIZE);
        } else {
            memset(s_stage_buf, 0, sizeof(s_stage_buf));
        }
        s_stage_cat = KEYSTORE_CAT_SSH;
        s_stage_idx = idx;
        s_stage_is_ext = 1;
        s_stage_algorithm = algorithm;
    }

    memcpy(&s_stage_buf[offset], data, len);
    return 0;
}

int immurok_keystore_commit(uint8_t cat, uint8_t idx)
{
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    // 嵌套派发时栈太深，整块读改写会把栈帧写回 Flash（见 immurok_scratch.h）。
    // 调用方应当先把自己重新排期；走到这里就拒绝，不改任何状态。
    if (immurok_tmos_nested_at(NEST_SITE_KS))
        return -1;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    if (s_stage_is_ext) {
        if (cat != KEYSTORE_CAT_SSH || s_stage_cat != cat ||
            s_stage_idx != idx || s_stage_algorithm == KEYSTORE_SSH_ALG_P256 ||
            s_ssh_ext_corrupt)
            return -1;

        uint8_t ext_idx;
        if (idx == 0xFF) {
            if (s_headers[cat].count + s_ssh_ext_count >= KEYSTORE_SSH_TOTAL_MAX)
                return -1;
            ext_idx = s_ssh_ext_count;
        } else {
            if (idx < s_headers[cat].count ||
                idx >= s_headers[cat].count + s_ssh_ext_count)
                return -1;
            ext_idx = idx - s_headers[cat].count;
        }

        int valid = (s_stage_algorithm == KEYSTORE_SSH_ALG_P384)
            ? immurok_ssh_p384_validate(&s_stage_buf[112], &s_stage_buf[16])
            : immurok_ssh_ed25519_validate(&s_stage_buf[48], &s_stage_buf[16]);
        if (valid != 0 ||
            ssh_ext_page_write(ext_idx, s_stage_algorithm, s_stage_buf) != 0)
            return -1;

        if (idx == 0xFF)
            s_ssh_ext_count++;
        s_stage_cat = 0xFF;
        s_stage_idx = 0xFF;
        s_stage_is_ext = 0;
        return 0;
    }

    // Verify staging matches
    if (s_stage_cat != cat || s_stage_idx != idx) {
        PRINT("Keystore commit: stage mismatch cat=%d/%d idx=%d/%d\n",
              cat, s_stage_cat, idx, s_stage_idx);
        return -1;
    }

    uint16_t target_idx;

    if (idx == 0xFF) {
        // Append new entry
        if (s_headers[cat].count >= max_e) {
            PRINT("Keystore[%d]: full (%d/%d)\n", cat, s_headers[cat].count, max_e);
            return -1;
        }
        target_idx = s_headers[cat].count;
        s_headers[cat].count++;
    } else {
        // Update existing entry
        if (idx >= s_headers[cat].count) {
            PRINT("Keystore[%d]: idx %d out of range (count=%d)\n",
                  cat, idx, s_headers[cat].count);
            return -1;
        }
        target_idx = idx;
    }

    // Recompute checksum: we need to account for the new/updated entry
    // Write entry first, then recompute full checksum
    int ret = write_entry(cat, target_idx, s_stage_buf);
    if (ret != 0) {
        PRINT("Keystore[%d]: write_entry failed\n", cat);
        return -1;
    }

    // Recompute checksum over all entries
    s_headers[cat].checksum = compute_entries_checksum(
        e_addr, s_headers[cat].count, e_size);

    // Save updated header
    save_header(cat);

    PRINT("Keystore[%d]: committed idx=%d, count=%d\n",
          cat, target_idx, s_headers[cat].count);

    // Clear staging
    s_stage_cat = 0xFF;
    s_stage_idx = 0xFF;
    s_stage_is_ext = 0;

    return 0;
}

int immurok_keystore_delete(uint8_t cat, uint8_t idx)
{
    uint32_t h_addr, e_addr;
    uint16_t e_size, max_e;
    uint32_t magic;

    if (immurok_tmos_nested_at(NEST_SITE_KS))   // 同 commit
        return -1;

    if (get_section_params(cat, &h_addr, &e_addr, &e_size, &max_e, &magic) != 0)
        return -1;

    if (cat == KEYSTORE_CAT_SSH &&
        idx >= s_headers[cat].count) {
        if (s_ssh_ext_corrupt ||
            idx >= s_headers[cat].count + s_ssh_ext_count)
            return -1;

        uint8_t ext_idx = idx - s_headers[cat].count;
        uint8_t last_idx = s_ssh_ext_count - 1;
        if (ext_idx != last_idx) {
            uint8_t algorithm;
            if (ssh_ext_page_load(last_idx, &algorithm) != 0) {
                s_ssh_ext_corrupt = 1;
                return -1;
            }
            memcpy(s_stage_buf,
                   &immurok_keystore_work_buf[SSH_EXT_DATA_OFFSET],
                   SSH_EXT_RECORD_SIZE);
            if (ssh_ext_page_write(ext_idx, algorithm, s_stage_buf) != 0) {
                crypto_wipe(s_stage_buf, sizeof(s_stage_buf));
                return -1;
            }
        }

        if (ssh_ext_page_erase(last_idx) != 0) {
            s_ssh_ext_corrupt = 1;
            crypto_wipe(s_stage_buf, sizeof(s_stage_buf));
            return -1;
        }

        s_ssh_ext_count--;
        s_stage_cat = 0xFF;
        s_stage_idx = 0xFF;
        s_stage_is_ext = 0;
        crypto_wipe(s_stage_buf, sizeof(s_stage_buf));
        return 0;
    }

    if (idx >= s_headers[cat].count)
        return -1;

    uint16_t last_idx = s_headers[cat].count - 1;

    if (idx != last_idx) {
        // Swap-delete: read last entry, write it to deleted position.
        //
        // NOTE: do NOT use a local `uint8_t tmp[160]` here. CH592F has only
        // 512B of CPU stack; this function runs from inside the BLE FP-match
        // priority chain with a deep call stack already. A 160B local plus
        // the rest of the frame can overflow into the .stack_guard region
        // (where immurok_keystore_work_buf lives), and the next EEPROM_READ
        // populating work_buf then writes through stack/return addresses
        // → wild jump → IAP fault → BLE disconnect → user sees red LED then
        // a reset boot. Borrow s_stage_buf (160B, .bss) instead.
        uint32_t last_addr = e_addr + (uint32_t)last_idx * e_size;
        {
            uint32_t saved = __risc_v_disable_irq();
            EEPROM_READ(last_addr, s_stage_buf, e_size);
            __risc_v_enable_irq(saved);
        }

        // Write last entry to deleted position
        s_headers[cat].count--;
        s_headers[cat].checksum = 0;  // Will recompute
        write_entry(cat, idx, s_stage_buf);
        // Trampling s_stage_buf invalidates any in-flight KEY_WRITE staging.
        s_stage_cat = 0xFF;
        s_stage_idx = 0xFF;
    } else {
        // Deleting last entry - just decrement count
        s_headers[cat].count--;
    }

    // Recompute checksum
    if (s_headers[cat].count > 0) {
        s_headers[cat].checksum = compute_entries_checksum(
            e_addr, s_headers[cat].count, e_size);
    } else {
        s_headers[cat].checksum = 0;
    }

    save_header(cat);

    PRINT("Keystore[%d]: deleted idx=%d, count=%d\n",
          cat, idx, s_headers[cat].count);

    return 0;
}

int immurok_keystore_sign(uint8_t idx, const uint8_t *hash32, uint8_t *sig64)
{
    if (idx >= s_headers[KEYSTORE_CAT_SSH].count)
        return -1;

    // Read private key from offset 80 (v2 entry: 16B name + 64B pubkey + 32B key)
    if (immurok_keystore_read(KEYSTORE_CAT_SSH, idx, 80, s_ecc_privkey, 32) != 0)
        return -1;

    // uECC with NATIVE_LITTLE_ENDIAN=1 expects hash in LE byte order,
    // but App sends standard BE SHA-256 hash — reverse it
    static uint8_t hash_le[32];
    for (int i = 0; i < 32; i++)
        hash_le[i] = hash32[31 - i];

    uECC_Curve curve = uECC_secp256r1();
    PRINT("ECDSA sign...\n");
    // 每次签名前重设喂狗回调 —— OTA verify(hidkbd.c)会把它清成 NULL,而 keystore_init
    // 只在开机设一次。不重设的话 OTA 之后签名里的模逆等步骤不喂狗。
    uECC_set_watchdog_cb(immurok_wdt_kick);
    immurok_entropy_reseed();   // k 取自 DRBG，签名前再采一轮硬件熵（审计 H4）
    WWDG_SetCounter(0);
    // 里面的标量乘从 RAM 执行（immurok_ecc_fast.c），整次签名约 0.5s。
    int ret = uECC_sign(s_ecc_privkey, hash_le, 32, sig64, curve);
    WWDG_SetCounter(0);
    if (immurok_ecc_fast_take_fault()) ret = 0;   // 栈写穿过保护带：结果不可信
    if (!ret) {
        // 失败时不留任何东西给 KEY_RESULT 读：sig64 通常就是结果缓冲本身，
        // 里面可能是一份被判为不可信的签名，长度字段也可能还是上一次成功时的 64。
        memset(sig64, 0, 64);
        s_result_len = 0;
    }
    PRINT("ECDSA sign done: %d\n", ret);

    memset(s_ecc_privkey, 0, 32);
    return ret ? 0 : -1;
}

int immurok_keystore_getpub(uint8_t idx, uint8_t *pub64)
{
    if (idx >= s_headers[KEYSTORE_CAT_SSH].count)
        return -1;

    // Public key stored at offset 16 in v2 entry (16B name + 64B pubkey + 32B key)
    // Direct flash read — no ECC computation needed
    return immurok_keystore_read(KEYSTORE_CAT_SSH, idx, 16, pub64, 64);
}

int immurok_keystore_generate_stage(const uint8_t *name16, uint8_t *pub64)
{
    if (s_ssh_ext_corrupt ||
        s_headers[KEYSTORE_CAT_SSH].count >= KEYSTORE_SSH_MAX)
        return -1;

    uECC_Curve curve = uECC_secp256r1();

    // Entry layout: name[16] + pubkey[64] + privkey[32] = 112B
    memset(s_ecc_entry, 0, 112);
    memcpy(s_ecc_entry, name16, 16);
    PRINT("uECC_make_key...\n");
    immurok_entropy_reseed();   // 新私钥前重新采一轮硬件熵（审计 H4）
    WWDG_SetCounter(0);
    // pub64 gets public key (also copied to entry), privkey goes to entry+80
    int mk_ok = uECC_make_key(pub64, &s_ecc_entry[80], curve);
    // 故障标记读即清，必须无条件读：写成 `!make_key || take_fault()` 会在 make_key 失败时
    // 短路，标记留到下一次无关的运算才被读到。
    if (immurok_ecc_fast_take_fault()) mk_ok = 0;
    if (!mk_ok) {
        PRINT("uECC_make_key failed\n");
        memset(s_ecc_entry, 0, 112);
        return -1;
    }
    WWDG_SetCounter(0);
    PRINT("uECC_make_key done\n");

    // Store public key in entry at offset 16
    memcpy(&s_ecc_entry[16], pub64, 64);

    // Stage but do NOT commit — caller commits in a fresh TMOS context
    // (same hazard as save_security_data: inline EEPROM_ERASE/WRITE right
    // after ECC compute can fault into the IAP bootloader → silent reboot
    // and BLE supervision timeout).
    uint8_t new_idx = s_headers[KEYSTORE_CAT_SSH].count;
    if (immurok_keystore_stage(KEYSTORE_CAT_SSH, 0xFF, 0, s_ecc_entry, 112) != 0) {
        memset(s_ecc_entry, 0, 112);
        return -1;
    }
    memset(s_ecc_entry, 0, 112);
    return new_idx;
}

int immurok_keystore_generate_ext_stage(uint8_t algorithm,
                                         const uint8_t *name16,
                                         uint8_t *public_key,
                                         uint8_t *public_key_len)
{
    uint8_t key_len;
    int new_idx;

    if (!name16 || !public_key || !public_key_len || s_ssh_ext_corrupt ||
        s_headers[KEYSTORE_CAT_SSH].count + s_ssh_ext_count >=
            KEYSTORE_SSH_TOTAL_MAX)
        return -1;

    memset(s_stage_buf, 0, sizeof(s_stage_buf));
    memcpy(s_stage_buf, name16, 16);
    if (algorithm == KEYSTORE_SSH_ALG_P384) {
        key_len = 96;
        if (immurok_ssh_p384_generate(&s_stage_buf[112], &s_stage_buf[16]) != 0)
            goto fail;
    } else if (algorithm == KEYSTORE_SSH_ALG_ED25519) {
        key_len = 32;
        if (immurok_ssh_ed25519_generate(&s_stage_buf[48],
                                          &s_stage_buf[16]) != 0)
            goto fail;
    } else {
        goto fail;
    }

    new_idx = s_headers[KEYSTORE_CAT_SSH].count + s_ssh_ext_count;
    if (algorithm == KEYSTORE_SSH_ALG_P384)
        memcpy(public_key, &s_stage_buf[16], 96);
    else
        memcpy(public_key, &s_stage_buf[16], 32);
    *public_key_len = key_len;

    s_stage_cat = KEYSTORE_CAT_SSH;
    s_stage_idx = 0xFF;
    s_stage_is_ext = 1;
    s_stage_algorithm = algorithm;
    return new_idx;

fail:
    crypto_wipe(s_stage_buf, sizeof(s_stage_buf));
    s_stage_cat = 0xFF;
    s_stage_idx = 0xFF;
    s_stage_is_ext = 0;
    return -1;
}

int immurok_keystore_generate(const uint8_t *name16, uint8_t *pub64)
{
    int new_idx = immurok_keystore_generate_stage(name16, pub64);
    if (new_idx < 0) return -1;
    if (immurok_keystore_commit(KEYSTORE_CAT_SSH, 0xFF) != 0) return -1;
    return new_idx;
}

uint8_t *immurok_keystore_result_buf(void)
{
    return s_result_buf;
}

uint8_t immurok_keystore_result_len(void)
{
    return s_result_len;
}

void immurok_keystore_set_result(const uint8_t *data, uint8_t len)
{
    if (len > sizeof(s_result_buf)) len = sizeof(s_result_buf);
    if (data && data != s_result_buf)
        memcpy(s_result_buf, data, len);
    s_result_len = len;
}

// ============================================================================
// HMAC-SHA1 + TOTP
// ============================================================================

int immurok_keystore_totp(uint8_t idx, uint32_t unix_time, uint8_t *out6)
{
    /* M12（2026-09-20）：secret 与全部 HMAC/SHA-1 工作缓冲放 work_buf 的 OTP
     * 分区，不在栈上 —— 原来这条链吃 1024B 栈、溢出主栈砸进 work_buf。
     * secret 读进分区末 32B；totp_compute 用分区头的 otp_work_t。两者不重叠。
     * mark_busy 让 DEBUG 下 keystore 块操作若与此交错能被 assert_free 抓到
     * （实际不会：命令串行、TOTP 不 yield，见 spec 前提）。 */
    uint8_t *secret = SCRATCH_AT(SCRATCH_OTP_OFF + SCRATCH_OTP_LEN - 32);
    if (immurok_keystore_read(KEYSTORE_CAT_OTP, idx, 60, secret, 32) != 0)
        return -1;

    immurok_scratch_mark_busy(1);
    int rc = totp_compute(secret, 32, unix_time, out6);
    memset(secret, 0, 32);
    immurok_scratch_mark_busy(0);
    return rc;
}

void immurok_keystore_reset(void)
{
    PRINT("Keystore: reset all\n");

    // Erase blocks 1-5 (block 0 handled by security module)
    for (uint32_t addr = 0x1000; addr < 0x6000; addr += EEPROM_BLOCK_SIZE) {
        WWDG_SetCounter(0);
        EEPROM_ERASE(addr, EEPROM_BLOCK_SIZE);
    }

    for (uint8_t i = 0; i < KEYSTORE_SSH_EXT_MAX; i++) {
        WWDG_SetCounter(0);
        EEPROM_ERASE(SSH_EXT_BASE_ADDR + (uint32_t)i * SSH_EXT_PAGE_SIZE,
                     SSH_EXT_PAGE_SIZE);
    }

    // Clear SSH header in block 0 (read-modify-write to preserve security data)
    // 读改写全程关中断，理由同 save_header。
    uint32_t saved = __risc_v_disable_irq();
    EEPROM_READ(0x0000, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
    memset(&immurok_keystore_work_buf[SSH_HEADER_ADDR], 0xFF,
           EEPROM_BLOCK_SIZE - SSH_HEADER_ADDR);
    WWDG_SetCounter(0);
    EEPROM_ERASE(0x0000, EEPROM_BLOCK_SIZE);
    WWDG_SetCounter(0);
    EEPROM_WRITE(0x0000, immurok_keystore_work_buf, EEPROM_BLOCK_SIZE);
    __risc_v_enable_irq(saved);

    // Reset cached headers
    for (uint8_t i = 0; i < KEYSTORE_CAT_COUNT; i++) {
        uint32_t h_addr, e_addr;
        uint16_t e_size, max_e;
        uint32_t magic;
        get_section_params(i, &h_addr, &e_addr, &e_size, &max_e, &magic);
        s_headers[i].magic = magic;
        s_headers[i].count = 0;
        s_headers[i].reserved = 0;
        s_headers[i].checksum = 0;
    }

    s_stage_cat = 0xFF;
    s_stage_idx = 0xFF;
    s_stage_is_ext = 0;
    s_ssh_ext_count = 0;
    s_ssh_ext_corrupt = 0;
    crypto_wipe(s_stage_buf, sizeof(s_stage_buf));
}
