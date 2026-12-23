#include "dual_config.h"
#include <string.h>

#ifdef IMMUROK_HOST_TEST
#include "fake_eeprom.h"
#else
#include "CH59x_common.h"
#include "CONFIG.h"
#endif

// Separate from legacy metadata (0x6300), QC, OTA and tamper pages.
#define DUAL_CONFIG_A 0x6400u
#define DUAL_CONFIG_B 0x6500u
#define DUAL_CONFIG_MAGIC 0x314d4649u

typedef struct {
    uint32_t magic;
    uint32_t sequence;
    uint8_t routes[DUAL_FINGER_COUNT];
    uint8_t names[DUAL_FINGER_COUNT][DUAL_NAME_MAX];
    uint8_t dormant;
    uint8_t pair_window;
    uint8_t revoked;
    uint32_t checksum;
} dual_record_t;

_Static_assert(sizeof(dual_record_t) <= 256, "dual configuration must fit in one page");
#if defined(IMMUROK_DUAL_HOST_OTA) && !defined(IMMUROK_HOST_TEST)
#include "ota.h"
// Settings are used in normal mode, and the large packet is used only in
// single-link recovery. The boot path finishes loading settings before OTA.
static union {
    dual_record_t settings;
    OTA_IAP_CMD_t packet;
} operation_buffer;
#define record operation_buffer.settings
OTA_IAP_CMD_t *dual_config_ota_packet(void) { return &operation_buffer.packet; }
#else
static dual_record_t record;
#endif
static uint16_t current_page;

static uint32_t checksum(void)
{
    uint32_t result = 2166136261u;
    const uint8_t *data = (const uint8_t *)&record;
    for (unsigned i = 0; i < sizeof(record) - sizeof(record.checksum); ++i)
        result = (result ^ data[i]) * 16777619u;
    return result;
}

static bool load_page(uint16_t page)
{
    uint32_t irq = __risc_v_disable_irq();
    uint8_t status = EEPROM_READ(page, &record, sizeof(record));
    __risc_v_enable_irq(irq);
    return status == 0 && record.magic == DUAL_CONFIG_MAGIC &&
           record.pair_window <= 2 && record.dormant <= 3 && record.revoked <= 3 &&
           record.checksum == checksum();
}

static void init_blank(void)
{
    memset(&record, 0, sizeof(record));
    record.magic = DUAL_CONFIG_MAGIC;
}

void dual_config_load(void)
{
    bool first_valid = load_page(DUAL_CONFIG_A);
    uint32_t first_seq = record.sequence;
    bool second_valid = load_page(DUAL_CONFIG_B);
    if (second_valid && (!first_valid || (int32_t)(record.sequence - first_seq) > 0)) {
        current_page = DUAL_CONFIG_B;
    } else if (first_valid && load_page(DUAL_CONFIG_A)) {
        current_page = DUAL_CONFIG_A;
    } else {
        current_page = 0;
        init_blank();
    }
}

static bool store(void)
{
    uint16_t page = current_page == DUAL_CONFIG_A ? DUAL_CONFIG_B : DUAL_CONFIG_A;
    record.sequence++;
    record.checksum = checksum();
    WWDG_SetCounter(0);
    uint32_t irq = __risc_v_disable_irq();
    bool ok = EEPROM_ERASE(page, EEPROM_PAGE_SIZE) == 0 &&
              EEPROM_WRITE(page, &record, sizeof(record)) == 0;
    __risc_v_enable_irq(irq);
    uint32_t expected = record.sequence;
    if (ok && load_page(page) && record.sequence == expected) {
        current_page = page;
        return true;
    }
    if (!current_page || !load_page(current_page))
        init_blank();
    return false;
}

void dual_config_reset(void)
{
    EEPROM_ERASE(DUAL_CONFIG_A, EEPROM_PAGE_SIZE);
    EEPROM_ERASE(DUAL_CONFIG_B, EEPROM_PAGE_SIZE);
    current_page = 0;
    init_blank();
}

uint16_t dual_config_revision(void) { return record.sequence; }
uint8_t dual_config_dormant(void) { return record.dormant; }
uint8_t dual_config_revoked(void) { return record.revoked; }

bool dual_config_pair_recorded(uint8_t slot)
{
    uint8_t bit = 1u << (slot - 1);
    if (!(record.revoked & bit))
        return true;
    // The replacement still needs a separate restore operation.
    record.revoked &= ~bit;
    return store();
}
uint8_t dual_config_target(uint8_t finger) { return finger < DUAL_FINGER_COUNT ? record.routes[finger] : 0; }

uint8_t dual_config_name(uint8_t finger, uint8_t *out)
{
    if (finger >= DUAL_FINGER_COUNT)
        return 0;
    uint8_t len = 0;
    while (len < DUAL_NAME_MAX && record.names[finger][len])
        len++;
    memcpy(out, record.names[finger], len);
    return len;
}

static bool valid_name(const uint8_t *text, uint8_t len)
{
    if (len > DUAL_NAME_MAX)
        return false;
    for (unsigned i = 0; i < len;) {
        uint8_t first = text[i++];
        if (first < 0x20 || first == 0x7f)
            return false;
        if (first < 0x80)
            continue;
        if (first < 0xc2 || first > 0xf4)
            return false;
        unsigned extra = first < 0xe0 ? 1 : (first < 0xf0 ? 2 : 3);
        if (i + extra > len)
            return false;
        uint8_t next = text[i];
        if (first == 0xc2 && next >= 0x80 && next <= 0x9f)
            return false;
        if ((first == 0xe0 && next < 0xa0) || (first == 0xed && next >= 0xa0) ||
            (first == 0xf0 && next < 0x90) || (first == 0xf4 && next >= 0x90))
            return false;
        while (extra--)
            if ((text[i++] & 0xc0) != 0x80)
                return false;
    }
    return true;
}

uint8_t dual_config_validate(uint16_t rev, uint8_t op, uint8_t index,
                             const uint8_t *data, uint8_t len, uint8_t hosts, uint8_t fingers)
{
    if (rev != dual_config_revision())
        return DUAL_CONFIG_STALE;
    if (op == DUAL_DELETE_FINGER) {
        uint8_t bit = index < DUAL_FINGER_COUNT ? 1u << index : 0;
        return !len && bit && (fingers & bit) && (fingers & 0x1f & ~bit)
            ? DUAL_CONFIG_OK : DUAL_CONFIG_INVALID;
    }
    if (op == DUAL_SET_ROUTE || op == DUAL_SET_NAME) {
        if (index >= DUAL_FINGER_COUNT || !(fingers & (1u << index)))
            return DUAL_CONFIG_INVALID;
        bool valid = op == DUAL_SET_ROUTE
            ? len == 1 && (data[0] == 0 || (data[0] <= 2 && (hosts & (1u << (data[0] - 1)))))
            : valid_name(data, len);
        return valid ? DUAL_CONFIG_OK : DUAL_CONFIG_INVALID;
    }
    if (index < 1 || index > 2 || len)
        return DUAL_CONFIG_INVALID;
    uint8_t bit = 1u << (index - 1);
    bool valid = (op == DUAL_RESTORE && (hosts & bit) && (record.dormant & bit) && !(record.revoked & bit)) ||
                 (op == DUAL_ADD && hosts && !(hosts & bit)) ||
                 (op == DUAL_UNLINK && hosts == 3);
    return valid ? DUAL_CONFIG_OK : DUAL_CONFIG_INVALID;
}

static void clear_finger(uint8_t finger)
{
    record.routes[finger] = 0;
    memset(record.names[finger], 0, DUAL_NAME_MAX);
}

uint8_t dual_config_update(uint8_t op, uint8_t index, const uint8_t *data, uint8_t len, uint8_t fingers)
{
    switch (op) {
    case DUAL_SET_ROUTE:
        record.routes[index] = data[0];
        break;
    case DUAL_SET_NAME:
        memset(record.names[index], 0, DUAL_NAME_MAX);
        memcpy(record.names[index], data, len);
        break;
    case DUAL_RESTORE:
        for (uint8_t finger = 0; finger < DUAL_FINGER_COUNT; ++finger)
            if (!(fingers & (1u << finger)))
                clear_finger(finger);
        record.dormant &= ~(1u << (index - 1));
        break;
    case DUAL_ADD:
        // Older concurrent builds allowed assignments to an empty slot.
        // A new pairing must not activate any of those assignments.
        for (uint8_t finger = 0; finger < DUAL_FINGER_COUNT; ++finger)
            if (record.routes[finger] == index)
                record.dormant |= 1u << (index - 1);
        record.pair_window = index;
        break;
    case DUAL_UNLINK:
        record.dormant |= 1u << (index - 1);
        record.revoked |= 1u << (index - 1);
        break;
    default:
        return DUAL_CONFIG_INVALID;
    }
    return store() ? DUAL_CONFIG_OK : DUAL_CONFIG_FAILED;
}

bool dual_config_forget_finger(uint8_t finger)
{
    if (finger >= DUAL_FINGER_COUNT)
        return false;
    // A slot's identity changed even if its name and destination were empty.
    clear_finger(finger);
    return store();
}

uint8_t dual_config_take_pair_window(void)
{
    uint8_t slot = record.pair_window;
    if (!slot)
        return 0;
    record.pair_window = 0;
    return store() ? slot : 0;
}

bool dual_config_suspend_routes(void)
{
    uint8_t targets = record.dormant;
    for (unsigned i = 0; i < DUAL_FINGER_COUNT; ++i)
        if (record.routes[i] >= 1 && record.routes[i] <= 2)
            targets |= 1u << (record.routes[i] - 1);
    if (targets == record.dormant && !record.pair_window)
        return true;
    record.dormant = targets;
    record.pair_window = 0;
    return store();
}
