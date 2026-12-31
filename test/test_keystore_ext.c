#include "fake_eeprom.h"
#include "test_main.h"
#include "immurok_keystore.h"
#include "immurok_rng.h"
#include "immurok_ssh_crypto.h"
#include "uECC.h"
#include <string.h>

int immurok_rng_fill(uint8_t *dest, unsigned size)
{
    memset(dest, 0xA5, size);
    return 1;
}

void immurok_entropy_reseed(void) {}
void uECC_set_rng(uECC_RNG_Function rng_function) { (void)rng_function; }
void uECC_set_watchdog_cb(void (*cb)(void)) { (void)cb; }
void crypto_wipe(void *secret, size_t size)
{
    volatile uint8_t *p = secret;
    while (size--)
        *p++ = 0;
}

int immurok_ssh_p384_validate(const uint8_t private_key[48],
                              const uint8_t public_key[96])
{
    (void)private_key;
    (void)public_key;
    return 0;
}

int immurok_ssh_ed25519_validate(const uint8_t seed[32],
                                 const uint8_t public_key[32])
{
    (void)seed;
    (void)public_key;
    return 0;
}

static void fill_record(uint8_t *record, uint8_t len, uint8_t marker)
{
    memset(record, marker, len);
    record[0] = 'k';
    record[1] = marker;
}

static void test_legacy_and_extension_storage(void)
{
    uint8_t legacy[KEYSTORE_SSH_ENTRY_SIZE];
    uint8_t extended[160];
    uint8_t readback[160];
    int algorithms[KEYSTORE_SSH_EXT_MAX];
    uint32_t legacy_checksum;

    fake_eeprom_reset();
    immurok_keystore_init();
    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) == 0,
          "empty keystore initializes");

    for (uint8_t i = 0; i < KEYSTORE_SSH_MAX; i++) {
        fill_record(legacy, sizeof(legacy), i + 1);
        CHECK(immurok_keystore_stage(KEYSTORE_CAT_SSH, 0xFF, 0,
                                     legacy, sizeof(legacy)) == 0,
              "legacy P-256 record stages");
        CHECK(immurok_keystore_commit(KEYSTORE_CAT_SSH, 0xFF) == 0,
              "legacy P-256 record commits");
    }
    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) == KEYSTORE_SSH_MAX,
          "legacy P-256 capacity remains 32");
    legacy_checksum = immurok_keystore_checksum(KEYSTORE_CAT_SSH);
    CHECK(immurok_keystore_stage(KEYSTORE_CAT_SSH, 0xFF, 0,
                                 legacy, sizeof(legacy)) != 0,
          "legacy P-256 append remains capped at 32");

    for (uint8_t i = 0; i < KEYSTORE_SSH_EXT_MAX; i++) {
        uint8_t algorithm = (i & 1) ? KEYSTORE_SSH_ALG_ED25519
                                    : KEYSTORE_SSH_ALG_P384;
        uint8_t record_len = (algorithm == KEYSTORE_SSH_ALG_P384) ? 160 : 80;
        algorithms[i] = algorithm;
        fill_record(extended, record_len, i + 0x40);
        CHECK(immurok_keystore_stage_ext(0xFF, algorithm, 0,
                                         extended, record_len) == 0,
              "extension record stages");
        CHECK(immurok_keystore_commit(KEYSTORE_CAT_SSH, 0xFF) == 0,
              "extension record commits");
    }

    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) ==
              KEYSTORE_SSH_TOTAL_MAX,
          "legacy and extension capacities combine to 44");
    CHECK(immurok_keystore_checksum(KEYSTORE_CAT_SSH) != legacy_checksum,
          "combined checksum includes extension pages");
    CHECK(immurok_keystore_stage_ext(0xFF, KEYSTORE_SSH_ALG_ED25519,
                                     0, extended, 80) != 0,
          "extension page capacity remains capped at 12");
    CHECK(immurok_keystore_ssh_algorithm(31) == KEYSTORE_SSH_ALG_P256,
          "legacy keys keep the leading logical indices");
    CHECK(immurok_keystore_ssh_algorithm(32) == algorithms[0],
          "extension algorithms follow legacy keys");

    CHECK(immurok_keystore_read(KEYSTORE_CAT_SSH, 32, 0,
                                readback, 80) == 0,
          "extension record reads through the logical index");
    CHECK(readback[0] == 'k' && readback[1] == 0x40,
          "extension record data round-trips");

    CHECK(immurok_keystore_delete(KEYSTORE_CAT_SSH, 5) == 0,
          "legacy key deletes with extensions present");
    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) == 43,
          "legacy deletion preserves extension count");
    CHECK(immurok_keystore_ssh_algorithm(31) == algorithms[0],
          "extension logical indices shift after legacy deletion");

    CHECK(immurok_keystore_delete(KEYSTORE_CAT_SSH, 32) == 0,
          "extension key deletes");
    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) == 42,
          "extension deletion updates combined count");
    CHECK(immurok_keystore_ssh_algorithm(32) == algorithms[11],
          "extension deletion swaps only the last extension record");

    uint32_t security_marker = 0xA1B2C3D4;
    fake_EEPROM_WRITE(0, &security_marker, sizeof(security_marker));
    immurok_keystore_reset();
    CHECK(immurok_keystore_count(KEYSTORE_CAT_SSH) == 0,
          "reset clears legacy and extension counts");
    uint32_t preserved_security = 0;
    fake_EEPROM_READ(0, &preserved_security, sizeof(preserved_security));
    CHECK(preserved_security == security_marker,
          "keystore reset preserves security data");
    uint32_t erased_extension_magic = 0;
    fake_EEPROM_READ(0x7400, &erased_extension_magic,
                     sizeof(erased_extension_magic));
    CHECK(erased_extension_magic == 0xFFFFFFFFUL,
          "reset erases the first extension page");
}

int main(void)
{
    RUN(test_legacy_and_extension_storage);
    TEST_MAIN_END;
}
