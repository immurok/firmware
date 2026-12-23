#include "dual_config.h"
#include "fake_eeprom.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    fake_eeprom_reset();
    dual_config_load();
    assert(dual_config_target(0) == 0 && dual_config_revision() == 0);
    const uint8_t one = 1;
    assert(dual_config_validate(0, DUAL_SET_ROUTE, 0, &one, 1, 3, 1) == DUAL_CONFIG_OK);
    assert(dual_config_update(DUAL_SET_ROUTE, 0, &one, 1, 1) == DUAL_CONFIG_OK);
    assert(dual_config_validate(0, DUAL_SET_ROUTE, 0, &one, 1, 3, 1) == DUAL_CONFIG_STALE);
    assert(dual_config_validate(1, DUAL_SET_ROUTE, 1, &one, 1, 3, 1) == DUAL_CONFIG_INVALID);
    assert(dual_config_validate(1, DUAL_SET_ROUTE, 5, &one, 1, 3, 0x3f) == DUAL_CONFIG_INVALID);

    const uint8_t invalid_utf8[] = {0xed, 0xa0, 0x80};
    assert(dual_config_validate(1, DUAL_SET_NAME, 0, invalid_utf8, sizeof(invalid_utf8), 3, 1) == DUAL_CONFIG_INVALID);
    const uint8_t name[] = {'I', 'n', 'd', 'e', 'x'};
    assert(dual_config_validate(1, DUAL_SET_NAME, 0, name, sizeof(name), 3, 1) == DUAL_CONFIG_OK);
    assert(dual_config_update(DUAL_SET_NAME, 0, name, sizeof(name), 1) == DUAL_CONFIG_OK);
    dual_config_load();
    uint8_t actual[DUAL_NAME_MAX];
    assert(dual_config_name(0, actual) == sizeof(name));
    assert(memcmp(actual, name, sizeof(name)) == 0);

    // A corrupt newest page leaves the previous verified configuration.
    uint32_t bad_magic = 0;
    assert(EEPROM_WRITE(0x6500, &bad_magic, sizeof(bad_magic)) == 0);
    dual_config_load();
    assert(dual_config_revision() == 1 && dual_config_target(0) == 1);
    assert(dual_config_name(0, actual) == 0);

    assert(dual_config_update(DUAL_UNLINK, 1, NULL, 0, 1) == DUAL_CONFIG_OK);
    assert(dual_config_dormant() == 1 && dual_config_target(0) == 1);
    assert(dual_config_revoked() == 1);
    assert(dual_config_validate(2, DUAL_RESTORE, 1, NULL, 0, 2, 1) == DUAL_CONFIG_INVALID);
    assert(dual_config_validate(2, DUAL_ADD, 1, NULL, 0, 2, 1) == DUAL_CONFIG_OK);
    assert(dual_config_update(DUAL_ADD, 1, NULL, 0, 1) == DUAL_CONFIG_OK);
    dual_config_load();
    assert(dual_config_take_pair_window() == 1);
    dual_config_load();
    assert(dual_config_take_pair_window() == 0 && dual_config_dormant() == 1);
    assert(dual_config_revoked() == 1);
    assert(dual_config_pair_recorded(1));
    assert(dual_config_revoked() == 0 && dual_config_dormant() == 1);
    assert(dual_config_validate(5, DUAL_RESTORE, 1, NULL, 0, 3, 1) == DUAL_CONFIG_OK);
    assert(dual_config_update(DUAL_RESTORE, 1, NULL, 0, 1) == DUAL_CONFIG_OK);
    assert(dual_config_dormant() == 0 && dual_config_target(0) == 1);
    assert(dual_config_suspend_routes());
    dual_config_load();
    assert(dual_config_target(0) == 1 && dual_config_dormant() == 1);
    uint16_t rev = dual_config_revision();
    assert(dual_config_validate(rev, DUAL_SET_ROUTE, 0, &one, 1, 2, 1) == DUAL_CONFIG_INVALID);
    const uint8_t control[] = {0xc2, 0x85};
    assert(dual_config_validate(rev, DUAL_SET_NAME, 0, control, sizeof(control), 3, 1) == DUAL_CONFIG_INVALID);
    assert(dual_config_update(DUAL_SET_NAME, 0, name, sizeof(name), 1) == DUAL_CONFIG_OK);
    assert(dual_config_update(DUAL_RESTORE, 1, NULL, 0, 0) == DUAL_CONFIG_OK);
    dual_config_load();
    assert(dual_config_target(0) == 0 && dual_config_name(0, actual) == 0);
    rev = dual_config_revision();
    assert(dual_config_forget_finger(0) && dual_config_target(0) == 0);
    dual_config_load();
    assert(dual_config_revision() == rev + 1);
    assert(dual_config_validate(rev, DUAL_SET_ROUTE, 0, &one, 1, 3, 1) == DUAL_CONFIG_STALE);
    assert(dual_config_validate(rev, DUAL_DELETE_FINGER, 0, NULL, 0, 3, 3) == DUAL_CONFIG_STALE);
    assert(dual_config_validate(rev + 1, DUAL_DELETE_FINGER, 0, NULL, 0, 3, 1) == DUAL_CONFIG_INVALID);
    assert(dual_config_validate(rev + 1, DUAL_DELETE_FINGER, 0, NULL, 0, 3, 3) == DUAL_CONFIG_OK);
    dual_config_reset();
    dual_config_load();
    assert(dual_config_revision() == 0);
    puts("Dual configuration persistence, stale edits, malformed labels and replacement passed.");
}
