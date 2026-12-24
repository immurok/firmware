#ifndef IMMUROK_DUAL_CONFIG_H
#define IMMUROK_DUAL_CONFIG_H

#include <stdbool.h>
#include <stdint.h>

enum { DUAL_FINGER_COUNT = 5, DUAL_NAME_MAX = 24 };
enum { DUAL_SET_ROUTE, DUAL_SET_NAME, DUAL_RESTORE, DUAL_ADD, DUAL_UNLINK, DUAL_DELETE_FINGER };
enum { DUAL_CONFIG_OK = 0, DUAL_CONFIG_STALE = 0xf6, DUAL_CONFIG_INVALID = 0xfe,
       DUAL_CONFIG_FAILED = 0xff };

void dual_config_load(void);
void dual_config_reset(void);
uint16_t dual_config_revision(void);
uint8_t dual_config_dormant(void);
uint8_t dual_config_revoked(void);
bool dual_config_pair_recorded(uint8_t slot);
uint8_t dual_config_target(uint8_t finger);
uint8_t dual_config_name(uint8_t finger, uint8_t *out);
uint8_t dual_config_validate(uint16_t rev, uint8_t op, uint8_t index,
                             const uint8_t *data, uint8_t len, uint8_t hosts, uint8_t fingers);
uint8_t dual_config_update(uint8_t op, uint8_t index, const uint8_t *data, uint8_t len, uint8_t fingers);
bool dual_config_forget_finger(uint8_t finger);
uint8_t dual_config_take_pair_window(void);
bool dual_config_suspend_routes(void);

#endif
