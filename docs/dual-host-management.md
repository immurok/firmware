# Configurable dual-host fingerprint management

The Windows Fingerprints page and Linux Fingerprints page show names and unlock destinations stored by the Immurok. Choose PC 1, PC 2 or Unassigned. A new configuration starts with every regular fingerprint unassigned. Existing templates are preserved. An old switch-finger template stays on the sensor and is handled by stock firmware if you return to stock.

The host pages provide Add PC, Unlink, and Restore unlock assignments. The paired PC may briefly disconnect when Add PC opens the single-use pairing window. On the new PC, use the existing Link flow, an enrolled finger, and the physical button. The window closes on success or after the timeout. Unlinking either PC when both are paired preserves its routes in the empty slot. A replacement starts with dormant routes. Review their fingerprint names and confirm Restore using a fresh touch. The firmware retains at least one paired host and one previously enrolled authentication finger during concurrent management.

The device uses encrypted, separately bound connections and revision checks on changes. Names are limited to 24 UTF-8 bytes. Both management pages poll while visible and read the latest revision when connecting. The five-second synchronization target and adapter behavior require bench verification. A rotating address unavailable as a stable identity fails closed. The firmware does not attempt to identify fingerprints already enrolled in multiple historical slots. If a legacy finger was enrolled more than once, use one of those slots for routing.

## Multiple firmware build configurations

- Stock `make OTA=1 RELEASE=1 VER=6` using EVT v1.7 and WCH GCC 12.2.
- Concurrent wired `make OTA=1 RELEASE=1 VER=6 DUAL_HOST=1` using EVT v1.9.
- Concurrent OTA recovery `make OTA=1 RELEASE=1 VER=6 DUAL_HOST=1 DUAL_HOST_OTA=1` using EVT v1.9.

The OTA recovery boot requires the compatible PC 1 bond. If only PC 2 remains, link PC 1 before relying on GUI rollback. Stock can present a different MAC and bond store for a previous switch-mode PC 2. If that old pairing cannot be reused, use Add PC to link it to the concurrent device identity. When recovery uploads a verified image, previously saved routes stay dormant on any later return to concurrent firmware until explicitly restored. This prevents template changes under older stock firmware from automatically inheriting routes. OTA image authentication and anti-rollback rules retain their stock behavior.

## Review and bench verification

Run `make -C test` and `python3 ../ota/test_imfw_v2.py`. Build both companion GUIs and run their protocol tests. Development images use test trust material. The PRs require a signed hardware cycle before release readiness. Keep sudo approvals outside the screen-only route.

1. Before upgrading a recoverable spare, record firmware version, fingerprint bitmap and the old PC 1 pairing. Upgrade and verify that the original templates remain and that the compatible PC 1 can verify.
2. Pair PC 2 via Add PC. Verify both PCs reconnect, both GUIs show the same rows, and linking required local confirmation. Repeat with a cancelled and expired pairing window.
3. Assign two distinct fingers through different GUIs, rename a finger, and record propagation time and behavior after disconnect and reconnect. Test a stale edit and Cancel during a confirmation.
4. Lock both PCs. Test routes in both directions, Unassigned, offline, reassignment during a touch, and reconnect with another link still active. A pending screen touch must not satisfy PAM or any approval.
5. Unlink either PC and pair a replacement into that slot. Confirm no dormant finger unlocks it before Restore. Restore, test again, then check that all unrelated fingerprints and host links remained available.
6. On a signed candidate with PC 1 still paired, verify recovery boot and a GUI return to the approved stock package. Confirm the firmware version, template bitmap and Windows verification after reboot.
