# Dual-host prototype with GUI recovery

This handoff describes the fixed-routing OTA prototype at `8456c0e`. See [configurable fingerprint management](dual-host-management.md) for current changes to the recovery prerequisites.

This optional VER6 build keeps the stock v2 OTA verifier and adds a one-link recovery boot mode. Both hosts can use the existing screen unlock prototype on normal boots. OTA reads and writes are admitted only after a recovery boot and only on its encrypted Windows slot 1 connection. The existing GUI upload protocol stays the same. The wired prototype and default stock build remain separate configurations.

## Candidate and stock recovery

- Stock candidate for the reported firmware is the official [Immurok IK-1 1.9.6 release](https://github.com/immurok/firmware/releases/tag/1.9.6). The public asset `immurok-ik1-v1.9.6.imfw` has format v2, hardware ID `0x0592`, SVN 2, and SHA-256 `e57b2be2eba6f39813300b0e2296ed6fd9610734788303590a066f22b3349ec3`. These are package metadata checks.
- Confirm the installed version in the GUI and the spare's board revision before approving an install. For the reported 1.9.6 baseline, the official signer should confirm both candidate and recovery at SVN 2. Use the approved security version from the release process. The firmware keeps the monotonic SVN check unchanged.
- Use a known working Windows slot 1 bond for maintenance. Preserve that bond and Windows app pairing until the return to stock has been verified. Linux's prototype pairing may need to be forgotten and recreated after rollback. Restoring stock firmware does not restore a pretest snapshot of enrollment or settings.

## Maintainer build and signing

Build the reviewed commit in the authorized Immurok release environment. Use that environment's existing official firmware key header and normal offline signing path. The firmware must embed the official update verification key and use the matching release encryption material for its GUI return path. A binary built against the local test key header cannot be made into a valid round-trip candidate by signing the outer package alone.

From the firmware checkout:

```sh
make clean
make OTA=1 VER=6 RELEASE=1 DUAL_HOST=1 DUAL_HOST_OTA=1
```

Use the designated release signer to package the resulting `build/immurok_CH592F.bin` as a v2 `.imfw`. Supply the reviewed firmware commit, target VER6, exact recovery asset, approved SVN and application SHA-256. Return the signed candidate and its SHA-256 for manual GUI upload. Keep the signing key in the authorized signing system. Keep the test artifact out of the production update feed.

The local validation build uses the separately approved test keys and has no retail install authority. See the [OTA release tooling and trust model](https://github.com/immurok/ota#self-built-firmware--ota-keys).

## First hardware trial

1. With a charged recoverable spare running stock, confirm Windows can connect in slot 1 and upload through the GUI. Keep the known stock recovery file available. A sealed GUI recovery requires the prototype to boot and its Windows BLE link to work. Do the first official trial with a unit that also has a wired recovery path.
2. On Windows, select **Upload firmware** and the officially signed candidate. Wait for the reboot and confirm the actual firmware version on reconnect. A GUI transfer result alone does not establish that the new firmware booted.
3. Validate GUI recovery before enrolling a second host. Power off the spare. Hold the external user button, switch the spare on, wait for two short blue flashes, then release. Leave Linux Bluetooth off and let Windows reconnect. Select **Upload firmware** and the agreed official stock `.imfw`. Confirm the stock firmware version after reboot. Keep the case closed through this trial.
4. Reinstall the candidate only after the return trial passes. Complete the fresh paired-host and fingerprint setup from [the dual-host walkthrough](dual-host-prototype.md), skipping its wired flash step. Fresh provisioning resets the spare's existing fingerprints and pairing data. Before final rollback, repeat the button-held recovery procedure with the Windows slot 1 bond in place.

Record the starting, candidate and restored versions, the two signed package hashes, GUI upload result, and Windows service log around each reboot. If the unit fails to boot, the GATT updater is unavailable.

## What a PR can automate

The public firmware checkout has a release announcement workflow. The sibling OTA release tooling describes firmware builds and signing in the maintainer's release environment. Submitting a PR alone does not produce an officially signed package.

A firmware PR can run a read-only build and test job using isolated fixture keys and the pinned WCH SDK and compiler. The PR can report resource usage, run the desktop tests and check the package format. Its artifacts are development builds. For a first signed trial, use the existing maintainer signing process after review of the exact commit. If maintainers want automation later, a manually dispatched job from protected refs can request signing through the existing signing service, with environment review and a pinned reviewed revision. The signing path should not execute pull request code with release credentials. [GitHub Actions security](https://docs.github.com/en/actions/reference/security/secure-use) · [Protected environments](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)
