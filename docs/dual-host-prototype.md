# Immurok dual-host unlock prototype

This handoff describes the original fixed-routing build at commit `d799656`. See [configurable fingerprint management](dual-host-management.md) for the current development branch.

Use the combined wired image in `dist/dual-host-unlock/` from this checkout. Use the two companion builds from the same directory. The revision and hashes are in `BUILD.txt` and `SHA256SUMS`. The historical companion patches are available at the original wired prototype revision.

## What is enabled

`DUAL_HOST=1` is a build-time opt-in. Fresh setup uses the existing one-link pairing, button, fingerprint enrollment, and switch-finger flow. Both computers use one device address and one BLE bond store. After both app pairings have been saved by the prototype and the device has rebooted, the switch finger is idle and two encrypted links can be live together.

| Authentication fingerprint index | Pairing slot | Destination |
| --- | --- | --- |
| 0 | 1 | Windows, index finger |
| 1 | 2 | Linux, middle finger |
| 5 | Setup only | A third finger to switch from setup slot 1 to 2 |

The active mode requires a bonded encrypted link and the stable peer identity recorded during that slot's physical pairing. It rejects unresolved private addresses and duplicate identities. A touch is eligible only for the owning session that was ready when the scan started. The firmware signs the match with that slot's established key. Each connection has its own pending reply, match, retry and acknowledgment state. A disconnect discards its pending work. Retries are bounded to 2.5 seconds and only repeat sends that the BLE stack has yet to accept.

Both companions verify the signed screen-only opcode `0x25` and check the existing device challenge. Windows routes it directly to the locked-screen worker. Linux routes it to the owner's graphical session via logind. The prototype exposes no firmware approval, key store, or BLE OTA operations, and the dedicated screen event creates no PAM grant, pre-authorization, or Windows injection signal. The stock build continues to use its original notification and OTA paths. The wired image uses separately generated prototype OTA trust material.

## Build and review

From the Ubuntu WSL firmware checkout, with the sibling OTA repo in place:

```sh
export TOOLCHAIN_PATH="$PWD/.prototype-tools/wch-gcc"
DUAL_HOST=1 ../ota/build-ota.sh release VER=6
```

- WCH CH592 EVT v1.9 at `d839fa17492cc62d29eef2d2b7e44a6725a23e32`, with BLE library v1.4.4. The default SDK location is `SDK/EVT/EXAM`.
- WCH-targeting GCC 12.2.0 from the Community-PIO-CH32V Linux toolchain at `fde267fb356efc11dee4c48ea58a1fd6dc787603`.
- OTA `a0ef46ef6b178b082672484e2a9123a4f915b3d9`, public docs `c1ed69c77f57d1c1e595b3c24fe276edfe914dcd`, Windows `af24494bfb13bd473148b38fcd765d6c0ab1681d`, Linux `109bad5bb09c792cacc0d7761c893ba359528fa3`.
- The default stock-mode VER6 application cross-build passed with EVT v1.7. The unmodified base revision and stock mode on this branch both exceeded the v1.9 RAM layout under this compiler. The prototype VER6 release fits with EVT v1.9. Release-debug trials exceeded the app region, so this handoff uses host logs and has no prototype UART log.
- Companion changes are supplied as patches and test executables, with the original sibling checkouts available as references.

For a stock-mode cross-build, omit `DUAL_HOST`. For a clean prototype build from a fresh checkout, first install the pinned SDK and compiler and run the documented OTA key generator with a dedicated authorized test key set. Keep the private key and generated headers local. Flash the combined HEX. The OTA script also emits an application-only `.imfw`, which is outside this wired prototype test.

## Ordered bench checklist

All radio, current draw, battery life, and end-to-end unlock behavior are **hardware verification pending**.

| Step | What to do | Expected result | Capture if it fails |
| --- | --- | --- | --- |
| 1. Board and recovery | Confirm retail CH592F Rev.3 with the tamper switch (`VER=6`). Obtain the corresponding official **combined wired** stock image and confirm a 3.3 V UART/BOOT recovery route before flashing. Check that ordinary Windows password sign-in and Linux password fallback work. | Board and stock image are identified and password access works on both PCs. Opening the tamper-protected enclosure or factory-resetting the spare can erase its existing state. | Board revision or board markings, stock file name and checksum, and programmer model. |
| 2. Flash the spare | Check the prototype HEX against `SHA256SUMS`. Use the board's documented UART1 serial ISP procedure and the combined HEX, then release BOOT and power-cycle. Start from a factory-reset spare and forget its old pairing in both the OS and companion on each PC. | Programmer reports success and normal advertising resumes. Both PCs start with clean pairing state. | Exact UART command and output, whether BOOT was released, and LED behavior from power-on. |
| 3. Prepare companions and pair | Follow the companion instructions below. Keep Linux Bluetooth off while pairing Windows as slot 1. Enroll the index finger in fingerprint index 0 and a third, distinct setup finger in index 5. Touch the setup finger to switch to slot 2. Turn Windows Bluetooth off and bring up Linux alone. Pair Linux as slot 2, presenting the enrolled index finger and then pressing the button when prompted. | Windows completes the normal button-confirmed pairing. The second pairing completes only after the existing fingerprint and button checks. Slot status identifies Windows as slot 1 and Linux as slot 2. | Step and prompt where pairing stops, Windows service log, Linux daemon log and adapter model, and whether BLE even connects before pairing. |
| 4. Complete enrollment and boot both | On Linux run `immurok-cli fp enroll 1` and enroll the middle finger, using the index finger if an existing fingerprint is requested for approval. Use `immurok-cli fp list` to confirm indexes 0, 1 and 5. Wait for pairing and enrollment success, then power-cycle the device. Enable Bluetooth on both PCs. | After boot both companions have an active connection and a verified challenge without touching the setup finger. Fingerprints remain in indexes 0 and 1. | Fingerprint list and slot status, both app connection and verification logs, boot timing, and Linux controller connection events. |
| 5. Both locked | Lock Windows with Win+L and lock the existing graphical Linux session. Touch index and let go. Confirm the Linux screen stayed locked. Relock Windows and touch middle. Repeat with middle first. | Index unlocks only Windows. Middle unlocks only Linux. The setup finger has no unlock effect. | Timestamped matrix of finger, each screen before/after, each app's challenge or unlock line and Linux `LockedHint`. |
| 6. Reconnect either side | Disable Windows Bluetooth while Linux remains connected and locked. Touch middle, restore Windows Bluetooth and retry index after Windows verifies. Repeat in reverse, leaving Windows connected while Linux disconnects and returns. | Each surviving link keeps working. A returning link verifies independently and needs a new touch. | Which adapter toggled, disconnect and reconnect timestamps and reasons, and whether the surviving companion also reconnected. |
| 7. Offline destination | With both screens locked, take Windows offline and touch index. Restore Windows without touching the sensor and observe both screens, then touch index once. Repeat with Linux offline, touching middle. | The online computer remains locked. Reconnecting does not replay an offline touch. A new touch unlocks the assigned computer. | Finger and times, both lock states before/after, reconnect verification messages and the peer that received any unexpected notification. |

For serial ISP, use the documented 3.3 V UART adapter on RXD1/TXD1/GND and hold BOOT low only at power-on. The Ubuntu example is `wchisp -s -p /dev/ttyUSB0 flash <combined.hex>` with the actual port substituted. The stock recovery step is a wired reflash of the matching official combined image. A retail signed OTA package by itself is insufficient for that recovery. [Firmware wired flashing](https://github.com/immurok/firmware#flashing) · [OTA key and recovery notes](https://github.com/immurok/ota#self-built-firmware--ota-keys)

### Companion setup and rollback

- **Windows x64** — Use the installed GUI and Credential Provider. Keep the device logged on during setup and retain a working password sign-in. In elevated PowerShell, record the original executable and arguments with `(Get-CimInstance Win32_Service -Filter "Name='ImmurokService'").PathName`. Extract the prototype service bundle into a separate administrator-controlled directory under Program Files. Stop `ImmurokService`, point its `sc.exe config ImmurokService binPath=` at the quoted prototype `ImmurokService.exe`, then start the service. Keep the original service directory intact. Restore the saved full `binPath` and restart the service to roll back. Configure the login credential and turn on screen unlock using the existing GUI. [Windows service controls](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/stop-service)
- **Native Linux x86-64** — Use the installed CLI, BlueZ helper and systemd unit. The supplied daemon was built on Ubuntu 22.04. Check `systemctl cat immurok-daemon` for the installed executable and stop the unit. Back up that executable, install the prototype daemon at the same path with the original ownership and executable mode, and start the unit. Restore the original executable and restart to roll back. Run `immurok-cli set screen on`, `immurok-cli set sudo off` and `immurok-cli set polkit off`. Use the logged-in desktop's lock action and confirm logind reports its state with `loginctl show-session <ID> -p LockedHint -p Active`. The desktop must support logind session unlock for this prototype path. [Linux source install layout](https://github.com/immurok/app-linux-rs/blob/main/docs/install-from-source.md) · [logind session commands](https://www.freedesktop.org/software/systemd/man/latest/loginctl.html)
- If either host presents a rotating address that the WCH stack cannot expose as a stable peer identity, the prototype refuses that link. Collect the adapter model, OS/BlueZ version and connection address type. Keep the stable-identity check in place.

### Evidence before Linux sudo

Return `BUILD.txt`, the exact flashed HEX filename and hash, board revision, programmer transcript, and the two-direction results from steps 5–7. Include the relevant time-window excerpts from `%ProgramData%\immurok\logs\immurok-service-YYYYMMDD.log` and `journalctl -u immurok-daemon --since '<time>' --until '<time>' --no-pager`. For pairing or reconnect failures, include sanitized `btmon` connection, encryption and disconnection summaries with timestamps, peer address types and handle identifiers. Keep raw pairing captures local and omit keys, credentials and pairing stores.

Sudo work starts after both connections stay verified, each finger opens only its assigned locked screen, the surviving link keeps working in both reconnect directions, and offline touches never replay. The screen-only event must leave any pending approval unfulfilled. Record any unexpected Windows injection, pre-authorization, or Linux PAM approval as a failure.
