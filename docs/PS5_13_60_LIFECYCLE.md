# nanoDNS lifecycle audit — console firmware 13.60


**Language:** English (default) | [Français](PS5_13_60_LIFECYCLE.fr.md)
## Current release 0.4-13.60.5 — normal-start evidence

Firmware 13.60 development-candidate logs record 57/57 local blocks and 4/4 permitted upstream A replies, with both local listeners active and no visible runtime errors. No stop sequence or forced transient SceNet failure appears: recovery, shutdown and rest/controller wake remain unqualified for this version.

## Release version boundary

**0.4-13.60.4 USER-TESTED on firmware 13.60 for startup and the observed A-query DNS path.** The 28 November trace shows 1719 rules / 0 exceptions, both loopback listeners, 15/15 observed protected A queries locally blocked, and 7/7 observed permitted A queries resolved through the first upstream. The trace has no shutdown sequence, so .4 shutdown/rest/controller-wake remain unverified. Earlier 0.4-13.60.2 has a separate successful user-reported shutdown/power-on trial. All other firmware remain not user-validated.

## Firmware 13.60 user verification (19 November 2026, v0.4-13.60.1)

**One user test passed:** the independent release payload started, enforced protected A-query filtering and the tester reported that the earlier shutdown/power-on problem did not recur. Two log generations recorded 23 local denied A queries, 124 rules, 0 exceptions, and healthy IPv4/IPv6 listener startup. Neither included `shutdown: complete`; this is a **user-observed functional result**, not proof of an OS shutdown callback, repeated power-cycle resilience or rest/resume. All other firmware and the secondary console build are **NOT USER-VALIDATED**. See [test record](TEST_PLAN.md#hardware-test-record--19-november-2026).

## Evidence, not yet a confirmed fix

[Upstream issue #16](https://github.com/drakmor/nanoDNS/issues/16) reports console 13.60 shutdown hangs in a setup containing WebKit Autoloader, Payload Manager, kstuff-lite and ShadowMountPlus, with the symptom disappearing when nanoDNS was disabled. This is **correlation**, not proof of the root cause, and it does not establish why a the controller might fail to power on the console.

The original v0.4 source scanned OS process structures using hard-coded offsets and killed existing nanoDNS instances with `SIGKILL`. This bypassed exit handlers and cleanup. The fork removes the dangerous scan/kill path rather than guessing new firmware-specific offsets.

## Startup sequence

1. The autoloader starts Payload Manager (avoid running both distinct autoload mechanisms at once).
2. Payload Manager starts one nanoDNS process from the unchanged `nanodns.elf` installation path. The payload requests the resident thread label `nanodns-encore` and logs the syscall result and PID. Display by the manager and the OS process-command field are not yet hardware-verified.
3. The process prefers `/data/nanodns/nanodns4096.ini`; only if absent does it use legacy `/data/nanodns/nanodns.ini`. If both are absent it creates the preferred 1719-rule profile. The two files are never merged.
4. The process creates the SceNet pool, then tries IPv4 UDP `127.0.0.1:53`, plus optional IPv6 `::1:53`.
5. If IPv4 cannot bind, startup aborts and releases SceNet; a second launch must **not** steal a running listener.

Only after successful listener initialization do startup notifications occur.

## Runtime

- Matching the mandatory 1719 masks occurs before user exceptions.
- Blocked A answers: `0.0.0.0`. Other blocked question types: NODATA.
- A non-IN, non-standard or multi-question packet is refused, never blindly forwarded.
- Permitted queries use upstream UDP with bounded timeouts. Returned response question/name/type/class/ID must match, and protected aliases in the answer section are rejected.
- DNS queries are logged to `/data/nanodns/nanodns.log`; sanitize logs when sharing.
- Listener sockets can be retried on errors; upstream drain loops are bounded.

## Stop, shutdown and rest mode

The process handles `SIGINT` and `SIGTERM` by setting a stop flag. It then finishes no new DNS work, closes local and upstream sockets, releases the SceNet pool, writes terminal milestones and exits. The code **does not yet have a proven console system shutdown callback**. If the OS kills the process without delivering a supported signal, that path cannot be guaranteed.

Rest mode may suspend and later resume existing sockets. console 13.60 behavior and interactions with ShadowMountPlus, kstuff-lite and Payload Manager require actual hardware validation.

**Do not apply kernel memory offsets, register kernel patches, or force-kill system processes as a substitute for this validation.**

## Required evidence before release

A green console SDK build; 1719-rule parity tests; no leakage in known blocked A, AAAA, ANY and unsupported multi-question requests; at least one authorized name resolving; stable single-instance/duplicate behavior; clean 13.60 power off, physical-button power on, the controller power on and rest/resume; no filesystem repair warning; consistent logs through shutdown. See [test plan](TEST_PLAN.md).

## 2026-11-28: controller power-on recurrence

The user reported another failed controller power-on, without a system error this time. The earlier successful trials remain historical only. The resident now acquires a nonblocking kernel record lock before touching the configuration, rotating logs or initializing SceNet. The lock file stays in place; the kernel releases the lock when the process exits. A lock failure aborts startup rather than allowing duplicate initialization. UDP sockets are nonblocking and upstream polls check the stop flag at most every 100 ms of reply waiting; startup cancellation reaches cleanup. No guessed power-management callback, firmware offset, or wake fix is claimed. Native lock support, controller wake, shutdown and rest/resume still require isolated hardware qualification.

## 2026-11-28: coexistence review after firewall hard lock

The DNS resident remains independent and performs no IPFW control calls. The main listener poll and idle wait now check shutdown in 100 ms slices; cancellation is checked before SceNet initialization and listener retries. With debug disabled, startup logs the profile and rule count rather than synchronously writing each rule; per-query evidence remains enabled. No filtering, INI precedence, resolver or privilege changes are made. This does not establish the cause of the console freeze or qualify controller wake.

## Development: stop-signal evidence

The next development build records the last observed `SIGINT` or `SIGTERM` in a `sig_atomic_t` variable. `STOP_BEGIN` and `STOP_RETURN` report the signal and lifecycle stage from normal execution context, before cleanup and before closing the logger respectively. Early startup cancellation is also reported; before logger initialization, persistent file evidence is not guaranteed. A signal value of zero is unknown. These markers do not identify the sender, prove an OS power transition or establish that a configuration edit caused the stop. Existing shutdown milestones and DNS policy remain unchanged. No release or hardware qualification is implied.

## Unreleased resident startup recovery (0.4-13.60.5-dev)

Transient SceNet/pool initialization errors now retain the singleton process and retry periodically until stop. Initial IPv4 DNS socket failures retry only on resource exhaustion, interruption, or a temporarily unavailable bind address; the local listener recovery loop is reused. DNS is explicitly logged `NOT_LISTENING` during recovery, and a startup notification is sent only after the actual IPv4 listener is established. `EADDRINUSE`/invalid permanent binding, a locked duplicate resident, OS-enforced SIGKILL, kernel faults, power loss and privilege/setup failures cannot safely be treated as successful resident protection. Existing signal-aware shutdown and socket cleanup remain in effect. This behavior requires a console test on firmware 13.60; CI is not evidence that DNS is active in a transient startup failure.

## 2026-12-25: best-effort power request monitoring (unreleased)

The development resident now opens the firmware `SceSystemStateMgrInfo` and `SceSystemStateMgrStatus` event flags and polls them without blocking. A stop is requested on state 100 (`SHUTDOWN_ON_GOING`), a turn-off request bit (`0x100`), or a reboot request bit (`0x200`), then follows the existing graceful cleanup. Rest-mode signals are excluded: an `ENTER_STANDBY_REQUEST` bit (`0x400`) or standby state 500 does not trigger the one-way stop. `SHELLUI_SHUTDOWN_IN_PROGRESS` alone must be observed on three consecutive polls before stopping, to reduce false stops during rest/resume. If either flag cannot be opened or polled, the code falls back silently to the existing `SIGINT`/`SIGTERM` stop path; the startup log reports `power-monitor=READY` or `UNAVAILABLE`. Polling runs in startup checkpoints, the main listener loop, the 100 ms upstream wait slices, and the split 100 ms SceNet retry waits. Detection logs `power-request=SHUTDOWN state=... status=...` from normal context, closes the handles during shutdown, and makes no claim that a system power transition completed. This is not a release and remains unqualified on console hardware.
