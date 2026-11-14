# LinSpectacles Problem Finder 0.0.6

Problem Finder is a read-only LinSpectacles applet built from the 90-check Problem Finder catalogue and the established Inspector shell.

## Interaction

- One inventory contains all 90 checks.
- `Scan` is global and always assesses the complete catalogue.
- Search, Category, Status, and Favourites affect presentation only.
- Category choices are `Favourites`, `All Categories`, then the 15 real categories A-Z.
- Favourites are persisted by stable check ID and do not alter acquisition.
- There is no pagination and no separate Details button.
- Metadata Details remains the embedded Inspector pane.
- Canonical default inventory order is Check A-Z globally, independent of Category. Older experimental sort state is reset once for this revision; subsequent deliberate user sorting persists.
- Category cells use the exact Kernel Modules seven-colour category palette, repeated deterministically across Problem Finder's A-Z category list.

## Shortcuts

- `Shift+F5` — Scan / Scan Again
- `Ctrl+L` — Horizontal / Vertical
- `F3` — show/hide Metadata Details
- `Ctrl+/` — Options

## Privileged inspection

Privilege follows the Kernel Ring Buffer in-place model rather than a one-shot elevated re-read:

- Button states are `Privileged: Off`, `Privileged: Authorizing…`, and `Privileged: On`.
- The optional helper is a separately installed, root-owned, read-only helper managed from Options → Helper.
- The GUI itself is never elevated.
- Turning privilege on or off clears the current dataset; the user then presses the same global `Scan` action.
- With privilege on, only the fixed privilege-sensitive checks are acquired through the helper; the remainder of the catalogue stays ordinary-user.
- Helper-sourced inventory data is amber and Metadata Details/status use the established privileged amber palette while the session is active.
- Privilege ends automatically when the applet is deactivated/hidden or shut down.

## Inventory semantics

- The top counter reports how many checks in the current snapshot have one or more Findings.
- `Status` reports whether acquisition completed: Observed, Restricted, Unavailable, Failed, or Not scanned.
- `Result` is the value reported by the source, including a valid `0`.
- `Findings` counts items matching that check's problem condition; `0` means the check ran and found none.

## r3 privileged reconciliation correction

- Privileged acquisition is additive: a successful helper result may replace an ordinary result only when it preserves or increases the confirmed Findings count.
- A lower helper Findings count can no longer erase a positive ordinary observation; the comparison is recorded in Metadata Details → Note.
- Empty helper metadata no longer erases useful ordinary scope/provenance fields.
- The helper's coredump reader now retries the stable text listing before accepting an empty JSON parse.
- Privileged Inotify and per-process FD checks now retain `Current state` scope.
- High-priority journal entries correctly report `Current boot` scope because the source is explicitly `journalctl -b 0`.

## Privileged provenance (exp2-r4)

Privilege remains limited to the fixed nine-check helper allow-list. The other 81 checks never consult the helper. Gold/amber data styling is per check, not global: a row and its Metadata Details use the privileged treatment only when the helper actually participated in that check during the current scan. If reconciliation retains the ordinary observation, Metadata Details reports `Result Source: Ordinary acquisition` while keeping the check gold to show that the helper was consulted.
