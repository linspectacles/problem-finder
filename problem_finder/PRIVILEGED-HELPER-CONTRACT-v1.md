# LinSpectacles Privileged Helper Contract v1 — Problem Finder

Problem Finder `0.0.6` declares an optional `in_place_ephemeral`, read-only helper.

The GUI itself is never elevated. The helper is started only after explicit PolicyKit authorization from the existing applet and is stopped when privileged access is disabled or the applet shuts down.

The helper exposes exactly one fixed operation:

- `problem_checks` — run only the fixed allow-listed privilege-sensitive Problem Finder acquisitions and return their read-only observations for reconciliation with the ordinary global scan.

There is no arbitrary command execution, arbitrary path reading, write operation, buffer clearing, console manipulation, or persistent background process.

The installed helper must be a regular root-owned executable, not writable by group/other, and must match the exact SHA-256 declared in `applet.json`.
