# Optional Privileged Access

Problem Finder normally opens `the fixed privilege-sensitive Problem Finder checks` as the logged-in user.

If Linux restricts that interface, the top-level **Privileged: Off** button starts the verified optional helper through PolicyKit. Privilege is **in-place**: the GUI itself is never elevated and no second inspector window is created.

While active:
- the button reads **Privileged: On** and uses the amber privileged treatment;
- scans use the helper to read the same `the fixed privilege-sensitive Problem Finder checks` source;
- helper-sourced inventory rows are amber;
- Metadata Details uses the established SELinux privileged palette;
- records report `Access: Privileged Helper`.

Turning privileged access off, changing away from the applet, hiding/deactivating the applet, shutdown, or application exit terminates the helper. Access-mode changes clear the current dataset before another scan.

Helper management is available under **Options → Helper**.

## Per-check provenance

Problem Finder distinguishes helper participation from the source of the displayed result. Only the fixed nine privilege-sensitive checks can consult the helper. If the helper participates, that check is marked with the established privileged gold/amber treatment. Metadata Details records whether the displayed result came from the Privileged Helper or from the Ordinary acquisition after reconciliation. Checks for which the helper was not consulted remain in the ordinary visual treatment even while the privileged session is active.
