# GTK desktop client

See the [setup guide](../../README.md). The launcher runs `qsdesktop.__main__`. Normal launches reuse the resident process; `--demo` uses simulated devices. `window.py` marshals backend events to the GTK thread. `notifications.py` owns per-request desktop actions. `backend.py` manages LAN visibility, explicit send requests, incoming consent, cancellation and authenticated receipt tracking. Keep the demo and real network paths separate.
