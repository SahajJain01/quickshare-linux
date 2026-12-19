# Android interoperability evidence

Earlier development builds were tested with a Xiaomi 11T Pro, Android 17 and Google Play services 26.48.32. Linux used Ethernet and Android used Wi-Fi on the same LAN. A separate Wi-Fi-to-Wi-Fi attempt discovered the phone but timed out connecting. The cause was not established.

| Payload | Linux → Android | Android → Linux |
| --- | --- | --- |
| File | 59-byte fixture, SHA-256 matched | 92-byte fixture, SHA-256 matched |
| Plain text | 24-byte message displayed | 26-byte message saved exactly |
| HTTPS link | 35-byte URL displayed, not opened | 35-byte URL saved exactly |

These were attended transfers using test data and manual confirmation. The three Linux files were private (0600). Some earlier attempts timed out or disconnected before approval. Matching authenticated Android receipts were not observed for the successful sends. External destination checks establish those examples only; they do not justify changing unacknowledged sends to confirmed success.

The later tray, single-click send and notification workflow was exercised with local fixtures and loopback, not the full device matrix. KDE notification registration and withdrawal were checked separately. A stable release still needs fresh hardware testing, independent review and cross-distribution packaging checks.
