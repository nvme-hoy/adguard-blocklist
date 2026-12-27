# Compiled AdGuard Blocklist

One deduplicated AdGuard Home blocklist compiled from 17 source lists
(AdGuard DNS filter, HaGeZi Normal, 1Hosts Lite, OISD Small, Steven
Black's, and several malware/phishing/scam lists). Subdomains already
covered by a blocked parent domain are removed.

Updated weekly by GitHub Actions via `compile_blocklist.py`.

## Use in AdGuard Home

Add as a custom blocklist:

```
https://raw.githubusercontent.com/nvme-hoy/adguard-blocklist/main/compiled-blocklist.txt
```
