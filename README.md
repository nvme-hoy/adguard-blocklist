# Compiled AdGuard Blocklist

One deduplicated AdGuard Home blocklist compiled from the source lists
below. Subdomains already covered by a blocked parent domain are removed.

Updated weekly by GitHub Actions via `compile_blocklist.py`.

## Use in AdGuard Home

Add as a custom blocklist:

```
https://raw.githubusercontent.com/nvme-hoy/adguard-blocklist/main/compiled-blocklist.txt
```

## Sources

- AdGuard DNS filter: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
- AdAway Default Blocklist: https://adaway.org/hosts.txt
- 1Hosts (Lite): https://adguardteam.github.io/HostlistsRegistry/assets/filter_24.txt
- Peter Lowe's Blocklist: https://adguardteam.github.io/HostlistsRegistry/assets/filter_3.txt
- Steven Black's List: https://adguardteam.github.io/HostlistsRegistry/assets/filter_33.txt
- OISD Blocklist Small: https://adguardteam.github.io/HostlistsRegistry/assets/filter_5.txt
- HaGeZi's Normal Blocklist: https://adguardteam.github.io/HostlistsRegistry/assets/filter_34.txt
- Dandelion Sprout's Game Console Adblock List: https://adguardteam.github.io/HostlistsRegistry/assets/filter_6.txt
- Dandelion Sprout's Anti-Malware List: https://adguardteam.github.io/HostlistsRegistry/assets/filter_12.txt
- Malicious URL Blocklist (URLHaus): https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt
- Phishing URL Blocklist (PhishTank and OpenPhish): https://adguardteam.github.io/HostlistsRegistry/assets/filter_30.txt
- Scam Blocklist by DurableNapkin: https://adguardteam.github.io/HostlistsRegistry/assets/filter_10.txt
- ShadowWhisperer's Malware List: https://adguardteam.github.io/HostlistsRegistry/assets/filter_42.txt
- The Big List of Hacked Malware Web Sites: https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt
- uBlock filters - Badware risks: https://adguardteam.github.io/HostlistsRegistry/assets/filter_50.txt
- AdGuard DNS Popup Hosts filter: https://adguardteam.github.io/HostlistsRegistry/assets/filter_59.txt
- NoCoin Filter List: https://adguardteam.github.io/HostlistsRegistry/assets/filter_8.txt
- Spam404: https://raw.githubusercontent.com/Spam404/lists/master/main-blacklist.txt
- Stalkerware Indicators: https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/generated/hosts
- Frogeye First-Party Trackers: https://hostfiles.frogeye.fr/firstparty-trackers-hosts.txt

To add or remove a source, edit `SOURCES` in `compile_blocklist.py`;
the next scheduled compile picks it up.
