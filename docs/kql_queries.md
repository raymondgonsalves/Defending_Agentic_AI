# KQL query ideas (Azure Log Analytics)

These are **starter patterns** you can adapt to your environment. The point is to show how this repo plugs into Azure telemetry.

> You will need to adjust table names based on your data source (e.g., Microsoft Sentinel tables, Defender tables, custom logs).

---

## 1) Password spray / burst logons (concept)

Look for many distinct usernames attempted from a single IP in a short window:

```kusto
// PSEUDO / TEMPLATE — adjust to your schema
SecurityEvent
| where TimeGenerated > ago(1h)
| where EventID in (4625)  // failed logon (Windows)
| summarize
    Attempts = count(),
    DistinctUsers = dcount(TargetUserName),
    SampleUsers = make_set(TargetUserName, 10)
  by IpAddress, bin(TimeGenerated, 5m)
| where DistinctUsers >= 10 and Attempts >= 25
| order by TimeGenerated desc
```

**SOC L2 next steps**
- check for any successful logons for those users
- correlate host/process/network telemetry
- look for geo anomalies and impossible travel
- escalate if success + lateral movement indicators exist

---

## 2) New admin group membership (concept)

```kusto
// TEMPLATE — adjust Event IDs / table
SecurityEvent
| where TimeGenerated > ago(24h)
| where EventID in (4728, 4732, 4756) // added to group
| project TimeGenerated, Account, TargetUserName, GroupName, Computer
| order by TimeGenerated desc
```

---

## 3) Rare outbound destinations (concept)

```kusto
// TEMPLATE — adjust to your network telemetry table
DeviceNetworkEvents
| where TimeGenerated > ago(1h)
| where ActionType == "ConnectionSuccess"
| summarize Conn=count() by RemoteUrl, RemoteIP
| join kind=leftanti (
    DeviceNetworkEvents
    | where TimeGenerated between (ago(14d) .. ago(1h))
    | summarize by RemoteUrl, RemoteIP
) on RemoteUrl, RemoteIP
| order by Conn desc
```

---

## Output formatting tip

Whatever query you use, aim to produce a JSON “finding seed” with:
- timeframe
- entity (user/device/ip)
- counts (attempts/distinct users)
- 3–10 representative samples

That’s the sweet spot for L2 triage + summarization.
