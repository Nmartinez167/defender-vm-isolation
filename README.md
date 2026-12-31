<div align="center">

# 🔒 Onboarding and Isolating a VM with Microsoft Defender for Endpoint

**Getting a Windows 11 VM reporting to Defender, then cutting it off from the network and proving it with a live ping.**

<img src="https://img.shields.io/badge/Defender_for_Endpoint-0078D4?style=for-the-badge&logo=microsoft&logoColor=white" alt="Microsoft Defender for Endpoint" />
<img src="https://img.shields.io/badge/Microsoft_Azure-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Azure" />
<img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows" />
<img src="https://img.shields.io/badge/PowerShell-5391FE?style=for-the-badge&logo=powershell&logoColor=white" alt="PowerShell" />

</div>

---

## 📌 Overview

When a computer is compromised, one of the first jobs is to stop the problem from spreading. But you can only contain a device you can see and manage.

In this lab I first **onboarded** an Azure VM to Microsoft Defender for Endpoint and confirmed it was sending data. Then I used **device isolation** to contain it without shutting it down or touching it in person.

To prove the isolation worked, I pinged the VM from my own computer before, during and after.

Then I collected an **investigation package** from the VM and found something I hadn't planned for: **a real password-guessing attack from the internet, which stopped the second I isolated the machine.** [Jump to the findings](#finding-1-a-real-attack-from-the-internet).

| | |
| :-- | :-- |
| 🎯 **Goal** | Onboard a VM, contain it remotely, confirm it is cut off, restore it, then investigate what happened |
| 🧪 **Test** | Continuous ping from my own computer, outside Azure |
| 🧰 **Tools** | Defender for Endpoint, Azure VM, Microsoft Sentinel, network security groups, Windows Firewall, PowerShell, KQL |

---

## 🧠 Why Containment Matters

This lab covers the containment step of the incident response life cycle in **NIST SP 800-61 Rev. 2**:

```mermaid
flowchart LR
    A["Preparation"] --> B["Detection<br/>& Analysis"] --> C["Containment, Eradication<br/>& Recovery"] --> D["Post-Incident<br/>Activity"]
    classDef step fill:#0d1117,stroke:#0078D4,stroke-width:2px,color:#ffffff;
    classDef focus fill:#0078D4,stroke:#ffffff,stroke-width:3px,color:#ffffff;
    class A,B,D step;
    class C focus;
```

Isolation blocks the device's normal network traffic but keeps its connection to the Defender service. That matters for two reasons:

- 🔎 **The investigation can continue,** because the device keeps sending security data.
- 🔓 **It can be undone remotely,** because Defender can still tell the device to reconnect.

Unplugging the network cable or shutting the machine down would lose both.

---

## 🗺️ Lab Setup

```mermaid
flowchart LR
    PC["💻 My computer"] -->|"continuous ping"| NSG["🛡️ Network<br/>security group"] --> VM["🖥️ Azure VM"]
    VM <-->|"stays open during isolation"| MDE["☁️ Defender for<br/>Endpoint"]
    ME["👤 Me"] -->|"isolate / release"| MDE
```

> [!WARNING]
> This lab turns off the Windows Firewall and exposes the VM to the internet on purpose. Only do this on a disposable lab VM, and close it back up afterward ([see Cleaning Up](#cleaning-up)).

---

## 📡 Part 1: Onboarding the VM

### Opening the Onboarding Page

In the Defender portal, I went to the **Endpoint security** settings, opened **Onboarding** under Device management and chose **Windows** as the operating system.

<p align="center">
  <img width="800" alt="Defender portal Endpoint security settings with the Onboarding page open and Windows selected" src="part1-onboarding-page.png" />
  <br />
  <sub><i>The Onboarding page in the Defender portal.</i></sub>
</p>

### Running the Onboarding Script

I used the **local script** method, which is meant for onboarding one machine at a time. On the VM, I extracted the onboarding package and ran `WindowsDefenderATPLocalOnboardingScript.cmd`.

Windows warned me that the publisher couldn't be verified, because the script isn't digitally signed. That warning is worth stopping for. I continued because I knew what the script was for: onboarding this VM to my lab's Defender environment.

<p align="center">
  <img width="800" alt="Windows security warning for the unsigned Defender onboarding script" src="part1-script-warning.png" />
  <br />
  <sub><i>The security warning before running the script.</i></sub>
</p>

The script then asked me to confirm before making any changes:

<p align="center">
  <img width="800" alt="Defender for Endpoint onboarding script asking for confirmation" src="part1-onboarding-script.png" />
  <br />
  <sub><i>The script says a device can take 5 to 30 minutes to appear in the portal.</i></sub>
</p>

> **At a larger scale:** the script itself says not to use it for big deployments. For many devices, I'd use a tool such as Intune or Group Policy instead.

### Confirming the VM Is Reporting

Running the onboarding step doesn't prove it worked, so I looked for the VM in **Advanced hunting** using KQL:

```kql
DeviceInfo
| where DeviceName contains "nelson-mde-test"
```

<p align="center">
  <img width="800" alt="DeviceInfo query returning one record for nelson-mde-test" src="part1-device-info.png" />
  <br />
  <sub><i>One result: Defender recorded the VM at 9:39:54 AM.</i></sub>
</p>

Opening the device from the results showed what Defender knew about it: a Windows 11 workstation (25H2) in a workgroup, with no known risks.

<p align="center">
  <img width="560" alt="Device details for nelson-mde-test showing Windows 11 and no known risks" src="part1-device-details.png" />
  <br />
  <sub><i>Device details in the Defender portal.</i></sub>
</p>

### Confirming Activity Logs Are Arriving

A device can be listed without sending useful logs. I checked for process activity as well:

```kql
DeviceProcessEvents
| where DeviceName contains "nelson-mde-test"
```

<p align="center">
  <img width="800" alt="DeviceProcessEvents query returning 72 process events from nelson-mde-test" src="part1-process-events.png" />
  <br />
  <sub><i>72 process events from the VM, including PowerShell activity.</i></sub>
</p>

✅ **Confirmed:** the VM was onboarded and sending activity logs, so it was ready to be managed remotely.

---

## 🔒 Part 2: Isolating the VM

### Step 1: Turn Off the Windows Firewall

Windows Firewall blocks incoming pings by default, so I turned it off on the VM for the Domain, Private and Public profiles using `wf.msc`.

The VM's Security log recorded the change at **9:54:11 AM**, with one event (ID 4950) for each of the three profiles.

This command shows the state of all three profiles. `Enabled` should be `False` for each one:

```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled
```

### Step 2: Allow the Ping Through the Network Security Group

A ping has to pass every network security group (NSG) between the internet and the VM. This VM had an NSG called `mdengs` attached to its network interface, so I added an inbound rule that allows everything.

<p align="center">
  <img width="800" alt="NSG inbound rules with an allow-all rule at priority 100 above the default deny rule" src="step2-nsg-rules.png" />
  <br />
  <sub><i>The allow-all rule, clearly named <code>dangerallowallinbound</code>.</i></sub>
</p>

**Why it works:** Azure checks rules from the lowest priority number up and stops at the first match. My rule is at `100`, so it applies before the default `DenyAllInBound` rule at `65500`.

### Step 3: Start a Continuous Ping

From my own computer, I started a ping that keeps running until I stop it:

```powershell
ping <VM-PUBLIC-IP> -t
```

<p align="center">
  <img width="700" alt="Continuous ping getting steady replies from the VM" src="step3-ping-replies.png" />
  <br />
  <sub><i>Before isolation: steady replies, most in under 50 ms.</i></sub>
</p>

This was my baseline. The VM could be reached from the internet, so any change after this point would come from the isolation.

### Step 4: Isolate the VM

In the Defender portal, I opened **Assets > Devices**, selected `nelson-mde-test` and chose **Isolate Device** from the three-dot menu. It's important to check the device name here, because isolating the wrong computer would cut off someone else.

<p align="center">
  <img width="800" alt="Defender device menu for nelson-mde-test with Isolate Device circled" src="step4-isolate-device.png" />
  <br />
  <sub><i>Choosing Isolate Device for the VM.</i></sub>
</p>

The Action center recorded the request at **10:33:36 AM** and showed the isolation as applied within the same minute:

<p align="center">
  <img width="600" alt="Action center showing device isolation configuration applied" src="step4-isolation-applied.png" />
  <br />
  <sub><i>Isolation submitted at 10:33:36 AM and applied.</i></sub>
</p>

At the same time, my ping went from steady replies to nothing:

<p align="center">
  <img width="700" alt="Ping replies changing to Request timed out after the VM was isolated" src="step4-ping-stopped.png" />
  <br />
  <sub><i>The moment the VM was cut off from the network.</i></sub>
</p>

✅ **Confirmed:** the VM was contained. It stopped answering pings once the isolation was applied.

### Step 5: Release the VM

Once isolation had finished, I chose **Release from isolation** in the same menu and pinged the VM again.

<p align="center">
  <img width="700" alt="Ping getting steady replies from the VM again after release" src="step5-ping-resumed.png" />
  <br />
  <sub><i>After release: the VM is answering again.</i></sub>
</p>

✅ **Confirmed:** the VM was back on the network, without anyone touching it in person.

### Cleaning Up

A VM set up this way shouldn't stay exposed. To close it back up, turn the firewall on again and delete the `dangerallowallinbound` rule from the NSG:

```powershell
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True
```

---

## 🔎 Part 3: Investigating the VM

The next day, I used **Collect Investigation Package** in Defender to pull evidence from the VM. It gathers logs, running processes, network connections, startup items, scheduled tasks and program history into one file.

I haven't published the package itself because it contains private details about the machine. All times below are US Central.

### Finding 1: A Real Attack From the Internet

The Security log showed **2,048 failed logons from a single outside address** (`115.245.191.x`). Someone was trying to guess their way in over the network while the VM was exposed.

<p align="center">
  <img width="800" alt="Bar chart of failed logons per 5 minutes: steady attempts from 10:08 AM, none while the VM was isolated, then more from 10:58 AM until 11:40 AM" src="part3-attack-timeline.png" />
  <br />
  <sub><i>2,048 failed logons, with a gap while the VM was isolated.</i></sub>
</p>

**The gap in the middle is the isolation.** The attack stopped when I isolated the VM and picked up again after I released it:

| Time | What happened |
| :-: | :-- |
| 9:54:11 AM | I turned off the Windows Firewall for the lab |
| 10:08:40 AM | First failed logon, **less than 15 minutes later** |
| 10:33:36 AM | 🔒 I submitted the isolation. The attacker's last attempt was in the **same second** |
| 10:33:56 AM | The network logon behind my own Bastion connection ended |
| 10:33 to 10:58 AM | 🟢 **No attempts for almost 25 minutes** |
| 10:58:27 AM | 🔴 The attempts started again after the release |

**Did they get in?** I found no sign of it:

- Every attempt failed because the username didn't exist (code `0xC0000064`). They tried names like `Administrator`, `admin` and `User`.
- Three anonymous connections from the same address were accepted, but these don't log in to a user account.
- Every successful logon to my account came from an internal address, through Azure Bastion.

This command counts the failed logons in the exported log by address:

```powershell
Get-WinEvent -FilterHashtable @{ Path = '.\Security.evtx'; Id = 4625 } |
    ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object Name -eq 'IpAddress' } |
    Group-Object '#text' | Sort-Object Count -Descending | Select-Object Count, Name
```

**Checking it in Defender**

I then searched Defender's own logs for the same attack:

```kql
DeviceLogonEvents
| where DeviceName =~ "nelson-mde-test"
| where Timestamp between (datetime(2026-12-27 15:00:00) .. datetime(2026-12-27 18:00:00))
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| summarize Attempts = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Usernames = make_set(AccountName) by RemoteIP
| sort by Attempts desc
```

<p align="center">
  <img width="800" alt="Defender advanced hunting result showing 100 failed logons from one address, first seen at 10:08:40 AM" src="part3-defender-logon-query.png" />
  <br />
  <sub><i>The only address with failed logons in the results, first seen at 10:08:40 AM.</i></sub>
</p>

Defender showed the same address, matching usernames and the same start time, down to the second. But it recorded only **100 attempts**, ending at 10:16:13 AM, while the Windows log had **2,048**, ending at 11:40:31 AM.

**What I learned:** Defender was enough to spot the attack, but not to measure it. For the full picture, I needed the Windows log from the investigation package.

### Finding 2: Tor Browser Had Been Used

The package also showed Tor Browser on the VM, which ties into my [Tor threat hunt](https://github.com/Nmartinez167/threat-hunting-scenario-tor). Windows keeps traces of programs that have run, even after they are closed:

| Time | Evidence | Where it was recorded |
| :-: | :-- | :-- |
| 11:04:35 AM | Tor Browser 16.0.4 installer run from the Downloads folder | Prefetch |
| 11:05:06 AM | Tor Browser first opened from the Desktop | Prefetch |
| 11:40:07 AM | Last recorded Tor Browser activity | Registry (BAM) |

It wasn't running when I collected the package the next day. This evidence proves the browser was opened, but not which sites were visited or whether it connected to the Tor network.

### What the Investigation Added

The ping showed me the VM was unreachable. The logs showed why that matters: isolation cut off a real attacker, not just my test.

---

## 🌍 Part 4: Mapping Logons and Connections

### Inbound: Who Is Trying to Log In

Part 3 looked at one attacker on one VM. This Microsoft Sentinel workbook asks the bigger question: **where in the world are logon attempts coming from, and did any succeed?**

📄 **[Get the workbook](logon-origins-workbook.json)**

| Part of the workbook | What it shows |
| :-- | :-- |
| **World map** | One bubble per outside address. Bigger and redder means more attempts, and the label shows how many succeeded |
| **Table** | The same addresses with successes, failures, devices targeted and account names tried |
| **Time range** | From the last hour up to the last 30 days |

**How the query works**

This is a shortened version of the query behind the map:

```kql
DeviceLogonEvents
| where RemoteIPType == "Public" and isnotempty(RemoteIP)
| where LogonType in ("Network", "RemoteInteractive")
| extend geo = geo_info_from_ip_address(RemoteIP)
| summarize Attempts  = count(),
            Successes = countif(ActionType == "LogonSuccess"),
            Failures  = countif(ActionType == "LogonFailed")
         by RemoteIP, Country = tostring(geo.country), City = tostring(geo.city)
| order by Successes desc, Attempts desc
```

1. **Keep only internet addresses,** so internal logons don't clutter the map.
2. **Keep only remote logons,** meaning network and Remote Desktop.
3. **Look up the location** of each address.
4. **Count successes and failures separately,** and list successes first.

**What to look for:** a big bubble full of failures is noisy, but a **success from an unexpected country** is the one to investigate first.

**Keep in mind:**

- Locations are approximate, and an attacker can hide behind a VPN or someone else's computer.
- The counts can be low. In Part 3, Defender recorded 100 of the 2,048 failed logons.

### Outbound: Where the VM Connected

The first workbook looks at who is trying to get **in**. This one looks at where `nelson-mde-test` connected **out** to. That matters because a compromised computer often contacts its attacker, and that traffic leaves from the inside.

📄 **[Get the outbound workbook](outbound-connections-workbook.json)**

<p align="center">
  <img width="800" alt="Map of outbound connections from nelson-mde-test, with most bubbles in the United States and a smaller group in Europe" src="part4-outbound-map.png" />
  <br />
  <sub><i>30 days of outbound connections from one VM. Bigger and redder means more connections.</i></sub>
</p>

Most connections went to the **United States**, with a smaller group in **Europe** and a few in **Asia**, outside this view.

**A big bubble isn't automatically a bad one.** The busiest addresses show up as plain IP addresses because Defender had no web address for them. My filter works on web addresses, so it can't remove Microsoft traffic that doesn't have one. To judge a connection, I check which program made it.

The table under the map answers that. It lists each address with the programs that connected to it, the ports used and when it was first and last seen:

<p align="center">
  <img width="800" alt="Table of outside addresses with country, connection count and the programs that connected, including msedge.exe, onedrive.exe and svchost.exe" src="part4-outbound-table.png" />
  <br />
  <sub><i>Part of the table. The program names here are ones normally seen on Windows.</i></sub>
</p>

These rows list names such as `msedge.exe`, `onedrive.exe` and `svchost.exe`, which are normal on a Windows computer. A familiar name isn't proof on its own, because malware can copy it, but it helps decide what to check first.

This is the core of the query:

```kql
DeviceNetworkEvents
| where DeviceName =~ "nelson-mde-test"
| where ActionType !startswith "Inbound"
| where RemoteIPType == "Public" and isnotempty(RemoteIP)
| extend Host = extract(@"^(?:[a-z]+://)?([^/:?]+)", 1, tolower(RemoteUrl))
| where not(Host matches regex @"(^|\.)(microsoft|windows|windowsupdate|azure|office|msftncsi)\.com$")
```

- **One VM only.** The workspace is shared, so without the device filter the map shows every computer in it.
- **No inbound connections.** Otherwise, someone attacking the VM could look like a place it connected to.
- **Less noise.** Common Microsoft traffic is removed by checking the actual domain, so a lookalike such as `evilmicrosoft.com` would still show up.

**What to look for:** programs that shouldn't be there. On this VM, that means `tor.exe`. I searched for it by name in Defender and found four outside addresses:

<p align="center">
  <img width="800" alt="Addresses tor.exe connected to: two in the United States on ports 443 and 9001, and one in the Netherlands on port 443" src="part4-tor-connections.png" />
  <br />
  <sub><i>Three of the four addresses that Tor contacted.</i></sub>
</p>

Each one shows just **one connection** here, so on the map they would be tiny bubbles next to the busy ones. That's why I check the program name and not only the size of the bubble. The full story is in my [Tor threat hunt](https://github.com/Nmartinez167/threat-hunting-scenario-tor).

### Outbound: How Much Data Left

Counting connections doesn't show how much was sent, and stolen data has to leave somehow. This map uses Azure flow logs to show **how much data** `nelson-mde-test` sent to each location over 7 days.

📄 **[Get the data workbook](data-sent-workbook.json)**

<p align="center">
  <img width="800" alt="Map of data sent out by nelson-mde-test, with one large red bubble in Virginia and small green bubbles in the United States, Europe and India" src="part4-data-sent-map.png" />
  <br />
  <sub><i>Bigger and redder means more data sent. Totals are in bytes.</i></sub>
</p>

Two things needed an explanation: the **large bubble in Virginia** (about 73 MB) and the **small one in India**, because it was unexpected. I matched the flow logs with Defender's records to see which programs were responsible:

<p align="center">
  <img width="800" alt="Addresses with country, kilobytes sent, flow type and program. The Virginia and India addresses are AzurePublic, and one Luxembourg address is ExternalPublic" src="part4-data-sent-table.png" />
  <br />
  <sub><i>Five of the seven results.</i></sub>
</p>

| Destination | What I found |
| :-- | :-- |
| 🇺🇸 **Virginia** | The two addresses shown belong to Microsoft Azure and were contacted by `sensesampleuploader.exe`, part of Defender for Endpoint. The busiest address, `20.10.127.197`, is a direct neighbor but isn't in this screenshot |
| 🇮🇳 **India** | Two Microsoft Azure addresses, contacted by programs that come with Windows. Only about 78 KB in total |
| 🇱🇺 **Luxembourg** | About 4 MB sent by `svchost.exe` to an address outside Azure, so I looked closer. It was **Windows Update** |

**How I solved Luxembourg:** `svchost.exe` is a normal Windows program, but it runs many different services, so the name alone doesn't explain much. Defender had no web address for the first connection I opened, so I checked the extra details it saves for web traffic:

```kql
DeviceNetworkEvents
| where DeviceName =~ "nelson-mde-test"
| where RemoteIP == "109.61.38.38"
| extend Host = tostring(parse_json(AdditionalFields).host)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)
         by ActionType, RemoteUrl, Host
```

<p align="center">
  <img width="700" alt="Defender record showing the VM requested download.windowsupdate.com from the Luxembourg address" src="part4-windows-update.png" />
  <br />
  <sub><i>The site was <code>download.windowsupdate.com</code>.</i></sub>
</p>

**Result:** all three look like normal Microsoft traffic, based on the rows I checked.

The key part of the query splits up the flow log's address field, which packs seven values together:

```kql
NTANetAnalytics
| where SubType == "FlowLog"
| where SrcVm has "nelson-mde-test" and isnotempty(DestPublicIps)
| mv-expand Entry = split(DestPublicIps, " ") to typeof(string)
| extend Parts = split(Entry, "|")
| extend PublicIp = tostring(Parts[0]),
         BytesOut = tolong(Parts[5]),
         BytesIn  = tolong(Parts[6])
```

**Keep in mind:** the map adds together addresses at the same location but labels the bubble with only one of them. The table is the better place to judge a single address.

<details>
<summary><b>How to use the workbooks</b></summary>
<br />

You need a Sentinel workspace that receives the `DeviceLogonEvents` and `DeviceNetworkEvents` tables from Defender. The data workbook also needs `NTANetAnalytics`, which comes from virtual network flow logs with traffic analytics turned on.

1. Replace `<subscription-id>`, `<resource-group>` and `<workspace-name>` in the file with your own. I removed the originals. For the two outbound workbooks, change the device name too.
2. In Microsoft Sentinel, open **Workbooks** and add a new workbook.
3. Choose **Edit**, then open the **Advanced Editor** (`</>`).
4. Paste in the file, then choose **Apply** and save.

</details>

---

## 📊 Results

| Stage | Ping from my computer | Attacker's logon attempts |
| :-- | :-- | :-- |
| Before isolation | 🟢 Steady replies | 🔴 528 |
| Isolated (10:33:36 AM) | 🔴 Request timed out | 🟢 None |
| After release | 🟢 Steady replies | 🔴 1,520 |

---

## 💡 What I'd Do Differently in Production

- **Keep the firewall on.** A single rule allowing ping from one address would have been enough for this test.
- **Never allow all inbound traffic.** This VM was under attack within 15 minutes of its firewall going off. NSG rules should be limited to the sources and ports that are needed.
- **Check what the device does before isolating it.** Isolating a laptop affects one person, but isolating a domain controller can affect everyone.
- **Investigate before releasing.** A real device should only be reconnected after the threat is confirmed gone.

---

## 🎯 Skills Demonstrated

- Onboarding a device to Microsoft Defender for Endpoint and verifying its logs with KQL
- Containing and restoring an endpoint with Microsoft Defender for Endpoint
- Investigating Windows Security logs to identify a password-guessing attack and check whether it succeeded
- Building a timeline from several sources of evidence
- Applying the NIST incident response life cycle to a hands-on scenario
- Troubleshooting connectivity through Windows Firewall and Azure NSGs
- Testing a security control and recording evidence that it worked
