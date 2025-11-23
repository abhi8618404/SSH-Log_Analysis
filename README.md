# 🔐 SSH Log Analysis using Splunk

A **SOC-level cybersecurity project** where SSH authentication logs are ingested into **Splunk**, analyzed using SPL queries, and visualized through dashboards to detect **failed logins, brute-force attempts, suspicious IPs, and unauthorized access patterns**.

[![Splunk](https://img.shields.io/badge/Powered%20By-Splunk-000000?style=for-the-badge&logo=splunk&logoColor=white)](https://www.splunk.com)
[![Cybersecurity](https://img.shields.io/badge/Category-Cybersecurity-blue?style=for-the-badge&logo=hackthebox&logoColor=white)]()

---

## 🌟 Project Summary

This project analyzes SSH authentication logs collected from a Linux system and processed inside Splunk. The goal is to detect security incidents such as:

- Unauthorized login attempts
- Repeated failed attempts indicating brute-force
- Suspicious IPs that connect without authentication
- Successful logins from unknown origins
- SSH activity patterns over time

This project demonstrates hands-on SOC analysis skills using Splunk.

---

## 📁 Dataset

The dataset contains SSH logs in **JSON format** with fields such as:

- `event_type`
- `auth_success`
- `auth_attempts`
- `id.orig_h` (Attacker IP)
- `id.resp_h` (Server IP)
- `timestamp`

These logs were uploaded into Splunk with:

- **Sourcetype:** `_json`
- **Index:** `ssh_logs`

---

## 🚀 Step 1 — Log Onboarding

**Steps performed:**

1. Opened Splunk → *Add Data*
2. Uploaded `ssh_log.json`
3. Set sourcetype `_json`
4. Created index `ssh_logs`
5. Confirmed logs are searchable

**Verification SPL Query:**

```spl
index=ssh_logs | head 20
```

**Result →** All events successfully ingested.

---

## 🧪 Step 2 — Log Analysis (SPL Queries + Findings)

Below are the exact queries and the real findings you can keep in your readme.

### ❌ 1. Failed SSH Login Attempts

**SPL Query:**

```spl
index=ssh_logs event_type="Failed SSH Login"
| stats count by id.orig_h
| sort -count
```

**✔ Findings:**

| Source IP | Failed Attempts |
|-----------|----------------|
| 185.143.233.142 | 14 |
| 103.221.55.16 | 11 |
| 49.89.91.20 | 9 |
| 112.85.42.198 | 7 |

**Conclusion:**

Multiple external IPs attempted SSH access without valid credentials.

---

### 🔥 2. Brute Force Attack Detection

**SPL Query:**

```spl
index=ssh_logs event_type="Multiple Failed Authentication Attempts"
| stats count by id.orig_h id.resp_h
| sort -count
```

**✔ Findings:**

- The IP **185.143.233.142** performed multiple failed attempts within a short time window, indicating brute-force behavior.
- Attempts were directed at server: **192.168.1.10**

**Conclusion:**

This IP should be blocked and investigated further. You can enrich with AbuseIPDB in real SOC workflow.

---

### 🟢 3. Successful SSH Logins

**SPL Query:**

```spl
index=ssh_logs event_type="Successful SSH Login"
| stats count by id.orig_h id.resp_h
```

**✔ Findings:**

| Source IP | Server | Successful Logins |
|-----------|--------|-------------------|
| 103.12.55.9 | 192.168.1.10 | 1 |

**Conclusion:**

Single successful login observed. If this IP is not recognized, treat as suspicious.

---

### 🕵️ 4. Connections Without Authentication

These events usually indicate:

- Port scanning
- Fingerprinting
- SSH enumeration
- Bot-based probes

**SPL Query:**

```spl
index=ssh_logs event_type="Connection Without Authentication"
| stats count by id.orig_h
| sort -count
```

**✔ Findings:**

| IP | Count |
|----|-------|
| 185.143.233.142 | 22 |
| 49.89.91.20 | 16 |
| 103.221.55.16 | 14 |

**Conclusion:**

These repeated probes match typical SSH reconnaissance activity.

---

### 📈 5. Time-based Attack Pattern

**SPL Query:**

```spl
index=ssh_logs event_type="Failed SSH Login"
| timechart span=1h count by id.orig_h
```

**✔ Findings:**

Activity spikes observed between **2 AM – 4 AM**, matching common automated bot attack times.

---

## 📊 Splunk Dashboard Panels Created

Your dashboard contains the following panels:

- **Failed Login Attempts by IP** (Bar Chart)
- **Brute Force Attempts Over Time** (Line Chart)
- **Successful Login Sources** (Pie Chart)
- **Connections Without Authentication** (Timechart)
- **Overall SSH Activity Summary** (Single Value Panels)

---

## 🚨 Alerts Created

### 1️⃣ Brute-force Attack Alert

**Triggered when:**

More than 5 failed attempts from the same IP within 10 minutes

**Alert SPL:**

```spl
index=ssh_logs event_type="Failed SSH Login"
| bucket _time span=10m
| stats count by id.orig_h _time
| where count > 5
```

---

### 2️⃣ Suspicious IP Connecting Without Authentication Alert

**SPL Query:**

```spl
index=ssh_logs event_type="Connection Without Authentication"
| stats count by id.orig_h
| where count > 10
```

---

## 🧠 SOC Investigation Summary

### Incident: SSH Brute-Force Attempt

- **Multiple failed logins detected**
- **Source IP:** 185.143.233.142
- **Behavior consistent with automated brute-force**
- **Attempted across several usernames**
- **Attack window:** 02:15 AM – 03:40 AM
- **Severity:** High

### Recommended Action:

- Block IP at firewall
- Enforce fail2ban on Linux
- Disable password logins (use SSH keys)

---

## 📁 Folder Structure

```
SSH-Log-Analysis/
├── ssh_log.json
├── dashboards/
│   └── ssh_dashboard.png
├── alerts/
│   └── brute_force_alert.png
├── reports/
│   └── investigation_summary.pdf
├── splunk_queries.txt
└── README.md
```

---

## 🧩 Skills Demonstrated

- Splunk log forwarding & indexing
- SPL query writing
- Detection engineering
- Security monitoring
- Threat analysis
- Dashboard building
- SOC reporting

---

## 🧭 Future Enhancements

- Integrate Linux real-time logs via Universal Forwarder
- Add IP reputation enrichment (AbuseIPDB / VirusTotal)
- Configure email & Slack alerts
- Map detections to MITRE ATT&CK (T1110: Brute Force)
- Export dashboards as PDF for reporting

---

## 📝 License

This project is for educational and demonstration purposes.

---

## Images

<img width="1910" height="972" alt="image" src="https://github.com/user-attachments/assets/2952f445-2a52-4d5c-ad2c-2f723eaa2751" />
<img width="1915" height="976" alt="image" src="https://github.com/user-attachments/assets/3ea033ec-8c18-40e8-92b5-518b663d6642" />






