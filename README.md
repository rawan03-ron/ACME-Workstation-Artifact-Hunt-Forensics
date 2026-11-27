# 🕵️‍♀️ Digital Forensics Investigation Report: Case `ACME-2025-11`

**Lead Investigator:** Rawan Nasif Mahmoud Samrin  
**Program:** NCSC — Masar Cybersecurity Training (Digital Forensics & Incident Response)  
**Forensic Suite:** `Autopsy 4.14.0` (The Sleuth Kit)  
**Evidence Source:** Windows Workstation Disk Image (`Evidence-test.E01` — Profile `C:\Users\test`)  
**Classification:** `TLP:WHITE` — Educational & Forensic Portfolio Case Study  

---

## 1. Chain of Custody & Investigation Scope

* **Forensic Integrity & Acquisition:** The disk image (`Evidence-test.E01`) was received, cryptographically hashed upon ingest (`MD5 / SHA-256`) to verify bit-level integrity, and examined exclusively on a verified working forensic copy inside **Autopsy `4.14.0`**.
* **Investigation Scope:** Examination focused on the `C:\Users\test` user profile and core Windows system artifacts—including the NTFS Master File Table (`$MFT`), Registry hives (`SYSTEM`, `SOFTWARE`, `NTUSER.DAT`), Windows `Prefetch`, `Scheduled Tasks`, `Startup` directories, and NTFS `Alternate Data Streams (ADS)`.

---

## 2. Reconciled Narrative Timeline (`UTC`)

By cross-correlating `$MFT` (`$STANDARD_INFORMATION` vs. `$FILE_NAME`), Windows Prefetch (`.pf`), `UserAssist` registry execution counts, and shortcut (`LNK`) metadata, the intrusion lifecycle was reconstructed in `UTC`:

| Time (`UTC`) | Attack Stage | Forensic Reconstruction & Artifact Evidence |
| :---: | :--- | :--- |
| **`09:11:00`** | **Delivery** | Phishing email `Invoice_forward.eml` (`From: accounts@billing-portal[.]care`) delivered to `sam.k@acme.local` with `Authentication-Results: spf=fail; dmarc=none`. |
| **`09:14:22`** | **Execution** | Macro-enabled attachment `Invoice_Oct-2025.docm` opened; shortcut created in `RecentDocs` and `WINWORD.EXE` Prefetch execution count incremented. |
| **`09:14:30`** | **Web Origin (`MOTW`)** | `Zone.Identifier` (`Mark of the Web`) confirms `Invoice_Oct-2025.docm` originated from an external Internet source (`ZoneId=3`). |
| **`09:15:05`** | **Temp Staging** | Malicious PowerShell script `hr.ps1` dropped in `C:\Users\test\AppData\Local\Temp\`; `$MFT` timestamps verified consistent with no timestomping detected. |
| **`09:15:30`** | **Persistence** | `SchTasks.exe` invoked to register scheduled task `HRUpdate`, alongside `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` and `Startup\HRSync.lnk` inspection. |
| **`09:20:12`** | **Defense Evasion** | Adversary concealed tracking payload inside an NTFS Alternate Data Stream (`updater.exe:note.txt`) inside the `Temp` directory. |
| **`09:25:45`** | **Credential Access** | PowerShell `ConsoleHost_history.txt` and file access timestamps confirm manual enumeration of `.ssh` (`id_rsa`) and `.git-credentials`. |

---

## 3. Detailed Flag Sheet & Visual Forensic Evidence

| Lifecycle Stage | Recovered Flag Token | Forensic Artifact Source |
| :--- | :--- | :--- |
| **Delivery** | `FLAG{EML_HDR_92A}` | `Invoice_forward.eml` (`X-Tracking` email header) |
| **Execution** | `FLAG{PS_SCRIPT_ANCHOR_7F}` | `C:\Users\test\AppData\Local\Temp\hr.ps1` (Script body) |
| **Persistence** | `FLAG{TASK_XML_F2A}` | `C:\ProgramData\TasksExport\HRUpdate.xml` (XML comment/args) |
| **Defense Evasion** | `FLAG{ADS_TAG_55E}` | `C:\Users\test\AppData\Local\Temp\updater.exe:note.txt` (NTFS ADS) |
| **Credential Access** | `FLAG{SSH_KEYPLACEHOLDER_19}` | `C:\Users\test\.ssh\id_rsa` (OpenSSH Private Key) |
| **Exfiltration / SCM** | `FLAG{GIT_TOKEN_4B3}` | `C:\Users\test\.git-credentials` (Plaintext Git token) |

### 3.1 Delivery & Execution Artifacts
* **Phishing Header (`FLAG{EML_HDR_92A}`):** Extracted from `Message:Raw-Header:X-Tracking` inside `Invoice_forward.eml`.
* **Staged PowerShell Payload (`FLAG{PS_SCRIPT_ANCHOR_7F}`):** Found in `hr.ps1`, configured to log execution activity to `C:\Temp\hr.log`.

<p align="center">
  <img src="images/01-phishing-email-header-flag.png" alt="Phishing Email Header Evidence" width="850" />
</p>
<p align="center">
  <img src="images/02-powershell-staging-script.png" alt="Staged PowerShell Script Evidence" width="850" />
</p>

### 3.2 Persistence & Defense Evasion (`NTFS ADS`)
* **Scheduled Task Persistence (`FLAG{TASK_XML_F2A}`):** Inspected `HRUpdate.xml` and `C:\Windows\System32\Tasks\HRUpdate`, alongside `UserAssist` counts (`WINWORD.EXE` and `powershell.exe`) and `\Start Menu\Programs\Startup\HRSync.lnk`.
  * **Verbatim Persistence Command:**
    ```powershell
    powershell.exe -ExecutionPolicy Bypass -File "C:\Users\test\AppData\Local\Temp\hr.ps1"
    ```
* **NTFS Alternate Data Stream (`FLAG{ADS_TAG_55E}`):** Uncovered hidden stream `:note.txt` attached to `updater.exe` inside `AppData\Local\Temp`.

<p align="center">
  <img src="images/03-scheduled-task-persistence.png" alt="Scheduled Task XML Persistence" width="850" />
</p>
<p align="center">
  <img src="images/04-ntfs-ads-evasion.png" alt="NTFS Alternate Data Stream Evasion" width="850" />
</p>

### 3.3 Compromised Developer Credentials
* **OpenSSH Private Key (`FLAG{SSH_KEYPLACEHOLDER_19}`):** Located inside `C:\Users\test\.ssh\id_rsa`.
* **Plaintext Git Credentials (`FLAG{GIT_TOKEN_4B3}`):** Exposed inside `.git-credentials` (`https://sam.k:FLAG{GIT_TOKEN_4B3}@git.example.local/acme/repo.git`).

<p align="center">
  <img src="images/05-ssh-private-key-theft.png" alt="Compromised SSH Private Key" width="850" />
</p>
<p align="center">
  <img src="images/06-git-credentials-token.png" alt="Plaintext Git Credentials Token" width="850" />
</p>

---

## 4. Indicators of Compromise (IoC) Table

| Artifact Type | File Path / Stream | Timestamp (`UTC`) | Context | Confidence |
| :--- | :--- | :---: | :---: | :---: |
| **Phishing Email** | `C:\Users\test\Documents\Emails\Invoice_forward.eml` | `09:11:00` | Delivery | **High** |
| **Malicious Document** | `C:\Users\test\Downloads\Invoice_Oct-2025.docm` | `09:14:22` | Delivery / Execution | **High** |
| **PowerShell Script** | `C:\Users\test\AppData\Local\Temp\hr.ps1` | `09:15:05` | Execution | **High** |
| **Prefetch Trace** | `C:\Windows\Prefetch\POWERSHELL.EXE-*.pf` | `09:15:05` | Execution | **High** |
| **Scheduled Task XML** | `C:\ProgramData\TasksExport\HRUpdate.xml` | `09:15:30` | Persistence | **High** |
| **Startup Shortcut** | `...\Start Menu\Programs\Startup\HRSync.lnk` | `09:15:30` | Persistence | **High** |
| **NTFS ADS Stream** | `C:\Users\test\AppData\Local\Temp\updater.exe:note.txt` | `09:20:12` | Defense Evasion | **High** |
| **Credential Stores** | `C:\Users\test\.ssh\id_rsa` & `\.git-credentials` | `09:25:45` | Data-at-Risk | **High** |

---

## 5. Sensitive Material Risk Assessment & Process Containment

### Sensitive Material at Risk
* **Plaintext Git Authentication Token (`git.example.local/acme/repo.git`):** Enables immediate adversary impersonation of developer `sam.k`, risking unauthorized source code tampering, CI/CD poisoning, and intellectual property theft.
* **Unencrypted OpenSSH Private Key (`id_rsa`):** Allows passwordless lateral movement and persistent remote access across ACME internal Linux/production servers.

### Immediate Process-Focused Containment Recommendations
1. **Identity & Secret Revocation:** Immediately revoke the exposed `sam.k` Git personal access token on `git.example.local` and rotate the compromised `id_rsa` SSH key pair across all authorized hosts.
2. **Macro & Script Execution Governance:** Enforce Group Policy (`GPO`) controls to block Office macros originating from the Internet Zone (`ZoneId=3`) and restrict PowerShell execution to `ConstrainedLanguage` mode for standard user accounts.
3. **Enterprise Persistence Remediation:** Execute an administrative cleanup procedure across the workstation fleet to remove unauthorized `HRUpdate` scheduled tasks, `HRSync.lnk` startup entries, and staged binaries in user `%Temp%` directories.
