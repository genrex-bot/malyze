# Malyze — Static Malware Triage Tool

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Static Analysis](https://img.shields.io/badge/analysis-static%20only-success)

A Python CLI tool that analyzes any uploaded file, identifies its type,
and produces a local report explaining **what kind of file it is** and
**what harm it could potentially do**, based purely on static analysis
(no execution, ever — your machine stays safe).

## What it does

1. **Identifies the file type** via magic bytes (PE, ELF, APK, PDF, Office
   doc, script, archive, etc.)
2. **Computes hashes** (MD5/SHA1/SHA256) — useful to cross-check against
   VirusTotal or other threat-intel feeds without uploading the file.
3. **Computes entropy** — high entropy often means packed/encrypted/obfuscated
   content, a classic malware evasion technique.
4. **Extracts strings** and scans for suspicious indicators: URLs, IPs,
   dangerous API names, shell/PowerShell obfuscation patterns, etc.
5. **Runs a type-specific deep dive**:
   - **PE (EXE/DLL):** sections + per-section entropy (packing detection),
     imports, suspicious Windows API usage, digital signature check
   - **ELF (Linux binaries):** symbols, suspicious syscalls (ptrace, setuid,
     LD_PRELOAD, etc.), stripped/static linking checks
   - **APK (Android):** dangerous permissions (SMS, contacts, camera, accessibility
     service abuse, etc.), suspicious classes.dex API usage (DexClassLoader,
     reflection, root checks, native libs)
   - **PDF:** embedded JavaScript, auto-actions (OpenAction/Launch), embedded
     files, suspicious URIs — including inside compressed object streams
   - **Office (docx/xlsx/pptx):** VBA macro detection, remote template injection,
     embedded OLE objects
   - **Scripts (.js/.ps1/.vbs/.bat/.sh/.py):** obfuscation patterns, long base64
     blobs, abnormal line lengths
6. **Scores the risk** with a transparent, explainable heuristic engine and
   gives a verdict: `MINIMAL` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL`,
   along with the exact reasons behind the score.
7. **Writes a local report** in `.txt`, `.json`, and/or `.html` — nothing
   leaves your machine.

## Setup

### 1. Clone the repository

```bash
git clone https://github.com/genrex-bot/malyze.git
cd malyze
```

### 2. Environment Setup (virtual environment)

It's strongly recommended to run this inside a virtual environment, so
dependencies stay isolated from your system Python.

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows (Command Prompt):**
```cmd
python -m venv venv
venv\Scripts\activate.bat
```

**Windows (PowerShell):**
```powershell
python -m venv venv
venv\Scripts\Activate.ps1
```

You'll know it worked because your prompt will now show `(venv)` at the start.

To leave the virtual environment later, just run:
```bash
deactivate
```

> You'll need to activate this virtual environment again every time you
> open a new terminal session to use the tool.

### 3. Install dependencies

With the virtual environment active:

```bash
pip install -r requirements.txt
```

You also need `libmagic` installed at the OS level for the most accurate
file-type detection:
- **Linux/macOS:** usually already present; on Debian/Ubuntu: `sudo apt-get install libmagic1`
- **Windows:** install the Windows-friendly build instead: `pip install python-magic-bin`
  (only needed if plain `python-magic` gives import errors)

If `libmagic` is missing entirely, the tool still works — it just falls
back to its built-in signature table for file type detection.

## Usage

```bash
python3 malyze <file_to_analyze> [--out OUTPUT_DIR] [--format txt|json|html|all]
```

On Windows, use `python` instead of `python3` if that's how Python is set
up on your system:
```cmd
python malyze <file_to_analyze>
```

(On Linux/macOS, you can also run it directly as `./malyze <file>` since
it's executable and has a shebang line.)

Examples:

```bash
# Analyze an APK, get all 3 report formats in ./malyze_reports/
python3 malyze suspicious_app.apk

# Analyze a suspicious EXE, just get the HTML report, in a custom folder
python3 malyze malware_sample.exe --out ~/Desktop/scans --format html
```

## Try it on the included samples

The `samples/` folder has a few synthetic (harmless but structurally
"suspicious-looking") test files so you can see the tool in action immediately:

```bash
python3 malyze samples/fake_app.apk      # flags dangerous permissions + suspicious APIs
python3 malyze samples/suspicious.pdf    # flags embedded JavaScript + auto-action
python3 malyze samples/dropper.ps1       # flags obfuscation + base64 payload patterns
python3 malyze samples/benign.txt        # comes back clean (MINIMAL risk)
```

## Sample output

Running it against the included `fake_app.apk` sample looks like this:

```
$ python3 malyze samples/fake_app.apk --format txt

[*] Analyzing: samples/fake_app.apk
[*] SHA256: 6109b5f1bb813e84584dd58dab4da62dab36b136d88a5a1a6c25bfda90bcc43b
[*] Detected type: ZIP-based archive (application/vnd.android.package-archive) -> category: apk
[*] Entropy: 4.9956 (normal)
[*] Running specialized analyzer: apk
[*] Risk verdict: MEDIUM (score 18)

[+] Report(s) written:
    malyze_reports/fake_app_report.txt
```

And the generated report (`fake_app_report.txt`) breaks the verdict down with full reasoning:

```
======================================================================
  MALYZE - STATIC MALWARE TRIAGE REPORT
======================================================================
File:        fake_app.apk
Size:        1462 bytes

Detected type: ZIP-based archive (application/vnd.android.package-archive)
SHA256: 6109b5f1bb813e84584dd58dab4da62dab36b136d88a5a1a6c25bfda90bcc43b

Entropy: 4.9956 (normal)

----------------------------------------------------------------------
RISK VERDICT: MEDIUM  (score: 18)
----------------------------------------------------------------------
Reasons:
  - Suspicious keywords/commands found: /system/bin/su, DexClassLoader,
    Runtime.exec, TelephonyManager, sendTextMessage
  - Dangerous permissions requested: CAMERA, READ_CONTACTS, SEND_SMS

----------------------------------------------------------------------
TYPE-SPECIFIC ANALYSIS
----------------------------------------------------------------------
{
  "permissions": ["android.permission.CAMERA", "android.permission.READ_CONTACTS",
                  "android.permission.SEND_SMS"],
  "suspicious_dex_api_hits": ["/system/bin/su", "DexClassLoader", "Runtime.exec",
                               "TelephonyManager", "sendTextMessage"]
}
======================================================================
```

The `.html` format renders the same data as a color-coded, shareable report.

## How the risk score works

Each analyzer contributes "findings" (e.g. `dangerous_permissions`,
`pdf_javascript`, `packed_pe`). Each finding has a weight (see
`core/risk.py`). The weighted sum maps to a verdict band. Every reason is
shown in the report — nothing is a black box.

| Score | Verdict |
|-------|---------|
| 0     | MINIMAL / no indicators |
| 1–13  | LOW |
| 14–27 | MEDIUM |
| 28–44 | HIGH |
| 45+   | CRITICAL |

## Important limitations (please read)

- **This is heuristic static analysis, not a verdict of certainty.** A clean
  result does not guarantee a file is safe, and a flagged result does not
  guarantee a file is malicious (legitimate installers/games are often packed
  and use some of the same flagged APIs).
- **No dynamic/sandbox execution** — by design, for your safety. It will not
  catch malware that only reveals itself at runtime (e.g. logic bombs,
  time-delayed payloads, fileless attacks).
- It's a learning/triage tool, not a replacement for a real AV/EDR product or
  a proper sandbox (e.g. Cuckoo, ANY.RUN, a VirusTotal lookup by hash) when
  you need a high-confidence verdict.
- Treat any genuinely unknown/untrusted file with caution regardless of what
  this tool reports — don't open or run it on your main machine even if the
  verdict comes back clean.

## Project structure

```
malyze/
├── malyze                    # CLI entry point / orchestrator (run as: python3 malyze <file>)
├── core/
│   ├── hashing.py           # MD5/SHA1/SHA256
│   ├── entropy.py           # Shannon entropy + verdict
│   ├── strings_scan.py      # string extraction + indicator regexes
│   ├── filetype.py          # magic-byte detection + category classifier
│   ├── risk.py              # weighted scoring engine
│   └── report.py            # txt/json/html report writers
├── analyzers/
│   ├── pe_analyzer.py        # Windows EXE/DLL
│   ├── elf_analyzer.py       # Linux binaries
│   ├── apk_analyzer.py       # Android APK
│   ├── pdf_analyzer.py       # PDF
│   ├── office_analyzer.py    # docx/xlsx/pptx
│   └── script_analyzer.py    # JS/PS1/VBS/BAT/SH/PY
├── samples/                  # synthetic test files (safe, not real malware)
└── requirements.txt
```

## Extending it

Adding a new file type is just: write a new `analyzers/x_analyzer.py` that
returns `(result_dict, findings_dict)`, register it in `ANALYZER_MAP` inside
the `malyze` script, and add any new weighted rules to `core/risk.py`.
