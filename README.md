# BootLens — Android Boot Log Analyzer

BootLens turns Android `dmesg` and `logcat` captures into a diagnostic timeline and an evidence-backed list of possible boot problems. It runs offline with Python’s standard library.

## Quick start

Open this repository in VS Code and run the following command from its terminal with Python 3.10 or newer. On Windows, substitute `py` for `python` if needed.

```sh
python -m bootlens samples/demo-dmesg.log samples/demo-logcat.log -o boot-report
```

Open `boot-report/boot_diagnostic.html` in a browser. The standalone report has severity filters, text search, expandable evidence and a timing breakdown. `boot-report/boot_diagnostic.json` contains the same findings and measurements for scripting.

### Two demo scenarios

| Scenario | Expected diagnostic | Checked-in reports |
|---|---|---|
| Completed boot | 42 s to the completion marker, 1 kernel error, 1 driver warning and 1 SELinux denial | [HTML](reports/completed/boot_diagnostic.html) · [JSON](reports/completed/boot_diagnostic.json) |
| Stalled boot | Kernel panic, one firmware finding with two occurrences, duration unknown | [HTML](reports/stalled/boot_diagnostic.html) · [JSON](reports/stalled/boot_diagnostic.json) |

Both scenarios are synthetic. The completed scenario includes a command that took 1.25 s and an interval of 27 s from the first system-server marker to boot completion. The interval shows where to investigate. Parallel work within that interval can affect the result.

## Collect your own logs with ADB

1. Install [Android Studio](https://developer.android.com/studio) and create a virtual device with Device Manager. Cold boot the emulator for a fresh boot instead of restoring a snapshot.
2. Run the following from a terminal with Android SDK Platform-Tools on its PATH. Add `-s SERIAL` directly after `adb` if several devices are listed.

   ```sh
   adb devices
   adb shell getprop sys.boot_completed
   adb logcat -b all -d -v threadtime -v monotonic > android-logcat.log
   adb shell dmesg > android-dmesg.log
   ```

3. Analyze the files you successfully captured. If the build denies access to `dmesg`, use the logcat file on its own. If logcat has rotated, collect earlier during another boot. The property query checks the status at collection time and does not timestamp the boot-completion event.

   ```sh
   python -m bootlens android-logcat.log android-dmesg.log -o device-report
   ```

Logcat and kernel messages may contain identifiers, paths or application data. Keep private captures and generated reports out of public commits.

## How the analysis works

- **Reader** accepts UTF-8 text, kernel timestamps with optional syslog priorities, logcat threadtime with date or numeric timestamps, and logcat brief. Plain lines can still match keyword rules.
- **Classifier** recognizes kernel faults and panics, driver probe errors, missing firmware, SELinux denials and service failure signatures. It falls back to warning/error/critical log priorities and explicit severity labels. Findings retain the source, original line number and log text. Repeated messages in a file retain their occurrence count and up to five example lines.
- **Timing** follows visible markers for kernel, first-stage init, Zygote, system server and boot completion. Intervals require compatible, nondecreasing timestamps in the same file. Explicit operation durations such as `took 1250ms` are analyzed separately. A boot-relative `sys.boot_completed=1` line gives the reported boot time. An enable-screen event is recorded as a proxy. Missing or ambiguous completion leaves the duration unknown.
- **Scope** starts with the evidence available to the kernel and Android logging. Bootloader time usually requires separate instrumentation. Captures should contain one boot per file. Wall-clock changes and multi-boot captures can make stage timing unreliable. Boot times from several files are reported individually because each file can have different coverage.

```sh
python -m bootlens capture.log --slow-stage 5 --slow-operation 0.5 -o device-report
python -m bootlens epoch-logcat.log --numeric-logcat epoch -o epoch-report
```

The default thresholds are 8 seconds for a milestone interval and 1 second for an explicitly timed operation. Numeric logcat defaults to boot-relative time to match the capture command above. Select `epoch` for files collected with the epoch modifier. Thresholds are configurable investigation cues and vary by device.

## Development and learning

```sh
python -m unittest discover -s tests -v
# Optional after installing pytest
python -m pytest -q
```

The GitHub Actions workflow runs the tests on Windows and Ubuntu with Python 3.10 and 3.13. Start with `parser.py` for reading lines and capturing timestamps with regex, then follow `analyzer.py` for detection and timing, `report.py` for HTML, and `__main__.py` for the CLI. Try adding a sample line and a matching assertion before extending a classifier rule.

| Topic | Resource |
|---|---|
| Python basics and file handling | [W3Schools Python](https://www.w3schools.com/python/) |
| Regular expressions | [RegexOne](https://regexone.com/) |
| Linux command line | [Linux Journey](https://linuxjourney.com/) |
| Android boot and init | [AOSP boot-time documentation](https://source.android.com/docs/core/perf/boot-times) |
| ADB and log layouts | [ADB](https://developer.android.com/tools/adb) · [Logcat](https://developer.android.com/tools/logcat) |
| Testing | [Pytest](https://docs.pytest.org/) |

## Publish to GitHub

From the extracted repository folder, after signing in with GitHub CLI:

```sh
git init -b main
git add .
git commit -m "Build BootLens Android boot log analyzer"
gh repo create bootlens-android --private --source . --remote origin --push
```

Choose the repository name and visibility that suit your submission.
