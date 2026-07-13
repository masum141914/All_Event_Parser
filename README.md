# Log Processor

Cross-platform Python utility to collect logs from **Linux** and **Windows**, normalize them into **CSV**, score basic anomalies, and store the results in **SQLite**.

## What it does

The script:

1. Detects the current OS automatically.
2. Scans the log source you provide.
3. Recursively reads logs inside folders.
4. Supports both text logs and structured formats.
5. Exports the cleaned records to CSV.
6. Saves the same data, anomaly scores, and important feature stats into a SQLite database.

## Supported inputs

You can give:

- a **folder** with `--folder`
- a **single file** with `--file`

Examples:

```bash
python3 script.py --folder /var/log
python3 script.py --file /var/log/auth.log
```

On Windows, the default log folder is:

```text
C:\Windows\System32\winevt\Logs
```

If no input is provided, the script uses the default log folders for the current OS.

## Supported log formats

- `.log`
- `.txt`
- `.json`
- `.jsonl`
- `.ndjson`
- `.csv`
- `.tsv`
- `.xml`
- `.evtx` on Windows

## Installation

```bash
git clone <your-repo-url>
cd PyCharmMiscProject
python3 -m pip install -r requirements.txt
```

## Usage

### Process a Linux folder

```bash
python3 script.py --folder /var/log --csv processed_logs.csv --db logs.db
```

### Process a single log file

```bash
python3 script.py --file /var/log/auth.log
```

### Process Windows event logs

```bash
python3 script.py --folder "C:\Windows\System32\winevt\Logs"
```

### Process multiple folders or files

```bash
python3 script.py \
  --folder /var/log \
  --folder /tmp/custom-logs \
  --file /tmp/app.log
```

## CLI options

| Option | Description |
| --- | --- |
| `--folder` | Add a directory to scan recursively |
| `--file` | Add a single log file to process |
| `--csv` | Output CSV file path |
| `--db` | SQLite database file path |

## Output files

### CSV

The CSV contains normalized log rows with fields like:

- `source_file`
- `line_no`
- `timestamp`
- `level`
- `process`
- `pid`
- `message`
- `detected_format`
- `anomaly_score`
- `is_anomaly`

### SQLite

The database contains:

| Table | Purpose |
| --- | --- |
| `logs` | All processed log rows |
| `important_columns` | Feature summary used by anomaly scoring |
| `anomaly_rows` | Rows detected as anomalies |

## How anomaly scoring works

The script calculates simple statistics from each row:

- message length
- token count
- digit count
- uppercase ratio

These features are compared across the dataset to produce an anomaly score. Rows with unusually high deviation are marked as anomalies.

## Notes

- Folder paths are scanned recursively.
- File input is processed directly.
- `.evtx` parsing requires `python-evtx`.
- The script is designed to stay lightweight and use the Python standard library where possible.

## Requirements

- Python 3
- Optional: `python-evtx` for Windows `.evtx` files

