# gs_unpack.py — Unpacking Old CM Releases

Converts an executable from an older CM title into a copy that can be read with
static analysis tools. The output is a 32-bit Windows executable. The input
file is never modified.

Newer Matrix or GOG releases of CM do not need this script.

## Requirements

- Windows x64.
- 64-bit Python 3.8 or newer.

## Basic usage

```
python gs_unpack.py --exe "CM Black Sea.exe" --out cmbs_unpacked.exe
```

- `--exe` points at the original executable (required).
- `--out` sets the output file name; if omitted, the script writes
  `<input>_unpacked.exe` next to the input.

The script closes the process it starts before exiting, and does not touch the
input file.

## Common options

| Option | Meaning |
|---|---|
| `--exe PATH` | Original executable (required). |
| `--out PATH` | Output file (optional). |
| `--timeout SEC` | Maximum wait per run, default 120 seconds. |
| `--workdir DIR` | Working directory for the run (optional). |

The remaining options are advanced and normally do not need to be changed.

## Verified releases

| Target | Output size |
|---|---|
| CM Black Sea v2.18 | about 10.7 MB |
| CM Red Thunder | about 13.5 MB |
| CM Battle for Normandy | about 14.2 MB |
| CM Fortress Italy | about 16.0 MB |

## Notes

- The target must start normally on this machine. Versions that exit on
  startup are not handled further by this script.
- After a run, check that the output can be opened by your analysis tools
  before passing it on.
- Process each version separately and do not mix outputs from different
  versions.