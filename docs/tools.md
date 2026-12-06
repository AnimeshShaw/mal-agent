# Tools: what runs and what it needs

mal-agent runs every tool that applies to the file. Tools that need something installed
are found **automatically** if you keep them in the usual places (below). You never have
to set environment variables for the common setup.

Run `mal-agent doctor` any time to see what is ready.

| Tool | Used for | Needs | Found automatically at |
|---|---|---|---|
| format, static features, strings | every file | nothing | built in |
| pe_header, authenticode | PE files | `pefile`, `signify` | `pip install -e ".[full]"` |
| **EMBER2024 classifier** | decides PE files | `thrember`, `lightgbm`, the model file | `<tools>/ember-models/EMBER2024_all.model` |
| capa | PE capabilities → ATT&CK | capa rules + signatures | `<tools>/capa-rules-*`, `capa-sigs` |
| Ghidra | decompiled functions | Ghidra + `pyghidra` | `GHIDRA_HOME` |
| FLOSS | decoded strings | `flare-floss` | on `PATH` |
| **Detect It Easy** (`diec`) | packer / compiler | DIE CLI | `<tools>/die/diec` |
| **YARA** | rule matches | `yara-python` + rules | `<tools>/yara-forge-core/…/yara-rules-core.yar` |
| IOC reputation | bad IPs / domains | blocklists | `dataset/blocklists/` in the repo |
| script / LNK / Office / PDF | non-PE formats | `oletools`, `LnkParse3` | `pip install -e ".[full]"` |
| VirusTotal | hash lookup | `VIRUSTOTAL_API_KEY` | you set it (needs egress allowed) |
| Known-good allowlist | trusted hashes | `KNOWN_GOOD_HASHES_PATH` | **never automatic** (see below) |

`<tools>` is the first of: `$MAL_AGENT_TOOLS_DIR`, `D:/Tools`, `~/Tools`, `<repo>/tools`.

**Why the allowlist is manual.** A hash on that list is called benign no matter what else
the tools find. Loading one from a shared folder automatically would let anyone who can
write there whitelist malware, so you must point to it yourself.

To switch auto-discovery off: `mal-agent analyze --no-auto-tools` or
`MAL_AGENT_NO_LOCAL_DEFAULTS=1`. Anything you set yourself always wins.

## Honest limits

- **capa is slow and sometimes fails** on large or unusual binaries (it has a 150-second
  limit). When it fails, the Tools tab shows `error` and the answer rests on the other tools.
  In our 1,496-sample benchmark capa failed on about 39% of the binaries it ran on.
- DIE and YARA add evidence; a YARA match raises findings but never decides alone.
- Nothing is run or detonated. Everything is static analysis.
