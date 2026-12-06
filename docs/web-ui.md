# Using the web UI

Start it:

```bash
mal-agent web          # opens http://127.0.0.1:8765
```

Drop a file in (or give a path), press **Analyze**, and wait. A PE file takes a few
minutes because Ghidra and capa run on it. Nothing is executed and nothing leaves your
machine unless you turn cloud models on.

## The answer is always yes or no

The result is **Malicious** or **Benign**. There is no "undetermined".

Under the answer you will see *why*. Two cases:

| You see | It means |
|---|---|
| "committed by the analysis pipeline" | The tools agreed strongly enough to decide. This is the most reliable kind of answer. |
| "forced binary call: …" | The pipeline was unsure, so a fixed rule chose a side. The card also says what the pipeline originally said. |

A **LOW COVERAGE** note means no deep-analysis tool (capa, Ghidra) finished for this file,
so a "Benign" answer is weak. Treat it as "nothing found", not "checked and clean".

The rule for forced calls is simple: two or more medium-or-higher findings → malicious;
otherwise benign (a valid signature makes it harder to convict). On the held-out test set
it is right about 79% of the time with a 2.6% false-alarm rate, and it misses roughly 4 in 10
malicious files. For better answers on non-PE files, turn on **judge mode** (an LLM that
must cite tool evidence).

## What the tabs show

- **Tools** – every tool, whether it ran, and why it was skipped if it didn't. A tool is
  "skipped" when it doesn't apply (for example capa on a PDF) or isn't installed.
- **Evidence** – everything the tools found. Tool facts and text copied out of the sample
  are labelled differently, because text from a malware file cannot be trusted.
- **Findings, ATT&CK, IOCs, YARA** – what the evidence adds up to.
- **Reports** – download Markdown, text or HTML.

## Settings

| Setting | Default | What it does |
|---|---|---|
| Behaviour narrative | on | A local model (Ollama) writes a readable summary. It never changes the answer. |
| Local only | on | Blocks cloud models. |
| Mode | simple | `simple`, `cgef`, or `judge` (see [Architecture](ARCHITECTURE.md)). |

If a tool you expect shows "skipped", see [Tools](tools.md) or
[Troubleshooting](troubleshooting.md).
