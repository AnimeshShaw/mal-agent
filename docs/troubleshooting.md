# Troubleshooting

**The result says "forced binary call" or "LOW COVERAGE".**
The tools could not decide on their own. See [Using the web UI](web-ui.md). Check the
Tools tab to see which ones did not run.

**A tool says "skipped".**
Either it does not apply to this file type (normal), or it is not installed. Run
`mal-agent doctor`; anything marked WARN or FAIL there is what to fix. [Tools](tools.md)
lists where each one is looked for.

**capa shows "error" or takes minutes.**
Large binaries can hit its 150-second limit. Raise it with `MAL_AGENT_CAPA_TIMEOUT=600`.

**Windows Defender deletes my sample or the upload fails with `OSError 22`.**
Add an antivirus exclusion for the quarantine folder (or set `MAL_AGENT_UPLOAD_DIR` to a
folder that is already excluded).

**The classifier did not run.**
It needs `thrember` and `lightgbm` installed and the model file in your tools folder. Run
`mal-agent doctor` and read the `ember_classifier` line.

**"Result differs between the web UI and the CLI."**
Both use the same pipeline. The web UI always gives a yes/no answer; the CLI only does so
with `--binary`.

**I want the pipeline's own label, not a forced answer.**
It is kept in `verdict.json` as `raw_verdict`, with the reason in `decision_basis`.
