# A day of Suricata alerts

I collected 165,197 events from a T-Pot honeypot between 2:20 pm CDT on August 29 and 2:20 pm CDT on August 30, 2025. The first and last hours are partial, so the chart has 25 hourly bins.

## Which hour deserved attention?

The busiest hour for **events** started at 8 pm on August 29 (14,636). The busiest hour for **alerts** started at 4 am the next day (591). Both severity‑1 alerts came later, at 11:47:55.140 am CDT.

The two priority records differed only in the signature field. I’d review them together and retain both signatures. The export cannot establish whether access was gained.

[Read the Splunk investigation](https://maxhagl.github.io/suricata.html) · [View the five searches](https://github.com/MaxHagl/maxhagl.github.io/blob/main/triage.spl)

![Hourly Suricata event counts](timeline_hourly.png)

## Testing the feed

I replayed the capture through a Splunk file input, interrupted the writes and checked the sequence numbers after recovery. The [monitoring report](https://maxhagl.github.io/monitor.html) includes the timestamped observations.

## Working with the export

- [Hourly counts](hourly_counts.csv), [categories](alert_categories.csv) and [severity totals](alert_severity.csv) summarize the capture.
- [The original report](report.md) records the first analysis.
- `flows_minimal.csv` contains event-level data, including network addresses. Use the aggregate tables for presentations.

To generate a report from an original export with the expected fields, run the analysis script in a Python environment with its dependencies installed.

```sh
python analyze_suricata_24h.py your_export.csv --tz America/Chicago --outdir report_out
```
