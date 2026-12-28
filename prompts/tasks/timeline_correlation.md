# Timeline Correlation

Build a timeline only from timestamps present in supplied artifacts:
- Preserve the original timestamp and timezone; convert to UTC only when the source timezone is known.
- Cite the artifact and exact record for each event.
- Distinguish event time from collection, file modification, and ingestion time.
- Correlate events across independent sources, but do not infer causation from proximity alone.
- Call out clock skew, missing intervals, conflicting timestamps, and assumptions.
- Never create placeholder events to fill gaps.
