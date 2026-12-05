# Handoff compatibility corpus

This directory is the Wave 1 regression corpus for BBP v1.1 consumers. It is
intentionally separate from the hosted port fixtures: a case belongs here only
when its provenance and consumer initialization parameters are recorded.

## Layout

```text
tests/vectors/handoffs/
  manifest.json
  tinalinux/<case>/
    handoff.bbpc
    vector.json
    blobs/<name>.bin          # optional out-of-line data
  beyond/<case>/...
  securebox/<case>/...
  sigilos/<case>/...
```

A collector emits raw `info.bin` and tag payload files plus a pack manifest:

```json
{
  "info": "info.bin",
  "info_phys": "0x100000",
  "tags": [
    {"source_phys": "0x200000", "payload": "tag0.bin"},
    {"source_phys": "0x301000", "payload": "tag1.bin"}
  ]
}
```

Pack and anonymize before sharing:

```sh
python3 tools/bbpctl.py capture pack capture.json handoff.bbpc
python3 tools/bbpctl.py anonymize handoff.bbpc handoff.anon.bbpc
python3 tools/bbpctl.py verify handoff.anon.bbpc --json
python3 tools/handoff_replay.py normalize handoff.anon.bbpc replay
```

Anonymization changes INFO/tag bytes and therefore changes CRC and evidence.
Record the original evidence digest separately when it was observed; never
claim the anonymized digest is the original one.

## `vector.json`

```json
{
  "schema": "bearboot-handoff-vector-v1",
  "id": "tinalinux-example",
  "wire_version": "1.1",
  "capture": "handoff.bbpc",
  "capture_sha256": "...",
  "origin": {
    "consumer": "tinalinux",
    "kind": "real-anonymized",
    "substrate": "qemu-kvm",
    "scope": "full-os-boot",
    "consumer_revision": "...",
    "core_revision": "...",
    "capture_tool_revision": "..."
  },
  "init": {
    "api": "bbp_init_bounded",
    "hhdm_hint": "0xffff888000000000",
    "arena_phys": "0x...",
    "arena_bytes": 65536
  },
  "anonymization": {
    "exact_wire_bytes": false,
    "operations": ["info-identity", "tag-payloads"],
    "original_evidence_sha256": null
  },
  "blobs": [],
  "comparison": {"mode": "identical"}
}
```

For valid production captures, the old and new parser must produce the same
status, tag order/IDs/sizes, and canonical evidence; the builder must produce
byte-identical INFO and arena. Invalid/hardening cases must declare
`"mode": "per-version"` and record the expected divergence instead of forcing
`old == new`.

The current automated tests generate synthetic valid fixtures in memory. Real
captures are required before Wave 1 can be marked complete.
