# RFC 0005: Sovereign PQC authenticated envelope

- Status: **Draft**
- Deployment: **Host tooling and verify-only consumers**
- Depends on: FIPS 204 (ML-DSA), RFC 8032 (Ed25519)

This RFC defines a versioned authenticated envelope for exact payload extents.
It is independent of BBP v1.1, BBP v2 and OSIF. It does not modify a frozen
handoff ABI, provision keys, or decide rollback policy. The payload is opaque
to this layer; an adapter validates its semantics only after authentication.

## 1. Algorithms and suites

All integers are unsigned little-endian. Algorithm identifiers are explicit
and are never negotiated implicitly.

| Suite | Meaning | Keys, in order | Signatures, in order |
|---:|---|---|---|
| 1 | ML-DSA-44 | ML-DSA-44 | ML-DSA-44 |
| 2 | ML-DSA-65 | ML-DSA-65 | ML-DSA-65 |
| 3 | ML-DSA-87 | ML-DSA-87 | ML-DSA-87 |
| 257 | Ed25519 + ML-DSA-44 | Ed25519, ML-DSA-44 | Ed25519, ML-DSA-44 |
| 258 | Ed25519 + ML-DSA-65 | Ed25519, ML-DSA-65 | Ed25519, ML-DSA-65 |
| 259 | Ed25519 + ML-DSA-87 | Ed25519, ML-DSA-87 | Ed25519, ML-DSA-87 |

A hybrid suite is conjunctive: every listed signature MUST verify. Removing
either proof, substituting a different suite, or replacing a key is a
verification failure. There is no "Ed25519 OR ML-DSA" mode.

The component algorithm IDs are ML-DSA-44 = 1, ML-DSA-65 = 2, ML-DSA-87 = 3
and Ed25519 = 4. Public-key and signature sizes come from those algorithms;
unknown IDs fail closed.

## 2. Wire layout

An envelope is exactly:

```text
+---------------------------+  0
| fixed header, 64 bytes    |
+---------------------------+  64
| key directory             |  key_count * 48
+---------------------------+
| key data, in key order    |
+---------------------------+
| context                   |  context_size bytes
+---------------------------+
| payload                   |  payload_size bytes
+---------------------------+
| signature directory       |  signature_count * 16
+---------------------------+
| signature data, in order  |
+---------------------------+  envelope_size
```

There is no alignment padding or trailing data. Offsets are from the first
byte of the envelope and are checked before any dereference. Key data and
signature data are contiguous in their respective directory orders.

### 2.1 Fixed header

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 8 | `magic` | `BBP2PQC\0` |
| 8 | 2 | `version` | 1 |
| 10 | 2 | `header_size` | 64 |
| 12 | 2 | `suite` | one of section 1 |
| 14 | 1 | `key_count` | exact for the suite |
| 15 | 1 | `signature_count` | exact for the suite |
| 16 | 4 | `flags` | zero |
| 20 | 2 | `context_size` | at most 255 |
| 22 | 2 | `reserved` | zero |
| 24 | 8 | `rollback_index` | opaque to this layer |
| 32 | 8 | `payload_size` | at most 64 MiB |
| 40 | 4 | `key_directory_offset` | 64 |
| 44 | 4 | `signature_directory_offset` | after payload |
| 48 | 4 | `context_offset` | after key data |
| 52 | 4 | `payload_offset` | after context |
| 56 | 8 | `envelope_size` | exact input extent |

`rollback_index` is authenticated but has no universal meaning. The caller's
policy callback accepts or rejects it before any output view is published.

### 2.2 Key directory entry (48 bytes)

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 2 | `algorithm` | expected component for this position |
| 2 | 2 | `flags` | zero |
| 4 | 4 | `key_offset` | exact expected extent |
| 8 | 4 | `key_size` | exact algorithm size |
| 12 | 4 | `reserved` | zero |
| 16 | 32 | `key_id` | SHA3-256 of the key identity encoding |

The key identity encoding is:

```text
"BBP-PQC-KEY\0" || algorithm_le16 || public_key_bytes
```

The key ID is a lookup and pinning aid, not a replacement for policy. A caller
MUST compare it with an expected root or authorized key set before accepting
the payload.

### 2.3 Signature directory entry (16 bytes)

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 2 | `algorithm` | expected component for this position |
| 2 | 2 | `flags` | zero |
| 4 | 4 | `signature_offset` | exact expected extent |
| 8 | 4 | `signature_size` | exact algorithm size |
| 12 | 4 | `reserved` | zero |

## 3. Signed message

All signatures cover the same two fragments, concatenated in this order:

1. bytes `[0, signature_directory_offset)`, covering the fixed header, key
   directory, keys, context and payload;
2. the complete signature directory.

Signature data is excluded because it contains the signatures themselves.
Every signature directory byte is authenticated, so algorithm order, offsets
and lengths cannot be changed without invalidating every proof.

ML-DSA additionally receives `context` as its FIPS 204 context parameter. The
context is also present in fragment 1, so the hybrid Ed25519 proof binds the
same bytes.

## 4. Acceptance order

A verifier MUST perform these steps in order:

1. Check pointers, exact extent, fixed framing, suite, counts, flags,
   reserved fields and the 64 MiB payload ceiling.
2. Resolve every directory extent, size, offset and key ID without reading
   outside the envelope.
3. Verify every signature required by the suite over the section 3 message.
   A hybrid suite fails if either verification fails.
4. Invoke the caller's mandatory policy callback with the verified keys,
   rollback index, context and payload. The policy MUST pin the expected
   suite (preferably through the profile-verification entry point), the key
   count and every key ID, and enforce rollback/release policy. Pinning only
   the ML-DSA key does not satisfy a hybrid profile: a valid pure-ML-DSA
   envelope must be rejected when hybrid operation was configured.
5. Publish the output view only after policy succeeds. On every failure the
   output view remains unchanged.

Parsing and verification are allocation-free. The caller supplies the
workspace. The payload is never copied by the verifier.

## 5. Host signing

Signing requires both the public and secret keys for each component. The
caller supplies the output buffer and workspace. ML-DSA hedged signing takes
32 fresh random bytes; all-zero selects deterministic signing. Ed25519 is
deterministic as specified by RFC 8032. The library never acquires randomness.

## 6. Security boundaries

- CRC is not used as an authentication substitute.
- The envelope does not prove key ownership beyond possession of a valid
  secret key; trust is established by the caller's pinned key policy.
- Revocation, rollback storage, freshness and release policy remain caller
  responsibilities.
- ML-KEM and confidentiality are out of scope until a key-establishment
  protocol exists.
- No private key, SecureBox owner policy or product-specific secret belongs
  in BearBoot.