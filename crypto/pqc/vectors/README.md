# PQC test vectors

The C tests include a self-contained subset of NIST ACVP vectors generated from
the public `usnistgov/ACVP-Server` repository:

- `ML-DSA-keyGen-FIPS204`
- `ML-DSA-sigGen-FIPS204`
- `ML-DSA-sigVer-FIPS204`

The generated headers record the SHA-256 of the source `prompt.json` files.
The full upstream suites are also run during development against the compiled
shared library:

- 75/75 key-generation cases;
- 90/90 pure external signature-generation cases (deterministic and hedged);
- 45/45 pure external signature-verification cases (valid and invalid).

Vectors are test data, not a source-code dependency. No third-party
implementation is part of the production library.