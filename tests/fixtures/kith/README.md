`tokens.json` is the access-token conformance vector set from the Kith spec
(`spec/test-vectors/tokens.json` in https://github.com/CarterCole/kith, Apache-2.0),
copied unchanged. `src/auth/kith.rs` must accept exactly the cases marked valid.
Refresh it from upstream when the spec changes.
