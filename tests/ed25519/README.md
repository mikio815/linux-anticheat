# Ed25519 / TweetNaCl test vector

`test.c` checks the vendored TweetNaCl implementation used by the HV against
RFC 8032 test vector 1:

- seed: `9d61b19d...cae7f60`
- public key: `d75a9801...f707511a`
- message: empty
- signature: `e5564300...8e7a100b`

`run.sh` compiles `$HOME/bitvisor/core/x86/tweetnacl.c` (or `SRC=...`) and
runs the test. Expected:

```
sign_ret=0 smlen=64 sig_match=1 open_ret=0 mlen=0
```

This validates the sign and open paths; the HV additionally self-verifies
every `ATTEST` signature before returning it.
