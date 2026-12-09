# goose-tls benchmarks

Everything here is development-only: nothing in this folder is part of the library, and `mise run test` never runs it.

| File | What it is |
|---|---|
| `prims.goose` | One kernel per primitive: ChaCha20-Poly1305, AES-128-GCM, GHASH, SHA-256/512, X25519, Ed25519 and P-256 and RSA-2048 verification, certificate chain checks, X.509 parsing |
| `handshake.goose` | Client handshakes by replay, connection-level bulk throughput, and memory per connection |
| `capture_flight.py` | Records a real `openssl s_server` first flight for the deterministic ClientHello the replay uses |
| `reference/tlsbench/` | Rust program on rustls (aws-lc-rs and RustCrypto providers) and RustCrypto crates; exact versions in `Cargo.lock` |
| `run.py` | Builds everything into the git-ignored `.artifacts/bench`, pins CPUs, interleaves the variants round by round and writes the results |
| `table.json` | Which metric is compared with which reference on the docs site, and why |
| `results/<date>-v<version>.json` | One file per release: machine, OS, kernel, compilers, reference versions, commit, pinning, every raw run, medians and spread |

## Running

```
mise run bench                 # everything
mise run bench -- prims        # prims, handshake, bulk or memory
python benchmarks/run.py --cpu 5 --rounds 7 --no-reference
```

Needs `goose`, `openssl` and, for the reference rows, `cargo` and a C compiler (aws-lc builds one). `--no-reference` skips the Rust programs. The runner pins every process with `taskset` to one CPU, so on a shared machine pick one that is quiet (`--cpu`). Compare only numbers from the same run: the machine's absolute speed moves by 10 to 15 percent between runs.

## What the handshake rows measure

A real server's flight (certificate chain, CertificateVerify, Finished) is recorded once for a fixed ClientHello and replayed at memory speed, so a row is exactly the client's work: key schedule, X25519, chain validation and signature checks. The rustls rows time the client half of an in-memory handshake with resumption and tickets off, which is the same work.

## Results

The Benchmarks page of the documentation site is generated from the newest file in `results/`.
