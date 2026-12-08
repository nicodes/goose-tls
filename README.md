<!-- Generated from private documentation source. Do not edit directly. Source SHA256: 956464d014bdb4fb52c949f685a35a768e3d89e1f6a940178d9f03a14bd77819 -->

# goose-tls

goose-tls is TLS for [Goose](https://github.com/aardappel/goose), written entirely in Goose: no C source and no operating-system cryptography. Its shape follows Rust's `rustls`: a protocol core that never touches the network, with the cryptography behind a narrow provider interface.

goose-tls is pre-release (v0) and has not been externally audited. Do not rely on it to protect data you cannot afford to lose.

## Use

Import the library at a git ref in your program's root file:

```goose
import tls from "nicodes/goose-tls@main";

fn main() {
    print(tls::version());
}
```

Pin a commit or tag for reproducible builds. Documentation: https://nicodes.github.io/goose-tls/

## Develop

```sh
mise run help    # list the tasks, works offline
mise run setup   # install the pinned Goose and Python
mise run build   # build and run the native self-check
mise run test    # formatting, unit tests and documentation check
```

On Linux arm64 no Goose release binary exists, so `mise run setup` builds the pinned release tag from source; that needs git, CMake and a C++ compiler.
