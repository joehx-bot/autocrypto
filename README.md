# AutoCrypto - Formal Cryptography in Lean 4

A formal verification project for cryptographic algorithms in Lean 4.

## Modules

- `GF256.lean`: Galois Field GF(2^8) operations
- `SBox.lean`: AES S-Box 
- `AES.lean`: Core AES transformations
- `KeyExpansion.lean`: Key schedule

## Build

```bash
export PATH="$HOME/.elan/bin:$PATH"
lake build
```