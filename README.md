# Timelock CLI

This repository provides a standalone Go command line interface that wraps the
[`github.com/drand/tlock`](https://github.com/drand/tlock) library. The tool
lets you encrypt data for a future point in time using the drand timelock
network and decrypt it once the network reaches the requested round. For simple
time-based encryption, it is compatible with with the website at
[https://timelock.dev/](https://timelock.dev/).  In addition, the timelock CLI
also supports an inner layer of symmetric encryption based on aes-256-gcm,
which requires a passphrase.

## Usage

The CLI selects the drand mainnet G1 chain by default and emits ASCII armor.
You can encrypt from a file (`-f`), a literal string (`-s`), or stdin (`-i`)
and decrypt from a file or stdin. You can optionally add a passphrase-derived
AES-256-GCM layer before timelock encryption using `--passphrase`. Retrieved
network metadata and beacon signatures are cached under
`$XDG_CACHE_HOME/timelock` (or the OS-specific cache location) unless you pass
`--no-cache`. Use `--no-armor` to disable the default ASCII armor output if you
prefer binary ciphertexts.

### Examples

```bash
# Encrypt a file for 10 seconds in the future, writing ciphertext to disk.
timelock -ef mysecret.txt -o mysecret.tlock -t 10s
sleep 11
timelock -df mysecret.tlock

# Encrypt a literal string with an additional AES-256-GCM layer and no armor.
timelock -es "hello world" -t 10s --passphrase "shared secret" --no-armor -o secret.tlock
sleep 11
timelock -di --passphrase "shared secret" --no-armor -f secret.tlock

# Encrypt a file until 2027
timelock -ef myfile.txt -o myfile.tlock
```

Each encryption run prints a `# unlock_at=... network=...` line to stderr so you
can record when/where the ciphertext becomes decryptable without storing that
comment in the output file.

## Disclaimer

This project (code and documentation) was created in collaboration with OpenAI
Codex. Use at your own risk; verify behavior against your security
requirements.***
