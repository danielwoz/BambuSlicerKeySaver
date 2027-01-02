# BambuSlicerKeySaver

Targets the networking plugin bundled with [BambuStudio](https://github.com/bambulab/BambuStudio)
`v02.09.02.65` (`libbambu_networking.so` 02.09.02.50). The key saver is designed
to **save the slicer signing key one time** to disk.

## Why

BambuStudio derives its per-request signing material on the fly through a very
expensive code path that runs on every cloud/print operation. Doing that work
once and caching the resulting key:

- **Saves CPU.** The normal derivation path is costly; a one-shot key save
  replaces it with a cheap read of a saved `.pem`.
- **Enables AGPL compliance and interoperability.** With the key available as a
  plain file, open-source tooling can interoperate with Bambu services without
  re-implementing or hiding the proprietary derivation, keeping the stack
  inspectable and AGPL-friendly.

## What this is

This repository is not the full slicer. It is the minimal **`bambu_slicer_key_saver`**
application: a self-contained key saver that loads the stock networking plugin,
drives it once, observes its signing workers, and reconstructs the slicer's
full private key. The bundled certificate resources under `resources/cert/`
provide the app certificate location and the printer certificate used during
device-certificate installation.

The key is **fully self-recovered**: the signing exponent is reconstructed from
the plugin's exponentiation shares and the public modulus is factored from that
exponent, so nothing is hardcoded and the tool is not tied to any version-specific
modulus constant. (Pass `--modulus` to supply a known modulus as an optional
cross-check.)

The plugin is resolved from a versioned cache (`~/.cache/bambu_slicer_key_saver/plugins/02.09.02.50/`)
or a local BambuStudio install, and is fetched from Bambu's plugin manifest
endpoint (`slicer/plugins/cloud=02.09.02.00`) when absent.

By default the key is written to the operating system's BambuStudio user config
directory as `slicer_key.pem` — a PKCS#1 RSA private key — alongside
`slicer_pubkey.pem` and the recovered `network_engine.key` / `debug_log.key`
(on Linux, `$XDG_CONFIG_HOME/BambuStudio` or `~/.config/BambuStudio`).
Override the destination with `--out PATH`. If a file for a key already exists
there and the newly recovered key differs from it, the old file is kept as a
dated backup (`<name>.<YYYYMMDD><ext>`) before the new key replaces it.

## Layout

```
run.sh                     one-shot build + key-save helper
resources/cert/            slicer_base64.cer, printer.cer, printer_leaf.cer
src/                       the key saver application
  Makefile                 builds src/bambu_slicer_key_saver
  main.cpp, daemon.cpp …   key saver core
  vendored/                vendored BigInt / MQTT helpers
  shims/                   runtime shims (watchdog defeat)
  daemon/CMakeLists.txt    builds the embedded headless bambu-daemon
  bambu/                   Slic3r::bambu net sources (BambuStudio src/bambu)
```

## Platform support

Linux and Windows (x86-64) are supported. The Windows build lives under `win/`
and uses the same exponent-share capture approach as the Linux tool (see
`win/README.md`).

## Build & run (Linux)

```bash
./run.sh                 # installs deps, builds, saves the key to the config dir
```

or manually:

```bash
make -C src -j"$(nproc)"
./src/bambu_slicer_key_saver               # writes <config dir>/slicer_key.pem
./src/bambu_slicer_key_saver --out other.pem   # or choose an explicit path
```

The key saver locates `slicer_base64.cer` automatically (it looks under
`resources/cert/` relative to the binary, then in standard BambuStudio install
locations); pass `--cert /path/to/slicer_base64.cer` to override.

## License

Derived from BambuStudio, which is licensed under the GNU AGPL-3.0.
