# BambuSlicerKeySaver — Windows port (`win/`)

Windows (MSVC) build of the key-recovery tooling. It recovers the RSA-2048
private key the Bambu networking plugin (`bambu_networking.dll`) uses to sign
device commands, validates the recovered key, and provides helpers for the
plugin's AES configuration- and log-file keys.

## Components

- **`keysaver_core`** — the OS-independent key-reconstruction core, built from
  `../src` (`reconstruct.cpp`, `bigint.cpp`, `envelope.cpp`, `version.cpp`,
  `vendored/BigIntModExp.cpp`). No third-party dependencies.
- **`core_selftest.exe`** — round-trips a synthetic RSA-2048 key through the
  reconstruction path and asserts the recovered `p, q, d, N` match.
- **`bambu_slicer_key_saver.exe`** — loads the plugin, drives it through a
  signing operation against a local stand-in broker, recovers the private key
  from the signing workers' exponentiation shares, and validates it
  (`p·q == N`, `e·d ≡ 1`). A bare launch opens the GUI and runs the full
  auto-capture; CLI flags select individual modes below. Also hosts the AES
  config/log-key helpers.
- **`declog.exe`** — standalone AES-128-ECB decoder for the plugin's numeric
  `debug_network_*.log.enc` files.
- **`app_key_selftest.exe`** — offline round-trip for the raw-buffer factor
  recovery, using a synthetic modulus (no plugin required).

## Build

Requires Visual Studio 2022+ (MSVC), CMake, and Ninja. OpenSSL is optional and
not needed for reconstruction.

From a Developer prompt (or after sourcing `vcvars64.bat`):

```sh
cmake -G Ninja -DCMAKE_BUILD_TYPE=Release -S win -B win/build
cmake --build win/build
```

Always build `Release` — a Debug build runs the big-integer factor recovery
roughly 10× slower.

## Run

Verify the core first:

```sh
win/build/core_selftest.exe        # prints "[selftest] PASS", exit 0
```

Run the GUI (bare launch) or the console auto-capture supervisor to recover all
artifacts end to end. It finds everything it needs on the machine, or downloads
it, so it works regardless of what is installed:

- **Account/login state** from the existing `%APPDATA%\BambuStudio` profile.
- **Signed binaries and certificates** from the located Bambu Studio install
  (registry + common paths). If Bambu Studio is not installed, it downloads the
  official portable package once and uses that in place.
- **Network plugin** (`02.09.02.50`) downloaded from the Bambu CDN when it is
  missing or the installed copy is a different build.

Downloads use the system `curl` and `tar` (shipped with Windows 10+). OpenSSL
is linked dynamically: the release zip bundles `libssl-*.dll` and
`libcrypto-*.dll` alongside the executable and also ships the `resources\cert\`
files it looks for next to it. The C++ runtime is linked statically, so no
Visual C++ redistributable is needed. One small public printer leaf certificate
that Bambu Studio does not ship and that cannot be downloaded is also embedded
in the executable as a fallback (overridden by an external
`resources\cert\printer_leaf.cer` if present):

```sh
win/build/bambu_slicer_key_saver.exe            # GUI: slicer, config and debug-log keys
win/build/bambu_slicer_key_saver.exe --console  # same, in the console
```

The default capture recovers the three keys the current plugin actually uses:
the slicer RSA key, the config AES key and the debug-log AES key. The legacy
cloud application certificate (from `get_app_cert`) is not collected unless
`--app-cert` is passed.

While it runs, the GUI shows an estimated percentage progress bar, active
elapsed time, and a normal-range ceiling (the stage budgets assume slower PCs
can take twice the reference timings, about three and a half minutes total for
the three keys). The bar
advances while each key is worked on and jumps to the stage ceiling when that
key is extracted. The console mode also prints periodic
`[auto-capture] progress ...` lines.

Every key is written into the save location (`autocap\out` beside the program).
If a file for that key already exists there and the newly recovered key differs
from it, the old file is kept as a dated backup — `<name>.<YYYYMMDD><ext>`
(`-2`, `-3`... on same-day collisions) — before the new one replaces it.

The printer-free slicer RSA capture (`--exp-capture`) runs the plugin's signing
workers in-process, reconstructs the ten exponent shares, factors the modulus,
and writes `slicer_key.pem`, `slicer_pubkey.pem`, and `live_key.txt`:

```sh
win/build/bambu_slicer_key_saver.exe --exp-capture --dev-id <printer-serial> \
  --cert-dir resources\cert --work-dir <work> --out <work>\live_key.txt
```

`--exp-capture` requires a BambuStudio profile initialized by its setup wizard
(installed plugin + `certs/app_cert.pem`/`certs/app_crl.pem`) so the plugin
completes its startup certificate validation. The host stages the needed
profile files and certificate files from `%APPDATA%\BambuStudio` into the
work directory automatically.

Other modes:

| Command | Purpose |
|---|---|
| `bambu_slicer_key_saver.exe --from-disk` | Re-read and re-validate a **previously extracted** key cached at `%APPDATA%\BambuStudio\slicer_key.pem`. This reuses a prior capture's result — it is not a fresh extraction, and the file is not provisioned by BambuStudio. |
| `bambu_slicer_key_saver.exe --capture-selftest` | Offline reconstruction self-test (no plugin). |
| `bambu_slicer_key_saver.exe --console` | Run the full capture (three keys) in the console instead of the GUI window. |
| `bambu_slicer_key_saver.exe --console --app-cert` | Also fetch the legacy cloud application certificate + key (`appcert_out\app_key.pem`, `app_cert.pem`, `app_crl.pem`) via `get_app_cert`. Needs a signed-in profile; the app identity is recovered automatically by scanning the legacy 02.08 plugin (downloaded once on first use), or set `BBL_APP_IDENTITY` to skip the scan. The current plugin signs with the slicer key, not this legacy app key. |
| `bambu_slicer_key_saver.exe --fetch-plugin --plugin-version <v>` | Explicitly download a plugin build into the local cache (the full capture downloads the supported build automatically). |
| `bambu_slicer_key_saver.exe --exp-capture ...` | Printer-free in-process exponent-share capture (see above). |
| `bambu_slicer_key_saver.exe --calibrate-step-us` | Find the stepper sampling window (`BBL_HOOK_STEP_US`) that reliably reconstructs all ten shares on this machine. Runs a fresh `--exp-capture` trial per candidate window and reports `ok/total` per value plus a recommendation. Tune with `--step-us-list <csv>`, `--cal-rounds <n>`, `--exp-secs <n>`. On a fast CPU the default 20 µs window can span more than the reconstructor's `max_k`, dropping a chain; set the recommended value via `set BBL_HOOK_STEP_US=<n>` before capturing. |
| `bambu_slicer_key_saver.exe --app-cert-file <pem>` | Supply a public app certificate PEM for `--exp-capture` when the plugin profile does not publish one. |
| `bambu_slicer_key_saver.exe --find-config-key` | Recover the AES-128 key that decrypts `BambuNetworkEngine.conf`. |
| `bambu_slicer_key_saver.exe --find-log-key` | Recover the AES-128 key that decrypts the plugin's `debug_network_*.log.enc`. |
| `declog <in.log.enc> <out.txt>` | Decode a plugin debug log with a known key. |

Recovered key material and decrypted configuration are never written to the
repository; see the ignore rules in the top-level `.gitignore`.
