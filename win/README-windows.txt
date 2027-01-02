Bambu Slicer Key Saver (Windows)
================================

Recovers, from the Bambu networking plugin already installed with Bambu Studio,
the keys that identify your slicer to Bambu's services:

  * Slicer RSA key          (slicer_key.txt / slicer_key.pem)
  * Config AES key           (network_engine.key / config_key.txt)
  * Debug-log AES key        (debug_log.key / log_key.txt)

Optionally (--app-cert) the legacy cloud application certificate and key
(appcert_out\app_key.pem, with app_cert.pem and app_crl.pem). The current
plugin signs with the slicer key, so this is not collected by default. Its
app identity is recovered automatically by scanning the legacy 02.08 plugin
(downloaded once on first use); set BBL_APP_IDENTITY to skip that scan.


HOW TO USE
----------

1. Sign in to Bambu Studio at least once so your account/login state exists
   (the tool reads your saved profile; nothing is sent anywhere). On first run
   the tool locates your installed Bambu Studio for its signed binaries and
   certificates, and downloads the supported network plugin automatically from
   Bambu's CDN. If Bambu Studio is not installed, it downloads the official
   portable package once and uses that — no install required.

2. CLOSE Bambu Studio before running this — it uses its own copy of the
   plugin and will interfere with the capture.

3. No Bambu printer is required: the slicer RSA key is recovered by capturing
   the plugin's own signing computation (exponent-share capture).

4. Double-click  bambu_slicer_key_saver.exe

   A small window opens with an estimated progress bar, elapsed time, and a
   normal-range ceiling (slower PCs are assumed to take twice the reference
   timings). The bar advances while each key is recovered and jumps when a key
   finishes. As each key is recovered a line appears:

       [check]  Config AES key (network_engine.key)  ->  <path>

   When it finishes it shows how many of the three keys were extracted. The
   files are written next to the program (in an "autocap\out" folder).


COMMAND LINE (optional)
-----------------------

Running with any argument uses the console instead of the window:

    bambu_slicer_key_saver.exe --console         all three keys (console)
    bambu_slicer_key_saver.exe --console --app-cert
                                                also fetch the legacy cloud app key
    bambu_slicer_key_saver.exe --find-config-key config AES key only
    bambu_slicer_key_saver.exe --find-log-key    debug-log AES key only

If a key file already exists in the save location and the newly recovered key
differs from it, the old file is kept alongside as a dated backup, for example
slicer_key.20270102.pem, before the new key replaces it.


NOTES
-----

* Keep the folder together: run bambu_slicer_key_saver.exe from the extracted
  folder, with the bundled OpenSSL DLLs (libssl-*.dll, libcrypto-*.dll) and the
  resources\cert files beside it. The C++ runtime is linked statically, so no
  Visual C++ redistributable is needed. It finds the rest on the machine or
  downloads it: the signed Bambu Studio binaries and certificates come from
  your installed (or downloaded portable) Bambu Studio, and the supported
  network plugin is downloaded and cached on first run. The downloads use the
  system curl and tar (shipped with Windows 10+). First run therefore needs
  network access. (One small public printer certificate that Bambu Studio does
  not ship, and that cannot be downloaded, is embedded in the executable as a
  fallback; resources\cert\printer_leaf.cer overrides it.)
* Windows Defender or other antivirus may flag the tool because it reads
  another process's memory; allow it if prompted.
* These are YOUR OWN keys from YOUR installation. Keep the output files
  private — treat them like a password.
