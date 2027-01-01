Bambu Slicer Key Saver (Windows)
================================

Recovers, from the Bambu networking plugin already installed with Bambu Studio,
the keys that identify your slicer to Bambu's services:

  * Slicer RSA key          (slicer_key.txt / slicer_key.pem)
  * Config AES key           (network_engine.key / config_key.txt)
  * Debug-log AES key        (debug_log.key / log_key.txt)
  * Cloud app key            (appcert_out\app_key.pem, with app_cert.pem)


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

3. For the slicer RSA key, have a Bambu printer powered on and reachable on
   the same network (LAN). The other three keys do not need a printer.

4. Double-click  bambu_slicer_key_saver.exe

   A small window opens with an estimated progress bar, elapsed time, and a
   normal-range ceiling (slower PCs are assumed to take twice the reference
   timings). The bar advances while each key is recovered and jumps when a key
   finishes. As each key is recovered a line appears:

       [check]  Config AES key (network_engine.key)  ->  <path>

   When it finishes it shows how many of the four keys were extracted. The
   files are written next to the program (in an "autocap\out" folder).

If no printer is found, the tool warns you and asks whether to continue with
just the other three keys.


COMMAND LINE (optional)
-----------------------

Running with any argument uses the console instead of the window:

    bambu_slicer_key_saver.exe --auto-capture   all four keys (needs a printer)
    bambu_slicer_key_saver.exe --auto           slicer RSA key only, no printer
    bambu_slicer_key_saver.exe --find-config-key config AES key only
    bambu_slicer_key_saver.exe --find-log-key    debug-log AES key only


NOTES
-----

* This is a single self-contained executable: OpenSSL and the C++ runtime are
  linked statically, so no extra DLLs or resources folder travel with it. It
  finds everything else on the machine or downloads it: the signed Bambu Studio
  binaries and certificates come from your installed (or downloaded portable)
  Bambu Studio, and the supported network plugin is downloaded and cached on
  first run. The downloads use the system curl and tar (shipped with Windows
  10+). First run therefore needs network access. (One small public printer
  certificate that Bambu Studio does not ship, and that cannot be downloaded,
  is the single piece carried inside the executable.)
* Windows Defender or other antivirus may flag the tool because it reads
  another process's memory; allow it if prompted.
* These are YOUR OWN keys from YOUR installation. Keep the output files
  private — treat them like a password.
