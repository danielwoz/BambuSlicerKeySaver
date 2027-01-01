#pragma once
// The genuine printer leaf certificate the in-process broker presents in its
// cert_report so the plugin accepts the device certificate install. Bambu Studio
// does not ship this file and it cannot be downloaded, so it is embedded here;
// it is a small public certificate and does not change between plugin versions.
// An external resources\\cert\\printer_leaf.cer, when present, overrides it.
namespace bbl_printer_leaf {
inline constexpr const char kPrinterLeafCer[] =
R"PEM(-----BEGIN CERTIFICATE-----
MIIC4zCCAcsCFEBF9I8crSyPZFwRX8dmbUEaB+2uMA0GCSqGSIb3DQEBCwUAMEIx
CzAJBgNVBAYTAkNOMSIwIAYDVQQKDBlCQkwgVGVjaG5vbG9naWVzIENvLiwgTHRk
MQ8wDQYDVQQDDAZCQkwgQ0EwHhcNMjUwODI2MTQwMTAzWhcNMzUwODI0MTQwMTAz
WjAaMRgwFgYDVQQDDA8wOTM4QkM1ODI1MDIzMTIwggEiMA0GCSqGSIb3DQEBAQUA
A4IBDwAwggEKAoIBAQC6k/8iUikYXuPaolsPrPUQTa/Q6+2oI8z6TrinzU8x9Lr3
EutqDjHR7X/W4kzz8LWZjv4jaPLd9OGxqyaJB4Yd9gk5+lbaSajQG05S5f0xTbEf
tLvJq9SUXP/dLgFdDfjYK9jj2DlDgUfOACPXtA4whDQ9wZaVLh3I4fxCGZikvrWL
NnX7rAIpCZ3QoBbbC4y3V4rjf3WrSA3BZMINLDZoT2TWtLwLgZe/Oxj8ZpbdP7Vv
r/ZMSZU2sLOv4KSb+42hIWpWGylVXoqHKbY/3KCQLUKjwL4WFhc2GQLpBWUAFVq8
ObvgQe619D/0IvBJeBfOGgfnEsH4RyeTuyMcpgqfAgMBAAEwDQYJKoZIhvcNAQEL
BQADggEBAHvuYpKQD80ICzS2bTRarGmNgNYjXyYMmRC3Gn4gtrTdAN23PhAXClMf
RBMmlChUPevd6+D4q/CpkmV0NdTsUh8Icoj4LnRGOsNOeOaGGlNOe8k175r4MS8g
1hKAmj6jMS90r1vdni6u9I+F3ppPwcWLgWM2QGC6i3I1KI0tNBhJgksfIJrySOX8
dU+9w2oDg1j/B9QHx+6haBMzLGzeVPfvqfGCtzMnoo/c7QcOYO9tMfyaoedrRLWp
oajgyBP1EPpXlBltJWTEBaelUDznGOt8tEOQh0bMKRviVhubdPvEasnoGmyoQ0iv
18auM6PtqlXKiqLrrPsLaIob7UzIHIg=
-----END CERTIFICATE-----)PEM";
}  // namespace bbl_printer_leaf
