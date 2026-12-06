# OsintScanner

Kartlägger en domäns internetexponerade yta: hittar subdomäner via öppna källor,
skannar öppna portar, visar vilken krypto varje tjänst kör och om den är
postkvantsäker, och skriver en HTML-rapport som jämförs mot tidigare körningar.

> **Skanna bara domäner du äger eller har tillstånd att testa.**

## Status

| Steg | Innehåll | Status |
|---|---|---|
| 1 | Subdomäner från öppna källor, DNS-verifiering, färdiga binärer | ✅ |
| 2 | Portskanning (top-1000, försiktig/aggressiv) | Pågår |
| 3 | Krypto och postkvant (TLS, SSH, VPN) | Planerad |
| 4 | HTML-rapport med jämförelse mot tidigare körningar | Planerad |

## Installation

Ladda ner rätt fil för din dator från
[Releases](https://github.com/clbi/OsintScanner/releases):

| System | Fil |
|---|---|
| macOS, Apple Silicon | `osintscanner_<version>_macos_arm64.tar.gz` |
| macOS, Intel | `osintscanner_<version>_macos_amd64.tar.gz` |
| Linux | `osintscanner_<version>_linux_amd64.tar.gz` (eller `arm64`) |
| Windows | `osintscanner_<version>_windows_amd64.zip` |

Packa upp och kör `osintscanner`. På macOS kan du behöva ta bort karantänflaggan
första gången: `xattr -d com.apple.quarantine ./osintscanner`.

Eller bygg själv med Go 1.24+:

```sh
go install github.com/clbi/OsintScanner/cmd/osintscanner@latest
```

## Användning

```sh
osintscanner scan example.com
```

Resultatet sparas som `osintscanner-results/<domän>_<tid>.json`.

| Flagga | Betydelse |
|---|---|
| `-o DIR` | Katalog för resultat |
| `-config FIL` | JSON-konfig (skriv ut standardvärden med `osintscanner config`) |
| `-sources crtsh,certspotter` | Välj OSINT-källor (`osintscanner sources` listar dem) |
| `-resolver 1.1.1.1` | Använd en specifik DNS-server |
| `-no-brute` | Gissa inte vanliga subdomännamn i DNS |
| `-wordlist FIL` | Egen lista med namn att gissa |
| `-only-resolved` | Ta bara med namn som går att slå upp |
| `-q` | Ingen löpande utskrift |

Flaggor går före konfigfilen, som går före standardvärdena.

## OSINT-källor

Alla är gratis och kräver ingen API-nyckel.

| Källa | Typ |
|---|---|
| `crtsh` | Certificate Transparency (crt.sh) |
| `certspotter` | Certificate Transparency (SSLMate Cert Spotter) |
| `hackertarget` | Passiv DNS |
| `alienvault` | Passiv DNS (AlienVault OTX) |
| `anubis` | Subdomändatabas |
| `wayback` | Arkiverade URL:er (Wayback Machine) |
| `urlscan` | Publika urlscan.io-skanningar |
| `dns-guess` | Gissning av vanliga namn mot DNS, med wildcard-filtrering |

En källa som är nere eller har slut på kvot stoppar inte de andra; felet syns i resultatet.

## Släppa en ny version

```sh
git tag v0.1.0 && git push origin v0.1.0
```

GitHub Actions bygger då binärer för macOS, Linux och Windows med GoReleaser och
lägger upp dem under Releases.
