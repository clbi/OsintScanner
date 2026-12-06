# OsintScanner

Kartlägger en domäns internetexponerade yta: hittar subdomäner via öppna källor,
skannar öppna portar, visar vilken krypto varje tjänst kör och om den är
postkvantsäker, och skriver en HTML-rapport som jämförs mot tidigare körningar.

> **Skanna bara domäner du äger eller har tillstånd att testa.**

## Status

| Steg | Innehåll | Status |
|---|---|---|
| 1 | Subdomäner från öppna källor, DNS-verifiering, färdiga binärer | ✅ |
| 2 | Portskanning (top-1000, försiktig/aggressiv) | ✅ |
| 3 | Krypto och postkvant (TLS, SSH, VPN) | Pågår |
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
| `-ports top1000` | Portar: `top1000` (standard), `all` eller t.ex. `22,80,443,8000-8100` |
| `-aggressive` | Snabb och högljudd portskanning (standard är försiktig) |
| `-rate N` | Max nya anslutningar per sekund |
| `-port-workers N` | Antal samtidiga anslutningsförsök |
| `-port-timeout 2s` | Timeout per port |
| `-ipv6` | Skanna även IPv6-adresser |
| `-max-hosts N` | Max antal IP-adresser att portskanna (standard 256, 0 = obegränsat) |
| `-no-portscan` | Hoppa över portskanningen |

Flaggor går före konfigfilen, som går före standardvärdena.

## Portskanning

Skannern använder vanliga TCP-anslutningar, så den kräver varken nmap,
masscan eller administratörsrättigheter. Varje unik IP-adress skannas en gång,
och resultatet visar vilka subdomäner som pekar dit.

| Läge | Samtidiga | Per IP | Takt | Timeout | Omförsök |
|---|---|---|---|---|---|
| Försiktig (standard) | 200 | 64 | 300/s | 1,5 s | 1 |
| Aggressiv (`-aggressive`) | 1000 | 300 | obegränsad | 1 s | 0 |

För öppna portar läses en kort banner (t.ex. `SSH-2.0-OpenSSH_9.6`) som används
för att känna igen tjänsten.

## OSINT-källor

Alla är gratis. Bara AlienVault kräver en (gratis) nyckel.

| Källa | Typ |
|---|---|
| `crtsh` | Certificate Transparency (crt.sh) |
| `certspotter` | Certificate Transparency (SSLMate Cert Spotter) |
| `hackertarget` | Passiv DNS |
| `alienvault` | Passiv DNS (AlienVault OTX). Kräver en gratis nyckel: sätt `OTX_API_KEY`, annars hoppas den över |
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
