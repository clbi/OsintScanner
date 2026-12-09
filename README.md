# OsintScanner

Kartlägger en domäns internetexponerade yta: hittar subdomäner via öppna källor,
skannar öppna portar, visar vilken krypto varje tjänst kör och om den är
postkvantsäker, vilken serverprogramvara som svarar, och skriver en HTML-rapport som jämförs mot tidigare körningar.

> **Skanna bara domäner du äger eller har tillstånd att testa.**

## Status

| Steg | Innehåll | Status |
|---|---|---|
| 1 | Subdomäner från öppna källor, DNS-verifiering, färdiga binärer | ✅ |
| 2 | Portskanning (top-1000, försiktig/aggressiv) | ✅ |
| 3 | Krypto och postkvant (TLS, SSH, VPN) | ✅ |
| 4 | HTML-rapport med jämförelse mot tidigare körningar | ✅ |
| 5 | Identifiering av serverprogramvara (headers, banners) | ✅ |
| 6 | Nätägare per IP (RDAP, ASN) | ✅ |
| 7 | DNS-flik: alla poster, SPF, DMARC, DKIM, DNSSEC, MTA-STS m.m. | ✅ |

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

Eller bygg själv med Go 1.26+:

```sh
go install github.com/clbi/OsintScanner/cmd/osintscanner@latest
```

## Användning

```sh
osintscanner scan example.com
```

Varje körning sparar två filer i `osintscanner-results/`:

- `<domän>_<tid>.json`: all data från körningen
- `<domän>_<tid>.html`: rapporten, som jämförs mot tidigare JSON-filer för samma domän i katalogen

`<domän>.html` visar alltid den senaste körningen. Bygg om en rapport från sparad
data med `osintscanner report osintscanner-results/<fil>.json`.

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
| `-no-crypto` | Hoppa över krypto- och postkvantkontrollen |
| `-no-dns-records` | Hoppa över DNS-fliken (alla poster och e-post/DNSSEC-analys) |
| `-axfr` | Försök med zonöverföring (AXFR) mot namnservrarna. Görs också med `-aggressive` |
| `-no-vpn` | Hoppa över UDP-proberna för VPN (IKEv2, OpenVPN) och SSL-VPN-igenkänning |
| `-crypto-timeout 6s` | Timeout per handskakning |
| `-no-fingerprint` | Fråga inte tjänsterna vilken programvara de kör |
| `-no-owner` | Slå inte upp vem som äger nätet varje IP-adress ligger i |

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

## Rapporten

![Exempel på rapport](docs/report.png)

En enda HTML-fil utan externa beroenden, med ljust och mörkt läge:

- Nyckeltal med trend över tidigare körningar
- Postkvantkontrollen i två delar, nu och per körning: stöds PQC-nyckelutbyte, och är servercertifikatet PQC
- Förändringar sedan förra körningen: nya och försvunna subdomäner, nya och stängda portar, ändrad krypto (bättre ▲ eller sämre ▼)
- Ändrad programvara sedan förra körningen, t.ex. `nginx 1.24.0 → nginx 1.25.3`
- Sökbar och filtrerbar tabell över alla tjänster med identifierad programvara; klicka på en rad för programvara, headers, TLS-, certifikat-, SSH- eller IKE-detaljer och råd
- Nätägare: vem som äger nätet varje IP-adress ligger i, med AS, nät och abuse-kontakt
- Förändringar i nätägare: adresser som bytt ägare samt nya och försvunna ägare
- Subdomäner, källornas resultat och historik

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

## Nätägare

För varje IP-adress som subdomänerna pekar på tas reda på vem som äger nätet:

- **RDAP** (registrens efterföljare till WHOIS, via IANA:s förteckning över vilket register som ansvarar): nätblock (CIDR), nätnamn, organisation som innehar blocket, land, register (RIPE, ARIN, APNIC, LACNIC, AFRINIC) och abuse-kontakt.
- **Team Cymru IP-till-ASN** (över DNS): vilket AS som annonserar adressen, AS-namnet och BGP-prefixet.

Uppslagen cachas per nätblock, BGP-prefix och AS, så många adresser i samma nät kostar ett uppslag. Uppslagen är passiva och rör inte målet. Stäng av med `-no-owner`.

## DNS

För huvuddomänen och varje subdomän (högst `dns_max_names`, 500 som standard)
hämtas A, AAAA, CNAME, MX, NS, TXT och CAA. För huvuddomänen dessutom SOA,
DNSKEY/DS (DNSSEC), DMARC, DKIM under ett 30-tal vanliga selektorer, MTA-STS
(posten och policyfilen), TLS-RPT, BIMI och vanliga SRV-poster (SIP, XMPP,
autodiscover, CalDAV, IMAP, Kerberos …). Frågorna går till `-resolver` eller,
om den inte är satt, till 1.1.1.1 / 8.8.8.8 / 9.9.9.9, eftersom de validerar
DNSSEC.

Analysen flaggar bland annat saknad eller svag SPF (`+all`, `?all`, fler än 10
DNS-uppslag, flera SPF-poster), saknad DMARC eller `p=none`, korta DKIM-nycklar,
osignerad eller ovaliderad DNSSEC, saknad CAA och MTA-STS, en enda namnserver,
öppen zonöverföring och hängande CNAME (med varning för subdomain takeover på
kända molntjänster). DNSSEC och DKIM använder alltid klassiska signaturer; det
finns ännu ingen standardiserad postkvantalgoritm för dem.

Rapporten visar ändrade poster och nya eller åtgärdade DNS-problem jämfört med
förra körningen. SOA jämförs inte, eftersom serienumret ändras vid varje ändring.

## Krypto och postkvant

Postkvantkontrollen görs i två delar för varje tjänst, och rapporten visar dem var för sig:

| Del | Fråga | Svar |
|---|---|---|
| **1. Nyckelutbyte** (`pq.kex`) | Stöder tjänsten ett postkvant-nyckelutbyte, t.ex. X25519MLKEM768, mlkem768x25519-sha256 eller ML-KEM i IKEv2? Rapporten visar också om servern föredrar det. | `yes`, `no`, `unknown` |
| **2. Certifikat** (`pq.cert`) | Är servercertifikatet (för SSH: värdnyckeln) postkvant, t.ex. ML-DSA eller SLH-DSA? `partial` betyder att bara nyckeln eller bara signaturen är det. | `yes`, `partial`, `no`, `unknown`, `none` |

Resultatfiler från äldre versioner saknar `pq`; då räknas båda delarna fram ur TLS-, SSH- och IKE-detaljerna när de läses in, så jämförelsen fungerar bakåt.

Dessutom får varje tjänst en sammanvägd status:

| Status | Betydelse |
|---|---|
| **safe** | Både nyckelutbyte och autentisering är postkvantsäkra (t.ex. ML-KEM + ML-DSA) |
| **hybrid** | Postkvant-hybrid nyckelutbyte (t.ex. X25519MLKEM768) med klassisk autentisering. Skyddar mot "spara nu, dekryptera senare" |
| **vulnerable** | Endast klassiskt nyckelutbyte (RSA, ECDH, DH). Inspelad trafik kan dekrypteras av en framtida kvantdator |
| **unknown** | Tjänsten svarade men kryptot gick inte att avgöra utifrån |

Vad som kontrolleras:

- **TLS** (HTTPS och alla andra TLS-portar, samt STARTTLS för SMTP, IMAP, POP3 och FTP): version, chiffer, förhandlad grupp, vilka hybridgrupper som accepteras (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), om TLS 1.0/1.1 accepteras, certifikatets nyckel och signaturalgoritm (inkl. ML-DSA/SLH-DSA), giltighet och förtroende.
- **SSH**: serverns KEXINIT läses utan inloggning: nyckelutbyten (mlkem768x25519-sha256, sntrup761x25519-sha512), värdnycklar, chiffer och MAC, samt svaga äldre algoritmer.
- **IKEv2/IPsec** (UDP 500 och 4500): ett IKE_SA_INIT skickas med ML-KEM-512/768/1024 som extra nyckelutbyte enligt RFC 9370, och svaret visar om VPN-servern väljer ML-KEM.
- **OpenVPN** (UDP/TCP 1194): upptäcks om servern svarar utan tls-crypt.
- **SSL-VPN**: Fortinet, Cisco AnyConnect, Palo Alto GlobalProtect, Ivanti/Pulse, Citrix, SonicWall och Check Point känns igen på HTTPS-portar; deras TLS kontrolleras som ovan.
- **PPTP** (TCP 1723): markeras alltid som sårbart.

WireGuard svarar inte på okända avsändare och kan därför inte upptäckas utifrån.

## Serverprogramvara

Efter kryptokontrollen frågas varje öppen TCP-tjänst vad den kör, med bara det
en vanlig klient ser:

- **Webb** (HTTP och HTTPS): en enda `GET /` med rätt värdnamn. Headers som
  `Server`, `X-Powered-By`, `X-AspNet-Version` och `X-Generator`, kakor som
  `PHPSESSID` och `JSESSIONID`, sidans titel och `<meta name="generator">`
  (t.ex. WordPress 6.4). Omdirigeringar sparas men följs inte, så bara den
  skannade servern kontaktas.
- **Banners**: SSH (OpenSSH, Dropbear, …), FTP (vsftpd, ProFTPD, FileZilla, IIS),
  SMTP (Postfix, Exim, Exchange), IMAP/POP3 (Dovecot, Courier), MySQL/MariaDB
  och VNC. Bannern för IMAPS, POP3S och SMTPS läses över TLS.
- **Operativsystem** när tjänsten själv nämner det, t.ex. `(Ubuntu)`.

I försiktigt läge får bara portar som ser ut som webbservrar en HTTP-förfrågan.
Med `-aggressive` prövas även tysta portar med okänd tjänst. Uppgifterna är vad
servern påstår: de kan vara dolda eller förfalskade.

## Släppa en ny version

Antingen pusha en tagg:

```sh
git tag v0.1.0 && git push origin v0.1.0
```

eller gå till **Actions → Release → Run workflow** och skriv versionen (t.ex. `v0.1.0`),
så skapar arbetsflödet taggen själv. GitHub Actions bygger då binärer för macOS, Linux och Windows med GoReleaser och
lägger upp dem under Releases.
