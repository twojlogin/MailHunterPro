# MailHunterPro

Lokalny analizator bezpieczeństwa e-mail (.eml): nagłówki, linki, załączniki, IOC, heurystyki phishingu i raporty JSON/HTML.

## Co robi

- Parsuje wiadomości `.eml` (`core/parser.py`).
- Liczy wynik ryzyka (0-100) i flagi (`core/security_analyzer.py` + detektory).
- Analizuje nagłówki SPF/DKIM/DMARC (`core/header_analyzer.py`).
- Wykrywa podszywanie pod markę (`core/brand_detector.py`), ukrytą treść (`core/hidden_content_detector.py`), trackery (`core/tracker_detector.py`), prompt-injection (`core/prompt_detector.py`).
- Wyciąga IOC (`core/ioc_extractor.py`) i sprawdza reputację URL (`core/url_reputation.py`).
- Generuje raporty JSON/HTML (`core/report_generator.py`).
- **Primary:** CLI + web dashboard (Flask, w tym skan skrzynki IMAP).
- **Legacy/opcjonalnie:** GUI Tkinter (`gui/main_gui.py`) — utrzymywana minimalnie, bez rozbudowy.

## Struktura projektu

- `core/` — silnik analizy: parser, detektory, scoring, DB, config, threat intel, MCP.
- `web/` — dashboard Flask + API (`/api/analyze`, `/api/batch`, `/api/scan`, `/api/stats`).
- `cli/` — narzędzia CLI (`awesome_cli.py`, `configure_accounts.py`).
- `gui/` — desktop GUI (Tkinter, **legacy/opcjonalne**).
- `integrations/` — integracje/skanery pomocnicze (rozbite na osobne moduły):
  - `domain_checker.py` — domena/WHOIS/TLD,
  - `content_analyzer.py` — analiza treści HTML/tekstu,
  - `attachment_scanner.py` — metadane załączników,
  - `email_cleaner.py` — operacje porządkowe (część TODO),
  - `scanners.py` — zgodnościowy shim (re-export).
- `security/` — hash checker, sandbox załączników, Tor (opcjonalnie).
- `tests/` — testy.
- `data/` — lokalne dane runtime (DB, raporty, kwarantanna, eksport).

## Instalacja / bootstrap środowiska

```bash
./install_bootstrap.sh          # utwórz/napraw .venv, zainstaluj zależności
./install_bootstrap.sh --update # wymuś aktualizację zależności
./install_bootstrap.sh --clean  # wyczyść cache i przebuduj środowisko
```

Skrypt tworzy `.venv`, instaluje/aktualizuje zależności i przygotowuje katalogi `data/` oraz `logs/`.

## Uruchomienie

```bash
./run.sh    # foreground (web dashboard)
./start.sh  # tło
./status.sh # status (lockfile + wykrycie portu)
./stop.sh   # zatrzymanie (lockfile + fallback po porcie)
```

`run.sh`/`start.sh` uruchomią bootstrap automatycznie, jeśli `.venv` nie istnieje.

Domyślnie: **tylko lokalnie** `127.0.0.1`, port startowy `5001` (auto-wybór kolejnego wolnego do `5050`).

Opcje:

```bash
MAILHUNTER_PORT=5055 ./run.sh
```

**Bezpieczeństwo bindu:** serwer odmawia bindowania na interfejs nielokalny (`0.0.0.0`/publiczny) bez jawnego `--allow-public`. Nie wystawiaj aplikacji na zewnątrz przypadkiem.

```bash
# NIEZALECANE (świadome wystawienie):
# python web/server.py --host 0.0.0.0 --port 5001 --allow-public
```

### Opcjonalnie: Cloudflare Tunnel

```bash
./run_tunnel.sh
```

Wymaga zainstalowanego `cloudflared`. Aplikacja zostaje lokalnie na `127.0.0.1` (wymuszone), a Cloudflare tworzy tunel. **Uwaga:** sam tunel Cloudflare jest publicznym adresem — używaj tylko świadomie i tylko gdy rozumiesz ryzyko.

## CLI

```bash
python cli/awesome_cli.py analyze suspicious.eml
python cli/awesome_cli.py batch ./emails/ --format both
python cli/awesome_cli.py scan-mailbox --account gmail_praca --folder INBOX --limit 20
```

## Konfiguracja kont

```bash
python cli/configure_accounts.py
```

Można też dodać/edytować/usunąć konta w web UI (zakładka **Mailbox / Konta IMAP**).

- Hasła są szyfrowane (Fernet) kluczem lokalnym `mailhunter.key`.
- `config.ini` i `mailhunter.key` są lokalne i ignorowane przez Git.

## Threat intel (ręcznie)

```bash
python core/threat_intel.py update
python core/threat_intel.py status
python core/threat_intel.py diff
python core/threat_intel.py selfcheck
```

Brak auto-startu feedów w tle.

## Zależności

Zobacz `requirements.txt` (m.in. `beautifulsoup4`, `requests`, `lxml`, `cryptography`, `flask`).

## Bezpieczeństwo

- Brak AI/LLM w `core/` (zasada projektu: treść maila nie jest instrukcją dla modelu).
- Opcjonalny `core/mcp_server.py` traktuje treść maila jako dane niezaufane i sanitizuje ją.
- Nie commituj sekretów: `.env`, `config.ini`, `mailhunter.key`, dane z `data/`.
