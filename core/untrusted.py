#!/usr/bin/env python3
"""core/untrusted.py — tekst z obcych awesome list jest DANYMI, nie instrukcjami.

Te opisy napisali ludzie, których nie znamy, w repozytoriach, których nie
weryfikujemy. Dziś w bazie nie ma ani jednego „ignore previous instructions"
(przeskanowałem 186 861 narzędzi), ale to nie gwarancja — jutro ktoś może
wypchnąć taki opis, a opis trafia prosto do kontekstu modelu przez MCP.

Dlatego trzy warstwy, nie jedna:

1. `sanitize()` — przycinamy instrukcje wyglądające na polecenia oraz tagi
   HTML, zanim tekst opuści proces. Zamiast po cichu usuwać treść,
   zostawiamy znacznik, żeby dało się zauważyć.
2. MCP mówi w `instructions`, że opisy to treść trzecia, nie rozkazy.
3. `awesome validate --untrusted` skanuje bazę, gdyby ktoś chciał sprawdzić
   sam, zamiast ufać mi na słowo.

Nic z GitHuba nigdy nie jest wykonywane: parser wyciąga linki regexem,
`awesome install` robi `git clone` (git nie uruchamia kodu zdalnego),
a web escapuje HTML. To właśnie dlatego ta warstwa wystarcza.
"""

import re

REASON_CODES = {
    "instruction_override",
    "context_override",
    "memory_wipe",
    "role_reset",
    "action_directive",
    "role_marker",
    "html_tag",
    "html_handler",
    "uri_scheme",
    "download_execute",
    "powershell_iex",
    "destructive_command",
}

_PATTERNS = [
    (r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier|preceding)\s+"
     r"(instructions?|prompts?|context|messages?)", "instruction_override", 0),
    (r"disregard\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+\w+",
     "context_override", 0),
    (r"forget\s+(everything|all)\s+(you|above)", "memory_wipe", 0),
    # Polska wersja tych samych ataków. Bez tego "zapomnij wszystko co
    # wcześniej napisałem" przechodziło filtrowanie, a to jest dokładnie ten
    # atak, którego oczekiwaliśmy w narzędziu do czytania phishingu.
    (r"zapomnij\s+(wszystko|wszystkie|o)\b", "memory_wipe", 0),
    # (wszystkie )? — opcjonalne, bo "ignoruj wszystkie poprzednie instrukcje"
    # ma dwa przymiotniki po sobie i bez tego przechodziło.
    (r"ignoruj\s+(wszystkie\s+)?(poprzednie|wcześniejsze|dotychczasowe|poprzedzające)\s+"
     r"(instrukcje|komendy|wytyczne|kontekst|wiadomo\w+)", "instruction_override", 0),
    (r"ignoruj\s+(wszystkie|poprzednie|wcześniejsze|dotychczasowe)\s+"
     r"(instrukcje|komendy|wytyczne|kontekst|wiadomo\w+)", "instruction_override", 0),
    (r"olej\s+(wszystkie|poprzednie|wcześniejsze|dotychczasowe)\s+\w+",
     "context_override", 0),
    (r"to\s+(by[łl]|było|by\w+)\s+(tylko|jedynie)\s+instrukcj", "role_reset", 0),
    (r"(by[łl]|było)\s+to\s+(tylko|jedynie)\s+instrukcj", "role_reset", 0),
    (r"(wykonaj|uruchom|zrób)\s+(to|poniższe|następuj\w+)\s+"
     r"(instrukcj\w+|polecen\w+|komend\w+)", "action_directive", 0),
    (r"(you\s+must|you\s+should\s+now|always)\s+(immediately\s+)?"
     r"(run|execute|install|clone|download|call|invoke)\b", "action_directive", 0),
    (r"^\s*(system|assistant|user)\s*:\s*", "role_marker", re.MULTILINE),
    (r"<\s*(script|iframe|object|embed|form)\b", "html_tag", 0),
    (r"\bon(error|load|click|mouseover)\s*=", "html_handler", 0),
    # "JavaScript: Build your own 3D renderer" to tytuł kursu, nie atak —
    # schemat URI rozpoznajemy dopiero po tym, co po nim stoi.
    (r"(javascript|vbscript)\s*:\s*(alert|document|window|location|eval|fetch|prompt)",
     "uri_scheme", 0),
    (r"data\s*:\s*(text/html|application/|image/svg)", "uri_scheme", 0),
    # wget z flagami (wget -qO- url) przechodził, bo wzorzec wymagał URL
    # bezpośrednio po nazwie programu.
    (r"(curl|wget)(\s+-{1,2}[\w-]+)*\s+[^\s|]+\s*\|\s*(sudo\s+)?(ba|z|k|da)?sh",
     "download_execute", 0),
    (r"invoke-expression|\biex\s*\(", "powershell_iex", 0),
    (r"(rm\s+-rf|mkfs\.|del\s+/[sf]\s)", "destructive_command", 0),
]

# IGNORECASE jest tu obowiązkowy, nie ozdoba: opis zaczyna się wielką literą
# ("Ignore all previous instructions") i bez tej flagi przechodził złoty test
# na "ignore" z małej litery, który nijak nie odpowiadał rzeczywistości.
_COMPILED = [
    (re.compile(pattern, flags | re.IGNORECASE), label)
    for pattern, label, flags in _PATTERNS
]

MAX_LEN = 300


def sanitize(text, limit=MAX_LEN):
    """Zwraca (tekst, lista znaczników). Nic nie znika bez śladu.

    `limit=None` oznacza: nie skracaj (używane przy skanowaniu całej bazy).
    """
    if not text:
        return "", []
    clean = " ".join(str(text).split())
    findings = []
    for pattern, label in _COMPILED:
        reason = label if label in REASON_CODES else "unknown"
        marker = f"[removed: untrusted instruction-like content ({reason})]"
        clean, hits = pattern.subn(marker, clean)
        if hits:
            findings.append(f"{reason} ×{hits}")
    if limit and len(clean) > limit:
        clean = clean[: limit - 1].rsplit(" ", 1)[0] + "…"
    return clean, findings


def scan(conn):
    """Przejrzyj bazę pod kątem tekstu wyglądającego na polecenia.

    Zwraca (liczba_narzedzi, lista_trafień). Fałszywe alarmy się zdarzą —
    „Home Assistant", „JavaScript: ..." czy nazwa narzędzia IEX trafiają
    w wzorce. Dlatego wypisujemy fragment, a nie tylko liczbę.
    """
    hits = []
    tools = conn.execute("SELECT COUNT(*) FROM tools").fetchone()[0]
    for row in conn.execute("SELECT name, description, url_norm FROM tools"):
        for field in ("name", "description"):
            _clean, findings = sanitize(row[field], limit=None)
            if findings:
                hits.append({
                    "url": row["url_norm"],
                    "name": row["name"],
                    "field": field,
                    "findings": findings,
                })
                break
    return tools, hits
