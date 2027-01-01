[Deutsch](README.de.md) · [English](README.md) · [Türkçe](README.tr.md)

# Spurenjäger

[![PyPI](https://img.shields.io/pypi/v/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![Python](https://img.shields.io/pypi/pyversions/spurenjaeger)](https://pypi.org/project/spurenjaeger/)
[![Lizenz](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](https://github.com/alikiratli/spurenjaeger/blob/main/LICENSE)

Überwachung von Authentifizierungsprotokollen unter Linux. Spurenjäger
beobachtet `auth.log` bzw. das systemd-Journal auf Anmeldeaktivität, liest die
Quell-IP jedes Versuchs aus und löst — sofern die Gegenstelle im selben
Layer-2-Netz liegt — deren MAC-Adresse aus der Nachbartabelle des Kernels auf.

Gebaut für Systeme der Debian-Familie (Kali, Debian, Ubuntu); der Kern hat
**keine Fremdabhängigkeiten**, nur die Python-Standardbibliothek.

![Die GTK-Oberfläche mit laufenden Anmeldeereignissen; im Detailbereich ist eine
erfolgreiche Publickey-Anmeldung einer Gegenstelle im lokalen Subnetz geöffnet,
deren MAC-Adresse aufgelöst
wurde](https://raw.githubusercontent.com/alikiratli/spurenjaeger/main/docs/screenshot-gui.png)

```
TIME                 EVENT                  USER      ORIGIN          MAC                SCOPE
2026-08-10 21:30:01  login_success          root      192.168.1.42    a4:83:e7:2b:19:c0  same subnet
2026-08-10 21:30:02  login_failure          admin     203.0.113.19    -                  routed
2026-08-10 21:30:03  privilege_escalation   kali      pts/0           -                  -
```

## Was ehrlich berichtet wird

Die MAC-Zuordnung hat eine harte physikalische Grenze, und das Werkzeug
respektiert sie, statt zu raten:

| Lage der Gegenstelle | MAC ermittelbar | Was Spurenjäger meldet |
|---|---|---|
| Im selben Subnetz wie eine unserer Schnittstellen | ja | die MAC aus der ARP-/NDP-Tabelle |
| Geroutet (Internet, anderes VLAN) | **nein** | `routed — peer MAC is not observable from here` |
| Loopback | entfällt | `connection originated on this host` |
| Keine Quell-IP (Konsole, `sudo` an einem TTY) | entfällt | `no network peer (local session)` |

Bei einer gerouteten Verbindung wird der Layer-2-Header an jedem Hop neu
geschrieben; die einzige lokal sichtbare MAC-Adresse ist die des Gateways. Sie
als „MAC des Angreifers“ auszugeben wäre falsch — und wird deshalb nie getan.

## Brute-Force-Erkennung

Ereignisse werden pro Quelle über ein gleitendes Fenster korreliert. Drei Dinge
sind eine Meldung wert:

| Alarm | Löst aus, wenn |
|---|---|
| `brute_force` | genügend Fehlversuche einer Quelle innerhalb des Fensters (Vorgabe: 5 in 60 s) |
| `user_enumeration` | eine Quelle viele verschiedene Konten durchprobiert (Vorgabe: 4) |
| `success_after_failures` | eine Anmeldung unmittelbar nach Fehlversuchen derselben Quelle **gelingt** — so sieht ein erfolgreicher Brute-Force-Angriff im Protokoll aus |

```
!! 2026-08-11 03:12:16  brute_force             203.0.113.19   5 failed attempts in 16s (root, admin, test, oracle) [routed, no MAC obtainable]
!! 2026-08-11 03:12:16  user_enumeration        203.0.113.19   4 different accounts tried in 16s (root, admin, test, oracle)
!! 2026-08-11 03:12:56  success_after_failures  192.168.1.42   kali logged in after 4 failed attempt(s) from this source within 9s [00:15:5d:ef:af:93]
```

Die Fenster werden am Zeitstempel des jeweiligen Ereignisses gemessen, nie an
der Uhr des auswertenden Systems. Ein Durchlauf über das Protokoll des Vormonats
erzeugt daher exakt die Alarme, die er im Livebetrieb erzeugt hätte.
Wiederholungen desselben Alarms für dieselbe Quelle werden fünf Minuten lang
unterdrückt: ein Angriff ist ein Alarm, nicht einer je Paket. Die Erkennung
läuft über alle Ereignisse, auch wenn die Anzeige gefiltert ist — die Sicht
einzuschränken darf nicht verändern, was als Angriff gilt.

Anpassbar über `--threshold N` und `--window SEKUNDEN`, abschaltbar mit
`--no-alerts`.

## Installation

Aus PyPI, auf jeder Distribution:

```bash
pipx install spurenjaeger      # oder: pip install --user spurenjaeger
```

Die grafische Oberfläche benötigt zusätzlich PyGObject, das aus der Distribution
kommen muss und nicht aus pip — auf Debian-Systemen
`sudo apt install python3-gi gir1.2-gtk-3.0`.

Als Debian-Paket (was Nutzer von Kali, Debian und Ubuntu wollen):

```bash
sudo apt install devscripts debhelper dh-python pybuild-plugin-pyproject \
                 python3-all python3-setuptools python3-pytest
dpkg-buildpackage -us -uc -b
sudo dpkg -i ../spurenjaeger_0.2.0_all.deb
sudo apt install -f          # zieht die empfohlenen GTK-Pakete nach
```

Oder direkt aus dem Quellbaum für die Entwicklung:

```bash
pip install -e .
```

Das Lesen von `/var/log/auth.log` setzt Mitgliedschaft in der Gruppe `adm`
voraus (unter Debian/Ubuntu/Kali für den Desktop-Benutzer voreingestellt) —
oder `sudo`.

## Verwendung

```bash
# auswerten, was bereits auf der Platte liegt, rotierte Dateien eingeschlossen
spurenjaeger scan

# nur Fehlversuche, mit Details
spurenjaeger scan -f -v

# live mitlesen
spurenjaeger watch

# nur Gegenstellen, deren MAC tatsächlich auflösbar ist
spurenjaeger watch --local-only

# maschinenlesbare Ausgabe
spurenjaeger scan --json

# was die Netzwerkschicht gerade sieht
spurenjaeger arp
```

Nützliche Schalter: `-l/--log <Pfad>`, `-j/--journal`, `-u/--user`, `--ip`,
`-n/--limit`, `--no-rotated`.

## Beweiskette (Chain of Custody)

Ein Befund ist nur so viel wert wie sein Verwahrnachweis. Ein Fall ist ein
Verzeichnis, und jeder Verwahrer schreibt darin seinen eigenen Stream: nur
anfügend, mit Hash-Kette. Jeder Eintrag trägt den Hash des vorangegangenen
Eintrags. Wird ein Eintrag verändert oder entfernt, brechen alle Hashes danach —
und jeder kann die Kette allein mit SHA-256 und den Dateien nachrechnen.

```bash
spurenjaeger ledger open 2026-014 -d "Laptop aus der Kaserne"
spurenjaeger ledger add /var/log/auth.log --id E1 -d "sichergestelltes SSH-Log"
spurenjaeger ledger note "Images gezogen, SSH-Log zuerst"

# ein zweiter Gutachter, an seinem eigenen Rechner, mit eigenem Stream
spurenjaeger ledger join -d "Speicheranalyse"
spurenjaeger ledger note "kein injizierter Code im Dump"

spurenjaeger ledger show
spurenjaeger ledger check --evidence E1     # Exit 3, wenn die Kette nicht hält
```

```
cases/2026-014/
  ledger-ali@lab01.jsonl          Wurzel: hat den Fall eröffnet, Images gezogen
  ledger-mehmet@lab02.jsonl       für die Speicheranalyse hinzugekommen
  ledger-ali@field-laptop.jsonl   vor Ort gesichert, danach hineinkopiert
```

**Ein Schreiber je Datei** ist der Kern der Sache: Verwahrung liegt bei einer
Person, und eine einzelne Datei, an die zwei Gutachter gleichzeitig anfügen, ist
eine beschädigte Datei. Die Aufteilung nach Schreiber macht diese Disziplin
strukturell statt bloß erhofft, und ein offline gesicherter Stream wird Teil des
Falls, indem er in das Verzeichnis kopiert wird.

**Warum das Beitreten zählt.** Ein Stream, der einem Fall beitritt, hält den
Kopf-Hash seines Elternteils zu genau diesem Zeitpunkt fest. Das Elternteil kann
seine eigene Geschichte vor diesem Punkt danach nicht mehr umschreiben, denn das
Kind — eine Datei, über die das Elternteil keine Kontrolle hat — würde nicht
mehr auflösen. Ein zweiter Verwahrer, der beitritt, gegenzeichnet damit faktisch
die Kette des ersten:

```
$ spurenjaeger ledger check
case 2026-014: FAILED - mehmet@lab02 does not link up: its parent ali@lab01
has no record with that head - the parent's history was rewritten, or this
stream belongs to another case
  ali@lab01 (root): 2 record(s), head 700870c08e913721
  mehmet@lab02 (from ali@lab01): 2 record(s), head 05f7a6ef5326e36a, LINK BROKEN
```

Die umgeschriebene Datei oben verifiziert *für sich genommen* einwandfrei. Es
ist der Geschwister-Stream, der sie auffliegen lässt.

`check` prüft jeden Stream, die Verknüpfungen zwischen ihnen und — mit
`--evidence` — rechnet den Hash einer registrierten Datei gegen den bei der
Registrierung genommenen Digest nach. Der Exit-Status ist ungleich null, sobald
davon etwas fehlschlägt, sodass sich der Befehl als Sperre in ein Skript hängen
lässt. Das Fallverzeichnis kommt aus `--case`, `$SPURENJAEGER_CASE` oder
`./spurenjaeger-case`.

Der Fall-Kopf — ein Digest über alle Streams, unabhängig von der Lesereihenfolge
— wird von `show` und `check` ausgegeben. Das ist der Wert, den man in einem
Gutachten zitiert oder einem zweiten Verwahrer übergibt: eine einzige Zeile,
außerhalb der Maschine festgehalten, schließt den verbleibenden Abstand zwischen
Manipulationserkennung und Manipulationssicherheit.

### Einen Durchlauf protokollieren

Mit `scan --case` hinterlässt ein ganz normaler Durchlauf einen Verwahrnachweis:
das Protokoll wird per Hash registriert, jedes ausgewertete Ereignis per Digest
festgehalten, und jeder Alarm als Befund geschrieben, gebunden an die
Ereignisse, auf denen er beruht.

```bash
spurenjaeger scan -l /mnt/evidence/auth.log --case cases/2026-021 \
    --evidence-id E1 --description "vor Ort gesichert am 2026-08-27"
...
3 alert(s):
  !! 21:00:30  success_after_failures  203.0.113.19  root logged in after 8 failed attempt(s)

recorded 9 event(s) and 3 finding(s) as E1 in stream ali@lab01, case head 8ecf22a9
```

Das Protokollieren ist bewusst opt-in. Ein Durchlauf, mit dem man sich etwas
ansieht, ist keine Untersuchung; einen Verwahrnachweis mit müßigen Blicken zu
füllen machte ihn weniger wert, nicht mehr. Anzeigefilter (`-u`, `--ip`, `-n`)
schränken nie ein, was festgehalten wird — aus demselben Grund, aus dem sie nie
einschränken, was korreliert wird.

Eine Quelle, die sich nicht festnageln lässt — das laufende Journal, dessen
Inhalt sich beim Lesen ändert — wird ausdrücklich als *unpinned* registriert
statt mit einem Digest versehen, der nichts bedeuten würde. Alles daraus
Abgeleitete bleibt dennoch über die Ereignis-Digests gebunden.

## Grafische Oberfläche

```bash
sudo apt install python3-gi gir1.2-gtk-3.0    # Distributionspakete, nicht PyPI
spurenjaeger-gui                              # oder: spurenjaeger-gui -l /var/log/auth.log -s
```

Laufende Ereignistabelle, nach Schweregrad eingefärbt; Filter für Fehlversuche
und für Gegenstellen mit tatsächlich auflösbarer MAC; ein Detailbereich, der die
Begründung der Zuordnung und die rohe Protokollzeile zeigt; JSON-Export dessen,
was gerade auf dem Schirm steht.

Der Monitor läuft in einem eigenen Thread und fasst GTK nie an: Ereignisse
erreichen das Fenster über eine Warteschlange, die in begrenzten Stapeln in der
Hauptschleife geleert wird — ein Schwall an Protokollverkehr kann die Oberfläche
also nicht einfrieren. Das automatische Scrollen pausiert, solange man
hochgescrollt etwas liest.

## Entwicklung ohne echte Angriffe

Ein Generator erzeugt realistischen Protokollverkehr, damit der Livebetrieb
geprüft werden kann, ohne tatsächliche Anmeldeversuche zu provozieren:

```bash
python tools/make_sample_log.py /tmp/sample-auth.log --count 200 --live
spurenjaeger watch -l /tmp/sample-auth.log -v      # in einem zweiten Terminal
```

Tests:

```bash
pip install -e ".[dev]"
pytest                      # GTK-Tests werden ohne PyGObject oder Display übersprungen
xvfb-run -a pytest          # schließt sie ein
```

## Aufbau

```
spurenjaeger/
  models.py          AuthEvent, EventType, NetworkScope
  parsers/
    syslog.py        Zeilenrahmung + Zeitstempel (BSD- und ISO-Format)
    rules.py         Regex-Regeln je Dienst (sshd, sudo, su, login)
  sources/
    logfile.py       tail -F mit Rotations-/Kürzungserkennung, .gz-Archive
    journal.py       journalctl --output=json als Strom
  network/
    arp.py           /proc/net/arp und `ip neigh`
    interfaces.py    angeschlossene Subnetze — entscheidet, ob es überhaupt eine MAC gibt
    resolver.py      Einordnung der Reichweite, Zwischenspeicher, ARP-Sondierung
  monitor.py         Quelle → Parser → Anreicherung
  detect.py          Korrelation im gleitenden Fenster zu Brute-Force-Alarmen
  evidence/
    event.py         quellunabhängiges Event — eine Form für jede forensische Eingabe
    ledger.py        der nur anfügende, hash-verkettete Stream eines Verwahrers
    case.py          Streams zu einem Fall gebunden, querverknüpft und prüfbar
    canonical.py     die eine Serialisierung, deren Hash maßgeblich ist
    adapters.py      AuthEvent / Alert → Event
  filters.py         das Filterprädikat, von beiden Oberflächen geteilt
  cli.py             Kommandozeile
  gui/
    window.py        Hauptfenster, Thread-Grenze, Fehleranzeige
    eventtable.py    gefilterte, automatisch scrollende Ereignisliste
    details.py       gewähltes Ereignis, Begründung der Zuordnung, Rohzeile
    app.py           Gtk.Application und ihre Optionen
data/
  spurenjaeger.desktop   Menüeintrag für Kali/GNOME/XFCE
debian/                  Debian-Paketierung (dh + pybuild), Handbuchseiten
```

Einen weiteren Dienst zu unterstützen heißt, eine `Rule` in `parsers/rules.py`
anzuhängen; sonst ändert sich nichts.

## Stand

Kern, Kommandozeile, GTK3-Oberfläche, Brute-Force-Erkennung, das
Verwahrverzeichnis und die Paketierung für Debian wie Arch funktionieren,
abgedeckt von 182 Tests. Das Debian-Paket ist lintian-sauber; das Arch-Paket
baut unter `makepkg` ohne namcap-Fehler.

Das Changelog zielt auf `unstable`, was Debian und Kali erwarten. Lintian auf
einem *Ubuntu*-Host meldet dafür `bad-distribution-in-changes-file`; dieser
Hinweis ist ein Artefakt der Host-Distribution, kein Paketierungsfehler.

Nächster Schritt Richtung Aufnahme in Kali: eine Anfrage auf
[bugs.kali.org](https://bugs.kali.org) eröffnen, die das Werkzeug, seine
Abhängigkeiten und die Abgrenzung zu bestehenden Werkzeugen beschreibt und auf
dieses Repository verweist.

Wohin das Werkzeug über Auth-Logs hinaus geht — ein neutrales Ereignisschema,
Triage gegen das Mengenproblem, Korrektur von Uhrenabweichungen über Quellen
hinweg — steht in [docs/roadmap.md](docs/roadmap.md) (englisch).

## Lizenz

GPL-3.0-or-later. Siehe [LICENSE](LICENSE).
