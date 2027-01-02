# ADR 0002: Validation-Runner: Starthelfer, Stempel, Sandbox

- Status: vorgeschlagen
- Datum: 2026-12-09
- Geltungsbereich: `crates/trapd-validation/` (neu),
  `crates/trapd-detection/src/validation_registry.rs` (neu),
  `agent/src/validation/{mod,runner,exec_helper,journal,report,scheduler}.rs` (neu),
  `agent/src/main.rs` (`consume_batch_with`, Unterkommandos),
  `agent/src/prevention/engine/events.rs`, `deploy/trapd-agent.service` (unverändert)
- Verwandt: Backend-Spec `docs/superpowers/specs/2026-12-09-proven-coverage-design.md`
  (K1, K3, K10, §7) und Plan `docs/superpowers/plans/2026-12-09-proven-coverage.md`
  im Repo TRAPD; Backend-ADRs B-0008, B-0009, B-0010; Honeytoken-Self-Test
  (`crates/trapd-detection/src/selftest.rs`, `agent/src/deception/selftest.rs`)

Dieses ADR ist auf Deutsch, weil Spec und Plan des Features es sind.

## Kontext

Proven Coverage lässt den Agent regelmäßig harmlose, einkompilierte
Angriffssimulationen („Szenarien“) ausführen. Das Backend wertet die
markierten Events in einer getrennten Validierungsspur aus und meldet, ob die
Erkennung gefeuert hat und wo die Kette gebrochen ist.

Fakten aus dem Code, die das Design formen:

- **Die Unit sperrt den Agent ein, Kinder erben das.**
  `deploy/trapd-agent.service`: `ProtectSystem=strict`, schreibbar nur
  `/etc/trapd`, `/var/lib/trapd`, `/var/log/trapd` (plus die API-Dateisysteme
  `/dev`, `/proc`, `/sys`); `ProtectHome=read-only`; `PrivateTmp=false`, aber
  `/tmp` ist unter `strict` schreibgeschützt; `NoNewPrivileges=true`;
  `RestrictSUIDSGID`, `RestrictNamespaces`, `MemoryDenyWriteExecute`,
  `SystemCallFilter=@system-service @network-io @file-system @process bpf perf_event_open`.
- **Das Capability-Bounding-Set** ist `CAP_NET_ADMIN CAP_SYS_PTRACE CAP_BPF
  CAP_PERFMON CAP_NET_RAW CAP_IPC_LOCK CAP_LINUX_IMMUTABLE CAP_DAC_READ_SEARCH
  CAP_KILL CAP_CHOWN CAP_FOWNER`. Es fehlen `CAP_SETUID`, `CAP_SETGID`,
  `CAP_SETPCAP`, `CAP_SYS_ADMIN`, `CAP_SYS_MODULE`, `CAP_DAC_OVERRIDE`,
  `CAP_AUDIT_CONTROL`. Ohne `CAP_SETUID` kann der Agent einen Kindprozess
  nicht auf einen unprivilegierten Benutzer wechseln. Ohne `CAP_SETPCAP` kann
  er das Bounding-Set des Kindes nicht verkleinern.
- **Exec-Events kommen asynchron.** Der Kernel meldet `execve` über eBPF oder
  den `/proc`-Poller. Das Event kann im Agent ankommen, bevor der Runner die
  PID kennt.
- **Selbstausschluss gilt nur für die Agent-PID.** Die Sensoren verwerfen
  Events mit `pid == std::process::id()` (zum Beispiel
  `collectors/linux/sensitive_files.rs`, `collectors/linux/network.rs`).
  Kindprozesse des Agents werden normal gemeldet.
- **Jedes Event läuft durch `consume_batch_with`** (`agent/src/main.rs`), bevor
  es klassifiziert (`detection::sensor_policy::classify`), an die Prevention
  gegeben (`pipeline::try_tee`), an SIEM-Senken weitergereicht und gespoolt
  wird.
- **Auto-Response** reagiert auf `Detection`, `HoneytokenAccess` und
  `RansomwareIndicator` (`prevention/engine/events.rs`). Der Honeytoken-Pfad
  überspringt `data.selftest` schon heute
  (`engine/honeytoken.rs`). IoC-Regeln mit `block` töten unabhängig von
  `auto_response_enabled`.

## Entscheidung

1. **Starthelfer statt direktem Start.** Der Runner startet das eigene Binary
   als verstecktes Unterkommando `trapd-agent validation-exec`, angehalten vor
   dem Ziel. Er liest `(pid, start_time)` des Helfers aus `/proc/<pid>/stat`,
   trägt den Schlüssel ins Registry ein und gibt den Helfer erst danach über
   eine Pipe frei. `execve` behält PID und Startzeit. So ist jedes Event des
   Ziels zuordenbar, egal wann es im Agent ankommt.
2. **R0 heißt „wirkungslos durch Konstruktion“.** Ein R0-Szenario ist eines
   von zwei Dingen:
   - *Träger-Kommando*: ein Systembinary mit festen Argumenten, deren
     Angriffstext nur Argument eines No-ops ist. Linux:
     `/bin/sh -c ": '<Text>'"` (`:` ist ein Shell-Builtin, der Text steht in
     einfachen Anführungszeichen und wird nicht expandiert). Windows:
     `cmd.exe /D /C "rem <Text>"`.
   - *Verhaltensschritt*: der Helfer führt selbst genau einen harmlosen
     Systemaufruf aus, zum Beispiel `open("/etc/shadow", O_RDONLY)` und sofort
     `close`, ohne `read`; oder einen Verbindungsversuch zu `127.0.0.1`.
   Das Szenario wäre auch ohne Sandbox wirkungslos. Die Sandbox ist die zweite
   Linie, nicht die Begründung.
3. **Sandbox als zweite Linie** im Helfer vor der Freigabe (Linux):
   leere Umgebung, rlimits, `PR_SET_PDEATHSIG`, eigene Sitzung und
   Prozessgruppe mit hartem Timeout, `PR_SET_NO_NEW_PRIVS`, leere
   Capability-Sets, seccomp-Deny-Liste (best effort), optional Landlock
   (best effort). Einzelheiten unter „Design“.
4. **`CAP_SETUID` und `CAP_SETPCAP` kommen nicht in die Unit.** Begründung
   unter „Alternativen“.
5. **Stempel an einer Stelle:** als erste Anweisung im Schleifenrumpf von
   `consume_batch_with`, also vor `checkpoints.is_retry`, vor
   `sensor_policy::classify`, vor dem Prevention-Tee, vor SIEM und Spool.
6. **Journal** `<state>/validation/journal.json` für Aufräumen nach Absturz.
7. **Markierte Events lösen keine Host-Reaktion aus.** Vor
   `auto_respond_detection`, `auto_respond_ransomware` und
   `respond_honeytoken` wird der Marker geprüft. `enforce_exec` bleibt aktiv.

## Alternativen

| Option | Warum nicht |
| --- | --- |
| `CAP_SETUID`/`CAP_SETGID` in die Unit, Kind läuft als `nobody` | Vergrößert die Rechte des Agents dauerhaft, für ein Testfeature. Ein kompromittierter Agent-Prozess könnte dann jede Benutzer-ID annehmen. Das Bounding-Set ist bewusst minimal und im Unit-Kommentar je Capability begründet. R0 braucht den Benutzerwechsel nicht, weil es wirkungslos durch Konstruktion ist. |
| `CAP_SETPCAP` in die Unit, Bounding-Set des Kindes leeren | Gleiches Argument. Außerdem erlaubt `CAP_SETPCAP` das Setzen von Securebits und das Weitergeben von Capabilities an andere Prozesse. |
| Kind direkt starten (`Command::spawn`) und danach registrieren | Das Exec-Event kann vor der Registrierung verarbeitet werden. Es bliebe unmarkiert und würde ein echter Alert. |
| Marker aus Kommandozeile, Umgebung oder Programmname ableiten | Von jedem beobachteten Prozess fälschbar (ADR B-0010). |
| Transiente systemd-Unit (`systemd-run`, `DynamicUser=yes`) | Braucht Zugriff auf die D-Bus-API von systemd (neue, privilegierte Schnittstelle). Das Kind ist kein Nachkomme des Agents; die PID ist erst nach dem Start bekannt, das Wettrennen aus Punkt 1 kehrt zurück. Nur auf systemd-Hosts. |
| Auf seccomp verlassen statt auf Konstruktion | seccomp kann Pfade nicht prüfen, und `/proc/sys` bleibt für uid 0 beschreibbar (siehe Sicherheit). Ein Filter ist eine Grenze für Fehler, kein Freibrief für wirksame Szenarien. |
| Kurzschluss-Träger `sh -c 'false && <Kommando>'` für Regeln, die den Programmnamen über `\|cmd` lesen | Wirkungslos nur, solange der Text keine eigenen Trennzeichen (`;`, Zeilenumbruch) enthält. Ein Tippfehler im Katalog führt das Kommando aus. Verworfen zugunsten der Attrappe (offene Frage 1). |

## Design

### Ablauf je Szenario (Linux)

1. Voraussetzungen prüfen (Plattform, Risikoklasse ≤ `max_risk`, Szenario
   nicht abgeschaltet, Programm vorhanden).
2. Journal schreiben: `run_id`, Szenario, Schritt, geplante Artefakte.
3. `registry.arm(run, scenario, step, ttl)`.
4. Helfer starten: `/proc/self/exe validation-exec` mit fd 3 (Spezifikation)
   und fd 4 (Freigabe). Der Start erfolgt aus einem dauerhaften Thread des
   Runners, nicht aus dem Tokio-Blocking-Pool: `PR_SET_PDEATHSIG` feuert, wenn
   der *Thread* endet, der den Prozess erzeugt hat, und Pool-Threads enden nach
   Leerlauf.
5. `(pid, start_time)` lesen. Fehlt die Startzeit: Helfer beenden,
   `spawn_failed`. Sonst `registry.add_proc(pid, start)`.
6. Freigabe-Byte schreiben. Der Helfer führt `execve` oder den
   Verhaltensschritt aus.
7. Warten bis zum Timeout (Standard 10 s). Danach `SIGKILL` an die ganze
   Prozessgruppe.
8. Beobachtungsfenster: eBPF 5 s; im Polling-Modus endet das Träger-Skript mit
   `; sleep N; :`. Das abschließende `:` verhindert, dass die Shell `sleep`
   per `exec` an ihre Stelle setzt und so die Kommandozeile vor dem nächsten
   Poll (3 s) verliert.
9. Aufräumen (`<state>/validation/tmp` leeren), `registry.disarm(RETAIN)`,
   Journal-Eintrag schließen.

Das erste Exec-Event des Helfers selbst (`trapd-agent validation-exec`) kann
vor Schritt 5 eintreffen und bleibt dann unmarkiert. Es ist ein echtes,
harmloses Event; keine Paketregel matcht darauf. Erst das Event nach
`execve` gehört zum Szenario.

### Der Helfer vor der Freigabe

1. Spezifikation von fd 3 lesen: Szenario-ID, Variante, Schritt. Keine
   Argumente von außen: Programm und Argumente kommen aus dem einkompilierten
   Katalog (`trapd-validation`). Unbekannte ID: Ende mit Fehler, kein `execve`.
2. `setsid()`, `prctl(PR_SET_PDEATHSIG, SIGKILL)`, danach `getppid()` prüfen
   (Elternprozess schon weg: Ende).
3. Alle Deskriptoren ≥ 3 außer fd 4 schließen (`close_range`). Umgebung
   ersetzen: `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C`,
   `HOME=<state>/validation/tmp`. `chdir` dorthin.
4. rlimits: CPU 5 s, Adressraum 256 MiB, Dateigröße 1 MiB, offene Dateien 64,
   Core 0. Kein `RLIMIT_NPROC`: es zählt alle Prozesse von uid 0 auf dem Host.
5. `prctl(PR_SET_NO_NEW_PRIVS, 1)`. Unter der Unit ist es schon gesetzt; ohne
   Unit (Container, Handstart) setzt der Helfer es selbst. Es ist auch
   Voraussetzung für seccomp ohne `CAP_SYS_ADMIN`.
6. Effektive, erlaubte, vererbbare und Ambient-Capabilities leeren. Ausnahme:
   ein `OpenClose`-Schritt behält bis zum `close` nur `CAP_DAC_READ_SEARCH`
   effektiv, siehe offene Frage 3.
7. seccomp-Filter installieren (Deny-Liste, Rückgabe `EPERM`):
   `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`,
   `pidfd_send_signal`, `ptrace`, `process_vm_readv`, `process_vm_writev`,
   `bpf`, `perf_event_open`, `mount`, `umount2`, `pivot_root`, `move_mount`,
   `fsopen`, `fsmount`, `open_tree`, `init_module`, `finit_module`,
   `delete_module`, `kexec_load`, `kexec_file_load`, `reboot`, `chown`,
   `fchown`, `lchown`, `fchownat`, `chmod`, `fchmod`, `fchmodat`, `setns`,
   `unshare`. Der Filter kommt zum geerbten `SystemCallFilter` der Unit dazu.
   Best effort: Schlägt die Installation fehl (Plan 0.7), läuft das Szenario
   trotzdem, und der Bericht trägt `sandbox.seccomp = false`.
8. Optional Landlock (Kernel ≥ 5.13, ohne Capability): Schreiben nur unter
   `<state>/validation/tmp`, Lesen überall. Best effort wie seccomp, im
   Bericht als `sandbox.landlock`.
9. Auf das Freigabe-Byte warten (höchstens 5 s, sonst Ende). Dann `execve`
   oder den Verhaltensschritt ausführen und mit dessen Ergebnis enden.

Zu Punkt 6: Die Spec nimmt an, dass root nach `execve` das Bounding-Set
zurückbekommt. Laut Kernel-Code (`security/commoncap.c`,
`cap_bprm_creds_from_file`) wird unter `no_new_privs` die erlaubte Menge nach
`execve` auf die vorherige begrenzt; root erhielte dann keine Capabilities
zurück. Das ist nicht auf einem Host geprüft. Bis es geprüft ist, gilt die
vorsichtigere Annahme der Spec, und seccomp bleibt Pflichtbestandteil, wo es
sich installieren lässt.

Das Unterkommando verleiht niemandem Rechte. Wer es von Hand startet, bekommt
einen stärker eingeschränkten Prozess als zuvor. Sein Prozess wird nicht
markiert, weil der Marker aus dem Registry des Dienstes kommt, nicht aus dem
Programmnamen.

### Stempel in `consume_batch_with`

```rust
for mut event in batch {
    validation::stamp(&mut event);            // neu, erste Anweisung
    if checkpoints.is_retry(&event) { … }
    match detection::sensor_policy::classify(&mut event) { … }
    …
}
```

`validation::stamp` entfernt zuerst ein vorhandenes Feld `validation` (kein
Sensor setzt es; ein gesetztes Feld wäre ein Fehler) und setzt es dann aus
dem Registry. Regeln wie in Spec §7.2: Prozessschlüssel trifft, Elternschlüssel
trifft (Kind wird übernommen, höchstens 64 Schlüssel), `Path`/`Net` nur bei
exakter Gleichheit, ohne Startzeit nie.

Warum vor `classify`:

- `Disposition::Shadow` zählt Shadow-Treffer in die Sensorabdeckung
  (`telemetry::coverage::shadow_hit`). Markierte Events dürfen diesen Zähler
  nicht verändern.
- `Disposition::Suppressed` verwirft ein Host-only-Finding lokal. Für ein
  markiertes Event vermerkt das Registry stattdessen „lokal unterdrückt“ mit
  der Regel. Sonst sähe das Backend einen Verlust (`lost`) statt der Ursache
  `suppressed`.

Warum vor dem Prevention-Tee: Die Prevention-Engine erhält eine Kopie des
Events und braucht den Marker, um Auto-Response zu überspringen.

Warum vor SIEM: `siem_forward = false` hält markierte Events von Syslog/HEC
fern; bei `true` tragen sie den Marker (Spec K8).

Prüfpunkt: Gibt es Erzeuger, die Events am Konsumenten vorbei direkt in den
Spool schreiben, sehen sie den Stempel nicht. Vor der Umsetzung per Suche nach
`Spool::push` belegen.

### Journal

`<state>/validation/journal.json`, Modus `0600`, atomar geschrieben (temporäre
Datei, `fsync`, `rename`, `fsync` des Verzeichnisses). Inhalt: `run_id`,
Szenario, Schritt, Helfer `(pid, start_time)`, geplante Artefakte.

Beim Agent-Start, wenn ein Journal existiert:

1. Lebt der Helfer noch mit derselben Startzeit, wird seine Prozessgruppe
   beendet.
2. `<state>/validation/tmp` wird geleert. Nur dieses Verzeichnis, ohne
   Symlinks zu folgen (`O_NOFOLLOW`, Einträge per `unlinkat`).
3. Der offene Lauf kommt als `interrupted` in die Outbox.
4. Das Journal wird gelöscht.

### Auto-Response (Spec K10)

In `prevention/engine/events.rs` vor `auto_respond_detection`,
`auto_respond_ransomware` und `respond_honeytoken`:

```rust
if event.validation.is_some() {
    metrics().validation_response_skipped();
    return;
}
```

`enforce_exec` bleibt aktiv. Tötet es den Simulationsprozess (zum Beispiel
eine IoC-Regel mit `block`), meldet der Runner `killed_by_policy`; das Backend
wertet das als `prevented`. `enforce_network` und `enforce_dns_resolution`
laufen für markierte Events nicht.

### Windows (Phase 6, nur skizziert)

`CreateProcess` mit `CREATE_SUSPENDED`, PID und Erstellungszeit registrieren,
`ResumeThread`. Job Object mit `KILL_ON_JOB_CLOSE`, Prozesslimit 8,
Speicherlimit. Eingeschränktes Token (`CreateRestrictedToken`,
`DISABLE_MAX_PRIVILEGE`). Umgesetzt, aber nie auf Windows ausgeführt:
siehe Nachtrag 2026-12-10 „Windows-Runner“.

## Sicherheit

- **Restrisiko trotz Sandbox.** Unter der Unit bleiben für einen Prozess mit
  uid 0 ohne Capabilities beschreibbar: `/var/lib/trapd` (Spool, State),
  `/etc/trapd`, `/var/log/trapd`, `/dev` (auch `/dev/shm`) und Teile von
  `/proc/sys` (`ProtectKernelTunables=false`; viele Sysctls prüfen nur die
  Dateirechte). seccomp kann das nicht pfadgenau sperren. Landlock kann es,
  ist aber nicht überall verfügbar. Deshalb trägt die Konstruktion: R0-Träger
  schreiben nichts, Verhaltensschritte öffnen nur lesend.
- **Identität.** Markiert wird nur `(pid, start_time)` aus dem Registry, nie
  ein Name. Ein fremder Prozess mit identischer Kommandozeile bleibt
  unmarkiert (Abnahmekriterium 2).
- **Ressourcen.** Timeout und Gruppen-Kill begrenzen die Laufzeit, rlimits
  CPU und Speicher. Ratenlimit: höchstens 6 Läufe je Tag, 10 Minuten Abstand.
- **Dateien.** Journal, Outbox und `tmp` liegen unter `<state>/validation/`,
  Verzeichnis `0700`, Dateien `0600`.

## Testplan

1. Registry: falsche PID, richtige PID mit falscher Startzeit, fehlende
   Startzeit, Kind und Enkel, Schlüsselgrenze 64, Ablauf nach `RETAIN`.
2. Stempel: je Event-Variante mit Prozessidentität; identische Kommandozeile
   mit fremder PID bleibt unmarkiert; vorhandenes Feld wird überschrieben.
3. Stempel vor `classify`: markiertes Shadow-Finding verändert
   `coverage.shadow_hit` nicht; markiertes, lokal unterdrücktes Finding
   erscheint im Bericht als unterdrückt.
4. Helfer: unbekannte Szenario-ID ohne `execve`; ohne Freigabe-Byte Ende nach
   5 s; nach `execve` sind rlimits gesetzt, Deskriptoren geschlossen,
   Umgebung leer; `kill -9 1` aus dem Kind schlägt mit `EPERM` fehl, wenn
   seccomp aktiv ist.
5. PDEATHSIG: Agent stirbt während des Szenarios, Helfer stirbt mit; ein
   Pool-Thread, der endet, tötet den Helfer nicht (Start aus dem dauerhaften
   Thread).
6. Journal: Abbruch mitten im Lauf, Neustart räumt auf und meldet
   `interrupted`.
7. Auto-Response: markiertes `Detection`-Event mit
   `auto_response_action=isolate` isoliert nicht; unmarkiertes isoliert
   weiterhin; markierter Honeytoken-Zugriff löst nichts aus; `enforce_exec`
   tötet den markierten Prozess bei passender Block-Regel, Runner meldet
   `killed_by_policy`.
8. Nativ (Docker, Polling): `validation run --offline` erzeugt je Szenario
   mindestens ein markiertes Prozess-Event; `<state>/validation/tmp` ist
   danach leer.

## Umsetzung

Bündel A1 und A2 aus dem Plan (Phasen 1 und 2). Reihenfolge: Crate,
Registry, Stempel, Helfer, Runner, Journal, Offline-CLI; danach Command,
Config-Feld, Ankündigung/Bericht, Scheduler, Auto-Response-Sperre.

### Stand der Umsetzung (2026-12-09) und Abweichungen

Gebaut ist es anders als oben beschrieben. Wo dieser Abschnitt und der Rest
des ADRs sich widersprechen, gilt dieser Abschnitt.

- **Kein Unterkommando `validation-exec`.** Der Runner (`agent/src/validation/runner.rs`)
  startet das Ziel mit `std::process::Command` und härtet das Kind in
  `pre_exec`, also zwischen `fork` und `execve` im Kind selbst:
  - `setsid`;
  - `PR_SET_PDEATHSIG(SIGKILL)` mit `getppid`-Prüfung;
  - `PR_SET_NO_NEW_PRIVS`;
  - rlimits: Core 0, CPU 10 s, Dateigröße 0 (jeder Schreibversuch auf eine
    Datei endet mit `SIGXFSZ`), 64 offene Dateien, Adressraum 1 GiB;
  - leere Umgebung mit `PATH` und `LANG=C`, Arbeitsverzeichnis `/`;
    Standardein- und -ausgabe auf `/dev/null`.

  Dann schreibt das Kind seine PID in eine Hallo-Pipe und blockiert auf der
  Freigabe-Pipe. Ein Registrierungs-Thread liest die PID, liest die
  Startzeit aus `/proc/<pid>/stat` und trägt `(pid, start)` ins Registry ein.
  Erst danach schreibt er das Freigabe-Byte. Scheitert die Registrierung,
  schließt er die Pipe; das Kind liest EOF und endet ohne `execve`.

  `Command::spawn` kehrt erst nach `execve` zurück. Deshalb läuft die
  Registrierung in einem eigenen Thread, sonst gäbe es eine Verklemmung.
  Vorteile:
  - Es gibt kein unmarkiertes Exec-Event `trapd-agent validation-exec`.
  - Es gibt keinen zweiten Einstiegspunkt ins Binary.
  - Es gibt kein fd-3-Protokoll.
- **PDEATHSIG und Threads:** `run_scenario` läuft in einem Blocking-Thread
  und blockiert, bis das Kind geerntet und die Prozessgruppe getötet ist.
  Der erzeugende Thread lebt also mindestens so lange wie das Kind.
- **`OpenClose`** führt der Helfer nicht selbst aus. Stattdessen läuft
  `/bin/sh -c ': < "$1"' sh <Pfad>`: Die Shell öffnet und schließt die Datei,
  ohne zu lesen. Der Standardpfad ist `/etc/sudoers` (0440), siehe offene
  Frage 3.
- **`ConnectLoopback`** läuft als `/bin/bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1'`.
  Kein ausgeliefertes Szenario nutzt es bisher.
- **seccomp** ist umgesetzt. Ein klassischer BPF-Deny-Filter mit der
  Syscall-Liste aus Punkt 7 wird nach `PR_SET_NO_NEW_PRIVS` gesetzt. Fremde
  ABIs und x32 lehnt er ab. Der Filter ist best effort: Lehnt der Kernel ihn
  ab, läuft das Szenario trotzdem. Ein Test belegt, dass `kill -0` auf den
  Elternprozess mit `EPERM` scheitert und Träger-Skripte normal laufen.
- **Capabilities werden nicht geleert, Landlock fehlt.** Die Unit hat kein
  `CAP_SETPCAP`, und R0 ist wirkungslos durch Konstruktion. Landlock bleibt
  für Phase 8.
  Nachtrag 2026-12-10 (Plan 0.6): Mit dem Opt-in-Drop-in
  `deploy/trapd-agent-deception.conf` (Honeytokens) erben die Kinder
  zusätzlich `CAP_DAC_OVERRIDE`, `CAP_CHOWN`, `CAP_FOWNER` und Schreibrecht
  auf /home, /root, /srv, /opt. Begrenzt durch Konstruktion,
  `RLIMIT_FSIZE=0` und seccomp; leere Dateien anlegen oder löschen könnte ein
  Katalog-Kommando technisch. Offener Punkt: die Bounding-Set-Reduktion im
  Kind ohne `CAP_SETPCAP` (z. B. über einen kleinen Helfer mit
  `PR_CAPBSET_DROP` vor dem Ablegen der Capability) prüfen.
- **Registry** liegt in `agent/src/validation/registry.rs`, nicht in
  `trapd-detection`: Nur der Agent stempelt.
- **Stempel** steht nach `checkpoints.is_retry`. Wiederholte Events kommen
  aus dem Spool und tragen den Marker schon. Er steht vor
  `sensor_policy::classify`, dem Prevention-Tee, SIEM und Spool.
- **Lokal unterdrückte oder Schatten-Findings** werden für markierte Events
  trotzdem weitergeleitet. Das Backend bewertet Unterdrückung in der
  Validation-Lane, sonst könnte die Kettenansicht „suppression“ nie benennen.
  Ausgelöst wird lokal nichts.
- **Auto-Response-Sperre** in `prevention/engine/events.rs`: Markierte Events
  erreichen nur `enforce_exec`, nichts sonst. Das betrifft Netz-, DNS- und
  Honeytoken-Reaktion sowie die Auto-Response auf Detections und Ransomware.
  Tötet `enforce_exec` einen markierten Prozess, meldet der Runner
  `killed_by_policy` statt `blocked_external`.
- **SIEM:** Markierte Events gehen nur bei `validation.siem_forward = true`
  an die Senken des Agents.
- **Verluste vor dem Stempel:** Ein voller Kanal oder Ringpuffer verliert
  Events, bevor sie gestempelt werden. Deshalb meldet jedes Szenario
  `drops_during`, den Zuwachs der Drop-Zähler im Szenariofenster.

### Nachtrag (2026-12-10): R1-Szenarien, Attrappe, memfd (Plan 6.2, 6.3, 6.6)

**R1 ist Opt-in.** Risikoklasse R1 heißt: Das Szenario legt für die Dauer
eines Schritts ein TRAPD-eigenes Artefakt an (eine Datei oder ein anonymes
Speicherabbild) oder läuft minutenlang. Es bleibt wirkungslos durch
Konstruktion; R1 sagt nur, dass es etwas auf dem Host hinterlässt, das andere
Sicherheitsprodukte melden können (K8).

- `max_risk` der signierten Config ist standardmäßig `0` und wird auf `≤ 1`
  geklemmt. R1-Szenarien laufen nur bei `max_risk = 1`, sonst meldet der
  Runner `risk_not_allowed`, bevor irgendetwas geschrieben wird.
- Die Katalog-Lints erzwingen: Die Schritte `exec_decoy` und `memfd_exec`
  gibt es nur in Linux-Szenarien der Klasse R1. R0-Szenarien behalten alle
  Garantien unverändert; insbesondere bleibt `RLIMIT_FSIZE = 0` für jedes
  Szenario-Kind, auch für R1.
- Das Offline-CLI (`validation run --offline`) läuft mit `max_risk = 1`,
  hat aber keinen Memory-Scan: `lnx.memory.memfd_exec` meldet dort
  `prerequisite_missing`.

**Attrappe (offene Frage 1, für 6.2 entschieden).** `Step::ExecDecoy`
schreibt ein einkompiliertes Minimal-ELF (x86_64 und aarch64, 129 bzw. 132
Byte, ein `PT_LOAD`-Segment, ruft nur `exit_group(0)` auf, ignoriert seine
Argumente) nach `/dev/shm/trapd-validation/<name>` (`0500`), führt es aus und
löscht es nach dem Ernten. Schreiber ist der Agent, nicht das Kind.

- `/dev/shm` statt `<state>/validation/tmp`: Die Zielregel
  `ioa.download_and_execute` verlangt Ausführung aus `/tmp`, `/var/tmp` oder
  `/dev/shm`; unter `ProtectSystem=strict` ist nur `/dev/shm` beschreibbar.
- `/dev/shm` ist für alle beschreibbar. Der Runner legt das Verzeichnis mit
  `0700` an, öffnet es mit `O_NOFOLLOW|O_DIRECTORY` und prüft per `fstat`:
  Verzeichnis, Eigentümer = eigene euid, keine Gruppen- oder Fremdrechte.
  Sonst `spawn_failed` (`decoy_dir_untrusted`). Die Datei entsteht mit
  `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`. Wegen des Sticky-Bits kann niemand
  sonst das Verzeichnis zwischen Prüfung und `execve` umbenennen.
- Ist `/dev/shm` `noexec`, meldet der Runner `prerequisite_missing`
  (`noexec:/dev/shm`).
- Absturz: `journal::recover` löscht beim Start ein liegengebliebenes
  `/dev/shm/trapd-validation`, aber nur, wenn die obige Prüfung besteht.
- Eine Kopie von `/bin/true` bleibt verworfen (Multicall-Binaries).

Szenario `lnx.exec.staged_download_exec` (Plan 6.2): Träger-Shell, dann das
echte `curl`/`wget` mit `--version` (kein Netz), dann die Attrappe aus
`/dev/shm`. Das erfüllt die drei Stufen von `ioa.download_and_execute`
(Bindung nur über den Hostnamen, je ≤ 2 min) und beweist den Sequenzpfad
`val:<run_id>` im Backend. Grenzen: Stufen 2 und 3 enden sofort; der
3-s-Poller sieht sie nicht, nötig ist der eBPF-Exec-Sensor. Nicht auf einem
Host mit eBPF und Backend geprüft.

**Startdatei (2026-12-25, TRAPD#929).** `Step::StartupFile` lässt das Kind
eine leere Datei mit dem Namen einer Shell-Startdatei in
`/dev/shm/trapd-validation` anlegen (`sh -c ': > "$1"'`). Erlaubt sind nur die
Namen aus `STARTUP_FILES`; `exec_decoy` verweigert Punktnamen weiterhin.
Schreiber ist hier das Kind, weil der Sensor die eigenen Zugriffe des Agents
auslässt. `RLIMIT_FSIZE = 0` bleibt: Anlegen geht, hineinschreiben nicht.
Verzeichnisprüfung und Aufräumen sind dieselben wie bei der Attrappe. Der
Agent meldet denselben Zugriff auch als Fund `persistence.shell_init_modified`;
der Fund nennt dafür jetzt PID und Startzeit des Schreibers und wird darüber
dem Lauf zugeordnet, sonst entstünde bei jedem Lauf ein echter Alarm.

**Markerdateien und `absent:` (2027-01-02).** `Step::MarkerFile` ist derselbe
Schritt für einen Pfad mit Verzeichnissen. Erlaubt sind nur die Pfade aus
`MARKER_FILES`, immer unter `/dev/shm/trapd-validation`; dort sucht kein Dienst
danach. Der Agent legt die Verzeichnisse an (`0700`, Symlinks werden
abgelehnt), das Kind die leere Datei, der Agent entfernt danach alles. Liegt an
dem Platz schon etwas anderes als eine leere Datei, läuft der Schritt nicht
(`decoy_file_foreign`), und die Datei bleibt. Ein Szenario, dessen Regel einen
echten Systempfad wie `/etc/…` verlangt, gibt es nicht: Der Agent schreibt
nichts außerhalb seiner eigenen Verzeichnisse, auch nicht für einen Moment.

`absent:<Pfad>` in `requires` heißt: Das Szenario läuft nicht, solange der Pfad
existiert (`prerequisite_missing`). Ein Kommando darf einen Pfad unter
`/var/log/` nur nennen, wenn es mit `--version` beginnt und der Pfad so
eingetragen ist.

**memfd (Plan 6.3).** `Step::MemfdExec` ist so gebaut, dass das Kind nichts
schreibt:

1. Der Agent (nicht das Kind) legt mit `memfd_create("trapd-validation",
   MFD_CLOEXEC|MFD_ALLOW_SEALING[|MFD_EXEC])` ein memfd an, kopiert
   `/bin/sh` hinein (höchstens 64 MiB), versiegelt es
   (`SEAL_WRITE|SHRINK|GROW|SEAL`) und öffnet es über `/proc/self/fd/<n>`
   neu, nur lesend. Der schreibbare Deskriptor wird geschlossen, sonst
   scheitert `execve` mit `ETXTBSY`.
2. Das Kind durchläuft dieselbe Härtung wie jedes Szenario (inklusive
   `RLIMIT_FSIZE = 0` und seccomp) und ruft nach der Freigabe selbst
   `fexecve(memfd, ["sh", "-c", "sleep <s>; :"], {PATH, LANG})` auf. Die
   Shell bleibt aus dem memfd heraus aktiv und wartet auf `sleep`, das normal
   von der Platte läuft. Ursprünglich lief `/bin/sleep` selbst aus dem
   memfd; unter Ubuntu 26.04 (uutils coreutils, Multi-Call-Binary) endete es
   sofort mit Status 1, weil es sich nicht über argv identifiziert. `sh`
   (dash, busybox) nimmt seinen Namen aus argv. argv und envp
   werden vor `fork` gebaut. Schlägt `fexecve` fehl, endet das Kind, ohne
   etwas anderes auszuführen.
3. `<s>` = Memory-Scan-Intervall (mindestens 30 s, wie im Scanner) + 30 s.
   Bei abgeschaltetem Scan oder wenn `<s> + 10 s` nicht in den Timeout
   passt (Katalog: 600 s, Lint-Grenze für memfd-Szenarien 600 s, sonst
   60 s), meldet der Runner `prerequisite_missing`.

Markierung: Der Memory-Scan meldet `memory.memfd_exec` als `Detection` mit
`evidence.pid` und `evidence.process_start_time` (aus `/proc`, vom Agent
gelesen). Das Registry stempelt `Detection`-Events jetzt über diese Identität,
aber nur Kategorie `memory`; andere Findings können in `pid` ein Opfer oder
einen Dritten nennen und werden weiter nicht zugeordnet. Auto-Response:
Zusätzlich zur Sperre in der Event-Schleife kehrt `auto_respond` bei
markierten Events sofort zurück. Test: markiertes `memory.memfd_exec`
(kritisch, Konfidenz 90) löst weder `kill` noch `isolate` noch `alert` aus;
dasselbe Finding unmarkiert erreicht die Entscheidung.

Grenzen: Der Scanner arbeitet je Tick höchstens 250 ms und setzt danach mit
einem Cursor fort; auf Hosts mit sehr vielen Prozessen kann ein Durchlauf
mehr als ein Intervall brauchen, dann verfehlt das Szenario die Erkennung
(`lost`, nicht `prevented`). `MemoryDenyWriteExecute` und `SystemCallFilter`
der Unit (`memfd_create`, `execveat`) sind inzwischen unter der ausgelieferten
Unit geprüft (Nachtrag „Runner unter der ausgelieferten Unit“); zuerst geprüft
war der Ablauf im Container als root (Test
`memfd_step_runs_sleep_from_memory_and_needs_the_memory_scan`: Prozess läuft
aus `/memfd:trapd-validation`, `classify_region` liefert
`memory.memfd_exec`, `RLIMIT_FSIZE` ist 0).

### Nachtrag (2026-12-10): Windows-Runner (Plan 6.4, 6.5)

**Windows: nur in CI bzw. per Cross-Compilation kompiliert, nie ausgeführt.**
Geprüft ist `cargo xwin clippy --target x86_64-pc-windows-msvc -p trapd-agent
-p trapd-validation --all-targets -- -D warnings` auf Linux. Kein Test ist auf
einem Windows-Host gelaufen; Defender-/AMSI-Verhalten (K8) ist unbekannt. Der
Runner liegt in einer eigenen Datei (`agent/src/validation/runner_windows.rs`)
und einem eigenen Commit, damit er als Ganzes zurückgenommen werden kann.

Umsetzung (`imp` für `cfg(windows)`):

1. Job Object mit `KILL_ON_JOB_CLOSE`, höchstens 8 Prozessen, 256 MiB
   Job-Speicher, 10 s Job-CPU-Zeit, `DIE_ON_UNHANDLED_EXCEPTION`.
2. Eingeschränktes Token: `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` auf
   das eigene Primärtoken (alle Privilegien außer `SeChangeNotify` entfernt;
   für eine eingeschränkte Kopie des eigenen Tokens braucht
   `CreateProcessAsUserW` kein zusätzliches Privileg). Gruppen-SIDs werden
   nicht deaktiviert: Das Kind läuft weiter mit der Identität des Dienstes
   (SYSTEM), aber ohne Privilegien.
3. `CreateProcessAsUserW` mit `CREATE_SUSPENDED|CREATE_NO_WINDOW`, keine
   geerbten Handles, Arbeitsverzeichnis `System32`, Umgebung nur
   `PATH`, `SystemRoot`, `windir` (Programme aus `System32` brauchen
   `SystemRoot`). `%SystemRoot%` wird über `GetSystemWindowsDirectoryW`
   aufgelöst, nicht aus der Umgebung.
4. Kind in den Job, Startzeit per `GetProcessTimes` (FILETIME, derselbe Wert
   wie `trapd_platform::procstart`), `registry::add_child`, erst dann
   `ResumeThread`. Scheitert ein Schritt davor, wird das angehaltene Kind
   beendet, bevor es eine Instruktion ausgeführt hat.
5. Warten bis zum Timeout, danach `TerminateJobObject`; nach jedem Schritt
   wird der Job beendet (Nachkommen gehen mit).
6. `CreateProcess` scheitert mit `ERROR_VIRUS_INFECTED` oder
   `ERROR_ACCESS_DISABLED_BY_POLICY`: `blocked_external`.

Katalog-Lints für Windows: nur `exec`-Schritte auf `%SystemRoot%\System32\…`,
kein `$require`, keine Anführungszeichen in Argumenten. `cmd.exe` nur als
`cmd.exe /D /C "rem <Text>"` (`/D`: keine AutoRun-Befehle aus der Registry),
und `<Text>` enthält keinen cmd-Operator (`& | < > ^ % !`, Zeilenumbruch) und
beginnt nicht mit `/?`. So kann nichts nach `rem` ausgeführt werden.

Szenarien (alle R0): `win.discovery.burst` (whoami, hostname, ipconfig,
`arp -a`; lesend, ohne Netz; beweist den Korrelationspfad
`discovery.windows_burst`), `win.lolbin.certutil_carrier`,
`win.lolbin.mshta_carrier`, `win.lolbin.regsvr32_carrier` (Paketregeln
matchen die Shell-Zeile, die das Werkzeug nennt).

Nicht umgesetzt: Der Validierungsdienst (Ankündigung, Scheduler, Outbox) wird
im Windows-Dienst (`winsvc`) nicht gestartet; Windows-Läufe gibt es nur über
`trapd-agent validation run --offline` (im Einstiegspunkt `winsvc` erst seit
dem 2026-12-21 verdrahtet, vorher „unknown command"). Ob ETW-Prozess-Events
`process_start_time` als dieselbe FILETIME tragen, ist nicht auf einem Host
geprüft; ohne Übereinstimmung bleiben die Events unmarkiert (fail closed: sie
werden dann als echte Events behandelt, ein Grund mehr, den Dienst erst nach
einem Host-Test zu verdrahten).

### Nachtrag (2026-12-10): Runner unter der ausgelieferten Unit (Plan 0.7)

Geprüft in einem privilegierten Container (`ubuntu:24.04`, systemd 255 als
PID 1, cgroup v2, Kernel 6.18) mit der Unit, wie `deploy/deb/build-deb.sh` sie
ableitet (`/usr/bin/trapd-agent`, unverändert sonst). Eine Drop-in-Datei
ersetzt nur `ExecStart` (`trapd-agent validation run --offline` bzw. die
Test-Binärdatei `validation::`), `Type=oneshot`, `Restart=no`; alle
Sandbox-Einstellungen bleiben die der Unit. Ergebnis:

- **seccomp geht unter der Unit.** `prctl(PR_SET_SECCOMP)` liegt im
  erlaubten `SystemCallFilter` (`@process`), `NO_NEW_PRIVS` ist von der Unit
  schon gesetzt. Der Agent-Prozess hat `Seccomp_filters: 20` (systemd), jedes
  Schritt-Kind 21; der Filter überlebt `execve` (gemessen am `sleep` des
  Trägers). Test `seccomp_denies_signals_to_other_processes` grün unter der
  Unit. Offene Frage 2 ist damit beantwortet; R0 stützt sich auf
  Konstruktion, geerbte Unit-Sandbox und den eigenen Filter.
- **`MemoryDenyWriteExecute` setzt unter systemd 255 `PR_SET_MDWE`**
  (`PR_GET_MDWE` = 1 im Dienst), das an alle Kinder und über `execve` vererbt
  wird. Träger (`dash`, `sleep`), `nc`, `curl`, die Attrappe (ein
  `PT_LOAD` R+X) und `sh` aus dem memfd laufen damit. Ein künftiges Szenario
  mit einem JIT-Programm (etwa Node oder Java) würde unter
  der Unit scheitern; das ist eine Katalog-Grenze, kein Grund, die Unit zu
  lockern.
- **`memfd_create` mit `MFD_EXEC` und `fexecve`** gehen unter
  `SystemCallFilter` und MDWE (Test
  `memfd_step_runs_sleep_from_memory_and_needs_the_memory_scan` grün unter der
  Unit, auch mit `vm.memfd_noexec=1`). Mit `vm.memfd_noexec=2` (je
  PID-Namensraum) lehnt der Kernel `MFD_EXEC` mit `EACCES` ab; der Runner
  meldete das als `spawn_failed (memfd_create: Permission denied)`. Jetzt
  prüft er vor dem Szenario mit einem Probe-`memfd_create` und meldet
  `prerequisite_missing (memfd_noexec)` bzw. `(memfd_create_denied)` bei
  `EPERM` (Syscall-Filter, LSM).
- **`/dev/shm`** ist unter `ProtectSystem=strict` schreibbar (API-Dateisystem
  `/dev`); die Attrappe läuft, wenn `/dev/shm` ohne `noexec` gemountet ist
  (systemd-Standard). Mit `noexec` meldet der Runner unter der Unit
  `prerequisite_missing (noexec:/dev/shm)`.
- **`setsid`, `killpg`, rlimits** wie ohne Unit (Kinder: eigene Sitzung und
  Gruppe, `RLIMIT_FSIZE` 0, `RLIMIT_NOFILE` 64; Test
  `timeout_kills_the_group` grün).
- **`/etc/sudoers`** (`0440 root:root`) ist für den Agenten unter
  `ProtectSystem=strict` lesbar (Eigentümerrecht, `CAP_DAC_READ_SEARCH` im
  Bounding-Set).
- **`/tmp` ist für Agent und Kinder schreibgeschützt.** Kein Szenario schreibt
  dorthin. Nur Tests, die in `std::env::temp_dir()` schreiben, scheitern unter
  der Unit mit `EROFS`; unter der Unit laufen sie mit
  `TMPDIR=/var/lib/trapd` (`StateDirectory`).
- **Kinder behalten die Capabilities der Unit** (`CapEff`
  `0x000000c00008722d`, u. a. `CAP_SYS_PTRACE`, `CAP_NET_ADMIN`,
  `CAP_DAC_READ_SEARCH`). Wie oben beschrieben fehlt der Unit
  `CAP_SETPCAP`; der seccomp-Filter sperrt `ptrace`, Signale, `bpf`, Mounts.

Eine Änderung der Unit ist nicht nötig.

## Offene Fragen

1. **Attrappe für Regeln mit festem Programmnamen.** *(Für Regeln, die nur
   den Ort des Images prüfen, umgesetzt: siehe Nachtrag 2026-12-10. Für
   Regeln mit festem Programmnamen weiter offen.)* Viele Paketregeln
   verlangen `Image|endswith '/auditctl'`, `'/useradd'`, `'/chmod'`, `'/nc'`
   oder lesen den Programmnamen über `|cmd`. Ein `:`-Träger erfüllt das nicht.
   Vorschlag aus der Machbarkeitsmatrix (TRAPD
   `docs/audits/validation-feasibility-2026-12.md`): ein einkompiliertes
   Minimal-ELF je Architektur, das nur `exit_group(0)` ausführt. Der Runner
   schreibt es vor dem Start als `<state>/validation/tmp/<werkzeug>` (`0500`),
   trägt es ins Journal ein und löscht es danach. Eine Kopie von `/bin/true`
   ist ausdrücklich verworfen: Auf Systemen mit Multicall-Binaries (BusyBox,
   uutils) entscheidet `argv[0]`, welches Programm läuft; eine Kopie mit dem
   Namen `adduser` würde dort wirklich einen Benutzer anlegen. Braucht einen
   Nachtrag zu ADR B-0009 (erlaubte Programmverzeichnisse) und eine Prüfung,
   ob der Selbstschutz Ausführung aus `/var/lib/trapd` meldet.
2. **seccomp unter der Unit** (Plan 0.7): ob `seccomp(2)` im erlaubten
   `SystemCallFilter` liegt und der Filter `execve` überlebt. *Beantwortet
   (2026-12-10): ja, siehe Nachtrag „Runner unter der ausgelieferten Unit“.*
3. **`/etc/shadow` auf RHEL** hat Modus `0000`. Ohne Capability schlägt
   `open` dort mit `EACCES` fehl, bevor `vfs_open` aufgerufen wird; der
   eBPF-Sensor sähe nichts. Deshalb behält der `OpenClose`-Schritt
   `CAP_DAC_READ_SEARCH` bis zum `close`. Auf einem RHEL-Host prüfen.
4. **Zustand je Event-ID** in der Agent-Pipeline (bestätigt, im Spool,
   verworfen) für den Bericht (Plan 2.6). Wenn nur Zähler existieren, kommt
   ein kleiner Nachverfolger für höchstens 256 markierte IDs dazu.
5. **CommandLine-Länge im eBPF-Exec-Event.** Träger-Texte bleiben unter
   200 Byte, bis die Grenze belegt ist.
