# Fork: matchlock mit Patches für Sandburg

**Branch:** `patches-v2`, aufgesetzt auf Upstream `main` (Stand 26.08.2026).
Der frühere Branch `allow-private-ips` hing 171 Commits zurück und ist überholt.

## Warum der Sprung nötig war

Auf dem alten Stand starb die Sandbox reproduzierbar: nach 3 bis 18 Requests lieferte DNS
`EAI_AGAIN`, neue Verbindungen liefen in Timeouts, und die VM erholte sich nicht mehr —
selbst ein lokales `ip addr show` im Gast antwortete nicht mehr. Der Host-Prozess stand
dabei bei 0 % CPU und baute keine einzige neue Verbindung auf.

Ursache waren ein Socket-Leck im DNS-Forwarder und ein fehlendes Deadline beim
Upstream-Read. Beides ist upstream behoben:

```
58d7b0b fix(net): bound DNS forwarder concurrency and close upstream sockets
0cebd53 fix(net/darwin): bound upstream DNS read with a 2s deadline
32b2477 fix(net): update darwin DNS upstream timeout and logging
72543bf fix(net): refactor Darwin DNS forwarding with timed upstream exchange
```

Nach dem Update: 25 von 25 Requests im Dauertest, kein Fehler, Median 2,5 s.

**Lehre für das nächste Mal:** Bevor man tagelang Hypothesen misst, prüft man, ob der
eingesetzte Stand aktuell ist. Auch das mitgelieferte `guest-init` gehört dazu — das lag
hier noch auf v0.2.1, während v0.2.17 aktuell war.

---

## Patch 1: `--allow-private-ips`

`BlockPrivateIPs` ist im CLI hart auf `true` gesetzt (`cmd_run.go`). Das blockiert alle
Verbindungen zu privaten IP-Bereichen (10/8, 172.16/12, 192.168/16) — auch wenn die IP
explizit in `--allow-host` steht.

Das verhindert SSH-Agent-Forwarding über eine socat-Brücke, bei der die Guest-VM eine
TCP-Verbindung zur privaten Host-IP aufbauen muss.

```diff
- BlockPrivateIPs: true,
+ BlockPrivateIPs: !allowPrivateIPs,
```

Neuer Flag `--allow-private-ips` (Default `false`, Verhalten bleibt abwärtskompatibel).

**Weiterhin offen (nicht gefixt):** Der gVisor-Passthrough für Nicht-HTTP-Ports prüft
`IsHostAllowed()` mit der aufgelösten IP, die Allowlist enthält aber Hostnamen. Deshalb
müssen Hostname **und** IP angegeben werden. Sandburg löst das im Wrapper per `dig` und
gibt zusätzlich ein `--add-host <name>:<ip>` mit, damit der Gast den Namen auch selbst
auflösen kann.

---

## Patch 2: `--secret-from-file`

`ParseSecret` liest den Wert einmal beim Start, danach ist er für die Laufzeit der VM
fest. Für rotierende Credentials trägt das nicht: ein Claude-Max-OAuth-Token ist
kurzlebig, und in der VM kann ihn niemand erneuern — dort liegt nur der Platzhalter, kein
Refresh-Token. Ein langer Sandbox-Lauf stirbt also mitten in der Arbeit.

```bash
matchlock run \
    --secret-from-file ANTHROPIC_AUTH_TOKEN=/pfad/zum/token@api.anthropic.com \
    ...
```

**StringArray statt StringSlice:** Das Flag ist ein cobra-`StringArray`. `StringSlice` würde
jeden Wert an Kommas zerlegen und damit die Hostliste in `NAME=/pfad@host1,host2` auseinanderreißen
(Fehler: `missing @hosts`). `StringArray` lässt den Wert unangetastet; mehrere Secrets
gibt man durch Wiederholen des Flags an.

**Namenswahl:** Upstream hat inzwischen selbst ein `--secret-file` — das ist eine
JSON-Datei mit vollständigen Secret-Definitionen und etwas anderes. Deshalb heißt unser
Flag `--secret-from-file`.

| Datei | Änderung |
|---|---|
| `pkg/api/config.go` | `Secret.ValueFile` |
| `pkg/api/secret.go` | `ParseSecretFile()` — prüft Existenz und Nicht-Leere beim Start, damit ein Tippfehler sofort auffällt |
| `pkg/policy/engine.go` | `resolveValue()` — liest die Datei neu, sobald mtime oder Größe sich ändern (eigener Mutex, weil `OnRequest` bereits `e.mu` als RLock hält) |
| `cmd/matchlock/cmd_run.go` | Flag, Hilfetext, Einbau in `parseRunSecrets`, Kollisionsprüfung gegen `--secret` |

Verhalten in den Randfällen, bewusst so gewählt:

- Datei verschwindet oder wird unlesbar → der zuletzt gelesene Wert bleibt gültig. Ein
  kurzzeitig fehlender Pfad soll einen laufenden Agenten nicht abschiessen.
- Datei ist leer → es wird **nicht** ersetzt; der Platzhalter geht raus und holt sich ein
  401. Ein leeres Credential wäre stiller und schwerer zu finden.
- Trailing Whitespace wird abgeschnitten, damit eine per `echo` geschriebene Datei
  funktioniert.
- `ErrSecretLeak` greift unverändert: geht der Platzhalter an einen Host, für den das
  Secret nicht freigegeben ist, stirbt der Request.

---

## Patch 3: `--audit-db` und `--record`

Ohne Mitschrift ist nach dem Ende einer VM nicht mehr nachvollziehbar, wohin der Agent
gesprochen hat und was abgewiesen wurde.

- `--audit-db <datei>` schreibt jeden ausgehenden Request nach SQLite: `runs` (ein Lauf)
  und `requests` (Zeitpunkt, Methode, Host, URL, Status, Bytes, Dauer, blockiert samt
  Grund).
- `--record <datei.jsonl>` legt den vollständigen Austausch daneben, mit redigierten
  Secrets — zum Filtern, Auswerten und Wiederholen.

| Datei | Änderung |
|---|---|
| `pkg/audit/audit.go` | `Logger`, Schema, `Consume()` über den Ereignisstrom |
| `pkg/audit/record.go` | JSONL-Mitschnitt mit Redaktion |
| `cmd/matchlock/cmd_run.go` | Flags und Verdrahtung |

Ein Schreibfehler stört den Lauf nicht: das Audit ist Beobachtung, nicht Bedingung.

## Patch 4: Roh-TCP-Verbindungen im Audit

Patch 3 erfasst, was durch den MITM geht — also HTTP und HTTPS. Alles andere läuft über
den **Passthrough**: SSH, Datenbankports, was auch immer auf einem erlaubten Host lauscht.
Davon stand bisher nur im Protokoll, was die Allowlist *abgelehnt* hat. Eine erlaubte
Verbindung war hinterher unsichtbar — ein Bild, das ausgerechnet dann ruhig aussieht, wenn
es das nicht sein sollte.

Jetzt meldet der Passthrough jede Verbindung als `method = 'TCP'`:

```sql
select ts, host, request_bytes, response_bytes, duration_ms
  from requests where method = 'TCP' order by id desc;
-- 2026-09-16T11:27:40Z|192.0.0.2:2201|2427|3305|481
```

**Kein Inhalt.** Dieser Weg terminiert das Protokoll nicht und soll es auch nicht. Wissen
lässt sich, wer, wann, wie lange und wie viel — genau der Umfang der Allowlist-Entscheidung,
die eine Zeile darüber fällt. Scheitert der Verbindungsaufbau, steht der Grund in
`block_reason`, während `blocked` auf 0 bleibt: ein Netzfehler ist keine Ablehnung.

| Datei | Änderung |
|---|---|
| `pkg/net/stack_darwin.go` | `handlePassthrough` misst Zeit und Bytes, `emitPassthroughEvent`, `copyWithCancel` liefert die Menge zurück |
| `pkg/net/proxy.go` | dasselbe für den Linux-Pfad |

Eine Feinheit: nach dem Ende der einen Richtung sitzt die andere noch im `Read`. Ohne ein
gesetztes Deadline wäre die Byte-Zählung regelmäßig um den letzten Block zu kurz.

## Patch 5: Sperrgrund statt „Blocked by policy"

Eine Ablehnung im MITM hieß bisher immer `403` mit dem Text `Blocked by policy` — ob der
Host fehlte, ein Platzhalter an den falschen Host ging oder eine Regel griff, war von
innen nicht zu unterscheiden. Bei HTTPS mit nicht erlaubtem SNI kam nicht einmal das:
die Verbindung wurde nach dem Handshake wortlos geschlossen, im Gast ein
`connection reset`, nicht zu unterscheiden von einem Netzfehler. Ein Agent probiert dann
weiter, statt nach der richtigen Freigabe zu fragen.

Jetzt trägt jede Ablehnung ihren Grund, im Body und maschinenlesbar im Header:

```
HTTP/1.1 403 Forbidden
X-Matchlock-Blocked: host not in allowlist

matchlock: request to "evil.example" blocked by sandbox policy: host not in allowlist
```

Beim abgelehnten SNI liest der Proxy den ersten Request auf dem ohnehin schon
entschlüsselten Kanal (Deadline 5 s) und beantwortet ihn so. Sendet der Client nichts,
bleibt es beim Schließen.

Nicht erfasst: der Passthrough. Roh-TCP hat kein Protokoll, in das sich ein Grund
schreiben ließe; die Verbindung wird weiterhin geschlossen, der Grund steht im Audit.

Vorbild: `deniedDomainReasons` in Anthropics
[sandbox-runtime](https://github.com/anthropics/sandbox-runtime).

| Datei | Änderung |
|---|---|
| `pkg/net/http.go` | `writeBlocked`, `answerBlockedTLS`; alle `403`-Stellen nutzen sie |
| `pkg/net/http_blocked_test.go` | HTTP- und SNI-Fall |

## Patch 6: Ports in der Allowlist, `--guard-resolved-ips`

Zwei Löcher, beide gemessen am 29.09.2026 aus der VM heraus:

**Die Allowlist kannte keine Ports.** `IsHostAllowed` schnitt alles ab dem ersten `:` ab.
Sandburg muss die LAN-IP des Hosts freigeben, damit Bastion und Bridges erreichbar sind —
und damit war *jeder* Dienst auf dieser IP offen. Ein beliebiger `http.server` auf
`0.0.0.0:18999` antwortete aus der VM mit `200`.

Jetzt darf ein Eintrag einen Port tragen: `--allow-host 192.168.2.102:2201` öffnet genau
diesen Port. Einträge ohne Port gelten wie bisher für jeden Port; IPv6 in eckigen Klammern
(`[2001:db8::1]:443`). Geprüft wird an allen vier Stellen — HTTP, HTTPS und beide
Passthrough-Pfade — über `IsEndpointAllowed(host, port)`.

**Ein erlaubter Name durfte überallhin zeigen.** Der MITM prüfte den Namen und wählte dann
den Namen; wohin er auflöste, entschied das DNS. Mit `--allow-private-ips` (Patch 1, für
Sandburg nötig) fiel auch der Rest-Schutz. Ein Gast konnte mit
`curl --resolve name:80:<beliebige IP> http://name/` jeden erlaubten Namen ansteuern, der
auf `127.0.0.1` zeigt, und landete auf dem Loopback des Hosts.

Mit `--guard-resolved-ips` löst der Proxy selbst auf, einmal, und verwirft Adressen der
Klassen Loopback, unspecified, Link-Local (inkl. `169.254.169.254`), Multicast, Broadcast,
weitere Cloud-Metadaten-Endpunkte und **die eigenen Interface-Adressen des Hosts**. Gewählt
wird genau die geprüfte Adresse, es gibt keinen zweiten Lookup; das TLS-Zertifikat wird
weiter gegen den Namen geprüft. Private Netze (10/8, 192.168/16, …) bleiben erlaubt: ein
Intranet-Name ist eine legitime Freigabe (gilt seit Patch 11 nur noch für Namen mit exaktem
Eintrag, nicht für Namen, die allein ein Wildcard-Eintrag freigibt). Ausnahme: steht die
Adresse selbst als Literal in der Allowlist (mit passendem Port), ist sie erlaubt — über den
Namen gewinnt man dann nichts, was das Literal nicht schon gibt.

```
HTTP/1.1 403 Forbidden
X-Matchlock-Blocked: resolved address denied: localtest.me resolved to a loopback address
```

Default aus, das CLI-Verhalten bleibt abwärtskompatibel; Sandburg setzt den Flag immer.

Vorbild: der „Resolved-address check" in Anthropics
[sandbox-runtime](https://github.com/anthropics/sandbox-runtime).

| Datei | Änderung |
|---|---|
| `pkg/policy/endpoint.go` | `splitPatternPort`, `IsEndpointAllowed`-Helfer, `DialAddress`, Adressklassen |
| `pkg/policy/engine.go` | `IsHostAllowed` versteht `host:port`, `IsEndpointAllowed` |
| `pkg/net/http.go` | Port-Prüfung, Wählen der geprüften Adresse, 403 bei verworfener Auflösung |
| `pkg/net/proxy.go`, `pkg/net/stack_darwin.go` | Port-Prüfung im Passthrough |
| `pkg/api/config.go`, `cmd/matchlock/cmd_run.go` | `GuardResolvedIPs`, `--guard-resolved-ips` |

## Patch 7: `--dns-allowlist`

Gemessen am 29.09.2026: In der VM ließ sich jeder Name auflösen, auch `wikipedia.org`
bei einer Allowlist mit nur `example.com`. Beide DNS-Pfade (`handleDNS` im darwin-Stack,
`DNSForwarder` unter Linux) reichten jede Anfrage ungeprüft an die Upstream-Server weiter.
Eine Anfrage ist aber schon Datenabfluss: `<geheimnis>.angreifer.example` landet beim
autoritativen Nameserver des Angreifers, egal was die HTTP-Allowlist sagt.

Mit `--dns-allowlist` parst der Forwarder jede Anfrage (`golang.org/x/net/dns/dnsmessage`)
und leitet sie nur weiter, wenn **jeder** gefragte Name zu einem Allowlist-Eintrag passt —
dieselben Wildcards wie beim HTTP-Check, Port-Suffixe werden ignoriert, IP-Literale passen
nie auf einen Namen. Sonst antwortet er selbst mit `REFUSED`; eine nicht lesbare Anfrage
ebenso, denn Bytes, die der Filter nicht versteht, darf er nicht durchlassen. Unter darwin
landet die Ablehnung als `<name>:53` mit `dns name not in allowlist` im Audit, unter Linux
nur im Debug-Log (der Forwarder hat keinen Ereigniskanal, und auf `Info` liefe jede
Ablehnung durchs Terminal der Sitzung).

Unter Linux nachgemessen am 29.09.2026 (Lima, Ubuntu 24.04 arm64, Firecracker): Patch 5,
6 und 7 verhalten sich wie unter macOS — Port-Bindung, Loopback-Name, Sperrgrund bei HTTP
und SNI, DNS-Allowlist.

Nachgemessen: `example.com` und `api.github.com` lösen auf, `wikipedia.org` und
`secret123.attacker.example` nicht, HTTPS auf `example.com` bleibt `200`.

Default aus; Sandburg setzt den Flag immer.

| Datei | Änderung |
|---|---|
| `pkg/net/dns_gate.go` | `gateDNSQuery`, `REFUSED`-Antwort |
| `pkg/net/stack_darwin.go`, `pkg/net/dns_forwarder.go` | Gate vor dem Weiterleiten |
| `pkg/policy/endpoint.go` | `IsNameResolvable` |
| `pkg/sandbox/sandbox_linux.go` | Filter am Forwarder setzen |
| `pkg/api/config.go`, `cmd/matchlock/cmd_run.go` | `DNSAllowlist`, `--dns-allowlist` |

## Patch 8: `matchlock gate` — die Netzhälfte ohne VM

Sandburgs Docker-Backend (Linux ohne `/dev/kvm`) braucht dieselbe Netzgrenze wie die VM,
nur ohne VM. `matchlock gate` startet genau die Teile, die `run` unter Linux um die VM legt:
`policy.Engine`, `TransparentProxy` (MITM + Passthrough), `DNSForwarder` mit Namensfilter,
Audit-DB und Mitschnitt. Das Gate läuft als root in einem eigenen Container. Der
Agent-Container tritt dessen Netz-Namespace bei (`--network container:<gate>`), und
nftables im Namespace leiten jedes Paket um, das nicht vom Gate selbst stammt.

**Erkennung über `SO_MARK`, nicht über die UID.** Unter rootless Docker bildet nur
Container-root auf den Operator ab. Der Agent muss also uid 0 haben, um ins Projekt
schreiben zu können, genau wie das Gate. Unterscheidbar sind die beiden deshalb nur über
die Marke `0x53424752`, die das Gate auf jeden eigenen Socket setzt (`SetDialMark`: alle
Dial-Stellen in `pkg/net` und `net.DefaultResolver`). Ohne `CAP_NET_ADMIN` bzw.
`CAP_NET_RAW` kann der Agent sie nicht setzen; Sandburg startet ihn mit `--cap-drop ALL`.

Die Regeln (`GateRules`):
- `nat OUTPUT` läuft mit Priorität dstnat−10, also vor Dockers `DOCKER_OUTPUT`.
- Jedes unmarkierte UDP/53 geht an den Forwarder. Das schließt Dockers eingebetteten
  Resolver auf `127.0.0.11` ein, sonst wäre die DNS-Allowlist umgangen.
- Loopback bleibt unangetastet.
- TCP 80/443 geht an den MITM, übriges TCP an den Passthrough.
- `filter OUTPUT` akzeptiert Loopback, alles mit `ct status dnat` und Pakete in
  Conntrack-Antwortrichtung (`ct direction reply`) und verwirft den Rest (anderes UDP,
  ICMP, IPv6).

**Antworten auf eingehende Verbindungen.** Ein Dienst, den Sandburg mit `publish` am
Gate-Container veröffentlicht (`docker run -p` am Gate, `sandburg serve`), bekommt seine
Verbindungen über Dockers Port-Proxy bzw. DNAT. Seine Antworten verlassen den Namespace
unmarkiert über `eth0`, sind weder Loopback noch umgeleitet und wurden verworfen: Der Client
sah den Handshake des Proxys und dann nichts (gemessen 11.10.2026, rootless). `nat OUTPUT`
sieht Antwortpakete nie (NAT bewertet nur das erste Paket einer Verbindung), also reicht die
eine Accept-Regel. Sie greift nur in Antwortrichtung: Eine Verbindung, die der Agent selbst
öffnet, läuft immer in Originalrichtung und wird weiter umgeleitet oder verworfen.

Gemessen am 04.10.2026: Ein Test über `oifname lo` verwarf jedes umgeleitete SYN, weil das
Paket in diesem Hook noch das Interface der ursprünglichen Route trägt.

Ausgaben nach `--ca-out`: `ca.crt` (nie der Schlüssel), `env` (CA-Variablen und
Secret-Platzhalter, wie `prepareExecEnv` sie der VM gibt) und zuletzt `ready`.
`--host-address` ergänzt die Adressen, die der Resolved-IP-Guard als „this host's“ zählt.
Das Gate kennt im Container nur seine Bridge-Adresse. `--file-owner UID:GID` gibt unter
rootful Docker die geschriebenen Dateien an den Operator zurück.

Nebenbei behoben: Unter Linux hat `run --record` nie etwas geschrieben, der Recorder war
nur im darwin-Stack verdrahtet. `ProxyConfig.Recorder` schließt die Lücke für `run` und
`gate`.

Gemessen am 04.10.2026 (Lima, Ubuntu 24.04 arm64, Docker 29.8, rootless und rootful):
erlaubtes HTTPS 200, fremder Name `REFUSED`, Platzhalter nur zum freigegebenen Host
ersetzt (sonst 403), UDP, IPv6 und `SO_MARK` aus dem Agent blockiert, Host-IP nur auf dem
freigegebenen Port, `vm_id` = Run-ID im Audit, `security-test.sh` grün. Nach der
Antwortrichtungs-Regel am 11.10.2026 (rootless): veröffentlichter Port über `127.0.0.1`
erreichbar, über die LAN-Adresse nicht, ausgehend weiter nur Erlaubtes,
`security-test.sh` 51/0.

| Datei | Änderung |
|---|---|
| `cmd/matchlock/cmd_gate.go` | Subkommando `gate` (nur Linux) |
| `pkg/net/nftables_gate.go` | `GateRules`, `GateMark` |
| `pkg/net/dial.go`, `pkg/net/dial_mark_linux.go` | gemeinsamer Dialer, `SetDialMark` |
| `pkg/net/proxy.go`, `http.go`, `dns_forwarder.go` | Dial über den gemeinsamen Dialer, `ProxyConfig.Recorder` |
| `pkg/sandbox/sandbox_linux.go` | Recorder für `run --record` unter Linux |
| `pkg/api/config.go`, `pkg/policy/endpoint.go` | `HostAddresses` für den Guard |
| `Dockerfile.gate` | Image `matchlock gate` auf Alpine mit CA-Bundle |

### Upstream-DNS des Gates (27.10.2026)

Das Gate übernahm den VM-Default 8.8.8.8/8.8.4.4 als Upstream für seinen DNS-Forwarder.
Auf einem Host, der dem Runner-Nutzer nur den eigenen Resolver erlaubt (nftables
`meta skuid sb-poc udp dport 53 ip daddr 127.0.0.53 accept`, alles andere drop), lief jede
Namensauflösung im Sandkasten in den Timeout — HTTPS aus dem Agenten: `000`, Mitschnitt leer.
Dockers eingebetteter Resolver (127.0.0.11) ist kein Ersatz: er wählt seine externen Server
aus dem Netzraum des Containers, **unmarkiert**, und landet damit in der Umleitung des Gates
— SERVFAIL nach 4 s Schleife (gemessen unter rootless Docker mit slirp4netns).

Jetzt: ohne `--dns-servers` liest das Gate `/etc/resolv.conf` (`ResolvConfUpstreams`,
`pkg/net/resolvconf_gate.go`): die `nameserver`-Zeilen, wobei 127.0.0.11 durch die externen
Server aus Dockers Kommentar `# ExtServers: [10.0.2.3]` ersetzt wird — die wählt das Gate
selbst, markiert, ohne Schleife. `host(…)`-Einträge (Loopback des Hosts, von Docker aus dem
Host-Netzraum erreicht) bleiben beim eingebetteten Resolver. Erst wenn die Datei nichts
hergibt, gilt der alte Default. Die Wahl steht beim Start im Log (`dns upstream: …`).

## Patch 9: WebSocket durch den MITM

**Warum.** Claude Code Remote Control steuert über eine WebSocket-Verbindung
(`wss://bridge.claudeusercontent.com`, Env-Override `BRIDGE_BASE_URL`). Sandburg legt in
die VM eine `.credentials.json` mit einem **Platzhalter**-Token (Patch 2); matchlock ersetzt
den Platzhalter auf dem Mac erst beim ausgehenden Request. Das setzt voraus, dass der MITM
den Upgrade-Request überhaupt sieht und weiterreicht. Bisher behandelte der Interceptor
jeden Verkehr strikt als Request → Response: `isStreamingResponse` kannte kein
`101 Switching Protocols`, und gestreamt wurde nur in eine Richtung. Ein WebSocket-Upgrade
lief damit ins Leere — die RC-Verbindung kam nie zustande, ohne dass je ein Token ersetzt
wurde.

**Was.** Der Interceptor erkennt den Upgrade-Request (`Connection: Upgrade` als
Komma-Token, `Upgrade: websocket`, jeweils unabhängig von Groß-/Kleinschreibung). Policy-
und Secret-Ersetzung laufen wie bei jedem Request — also im Header und in der Query, mit
`@host`-Bindung; der RC-Token sitzt im Header des Upgrades und wird genau dort ersetzt.
Antwortet der Upstream mit `101`, reicht der Proxy die Antwort an den Gast und schaltet die
Verbindung danach auf einen **rohen, bidirektionalen Tunnel** (`io.Copy` in beide
Richtungen). Endet eine Richtung, werden beide Verbindungen geschlossen, damit die andere
`io.Copy` zurückkehrt; erst dann stehen die Byte-Zahlen fest. Antwortet der Upstream **nicht**
mit `101` (z. B. `426`), bleibt alles beim Alten: ganz normaler Request/Response, kein Tunnel.

Die beiden `bufio.Reader`, mit denen Handshake und Antwort geparst werden, können bereits
die ersten Frames enthalten (Gast wie Server dürfen sofort nach dem `101` senden). Deshalb
tunnelt der Code über die **Reader**, nicht über die nackten Verbindungen — sonst gingen
genau diese ersten Frames verloren.

**Audit.** Jede WS-Verbindung bekommt **zwei** Einträge wie bei Patch 3/4, beide mit
`method = 'WS'`, Status `101`, Host und Pfad (`ws://`/`wss://…`): einen **beim Öffnen**,
sobald das `101` an den Gast geht (Bytes noch `0`), und einen **beim Schließen** mit Dauer
und Bytes je Richtung (`request_bytes` = Gast→Upstream, `response_bytes` = Upstream→Gast).
Der Handshake selbst wird — mit Platzhaltern, ohne Body — wie ein gestreamter Austausch in
den `--record`-Mitschnitt geschrieben. **Frame-Inhalte werden nie protokolliert.**

Der Eintrag beim Öffnen ist nötig, weil eine RC-Verbindung langlebig ist: die Byte-Zahlen
stehen erst beim Schließen fest, und ein Tunnel, der beim Prüfen noch offen ist — oder beim
Beenden der VM abgerissen wird, **nachdem** der Ereignis-Konsument (`audit.Consume`) über
den beendeten Kontext schon zurückgekehrt und `s.events` geschlossen ist — hinterließe sonst
überhaupt keine Spur. Mit dem Eintrag beim Öffnen steht die Verbindung im Audit, sobald sie
zustande kommt; der zweite Eintrag trägt die Bytes nach, wenn er es noch schafft. Das war
die Ursache dafür, dass RC-Verbindungen (`bridge.claudeusercontent.com`) trotz aktivem
Remote Control weder als `method='WS'` noch sonst in der Audit-DB auftauchten.

**Grenze (dokumentiert).** Ersetzt wird nur im Upgrade-**Request** (Header/Query). Ein
Platzhalter, der erst **nach** dem Upgrade in einem Frame auftaucht, wird **nicht** ersetzt —
die Frames sind ab da für den Proxy undurchsichtig (Masking, Fragmentierung, binär). Für RC
genügt das: der Token reist im Upgrade-Header. Die Gegenrichtung (Server→Gast) bleibt
ebenfalls unangetastet, außer bei Hosts mit Body-Geheimnis (`replace_in_body`): dort liest
der Proxy die Frames, maskiert einen zurückgespiegelten Wert in der Nutzlast und schreibt
die Frame-Länge neu (`pkg/policy/secretws.go`, Einzelheiten in
`docs/network-interception.md`). Wie bei den langen Streams (SSE) setzt der
Tunnel bewusst **kein** Leerlauf-Zeitlimit; eine RC-Verbindung ist langlebig, beendet wird
sie durch Schließen einer Seite, nicht durch eine Uhr.

**Wo.** Alle drei MITM-Wege laufen durch denselben Interceptor
(`HandleHTTP`/`HandleHTTPS`), daher genügt eine Stelle: Linux-nftables (`proxy.go`),
macOS-gVisor (`stack_darwin.go`) und `matchlock gate` sind damit abgedeckt. Eine Ausnahme in
`nftables_gate.go` ist nicht nötig — 443 soll weiter in den MITM, der WS jetzt selbst
terminiert und tunnelt.

**Upstream-Bezug.** Kein direktes Vorbild; Upstream kennt WebSocket im MITM nicht. Das
Tunnel-Muster (Handshake prüfen, dann roh in beide Richtungen kopieren) entspricht dem
üblichen `CONNECT`-/Upgrade-Proxy-Vorgehen der Go-Standardbibliothek.

| Datei | Änderung |
|---|---|
| `pkg/net/http.go` | `isWebSocketUpgrade`, `headerHasToken`, `tunnelWebSocket` (Audit beim Öffnen **und** Schließen), `emitWebSocketEvent`, `writeResponseHead`; `101`-Abzweig in `HandleHTTP` und `HandleHTTPS` |
| `pkg/net/http_websocket_test.go` | Ersetzung im Header, bidirektionaler Echo, Policy-Ablehnung, Upstream ohne `101`, Schließen auf beiden Seiten, Audit beim Öffnen (offener Tunnel) und beim Schließen |

## Patch 10: `--deny-request` und Host-/SNI-Abgleich im MITM

**Warum.** Zwei Lücken, die devvms Proxy (gelesen am 07.11.2026) schließt und die hier
fehlten. Erstens: ein Token, das für `api.github.com` freigegeben ist, kann dort einen
SSH-Key, einen Deploy-Key, ein Runner-Registrierungstoken oder einen Webhook anlegen — ein
Credential, das den Lauf und die Rotation des Tokens überlebt. Die Allowlist kann den Host
nicht sperren (jede Basis-Allowlist trägt GitHub), und der Klassifikator beurteilt nur
SSH-Befehle, keine HTTP-Pfade. Zweitens: im HTTPS-Pfad entscheidet die SNI über Allowlist
und Secret-Freigabe, der `Host`-Header im entschlüsselten Request wurde aber nie mit ihr
verglichen. Ein CDN, das viele Sites auf einer Adresse bedient, routet dann einen Request
mit erlaubter SNI an eine nie erlaubte Site — und die für die SNI freigegebenen Secrets
reisen mit (Domain Fronting).

**Was.**

- `--deny-request "METHOD HOST PATH-REGEX"` (wiederholbar, `run` und `gate`): eine Regel
  pro Eintrag, `METHOD` groß oder `*`, `HOST` ein Glob wie in `--allow-host`, der Regex
  gegen den bereinigten (`path.Clean`) und kleingeschriebenen Pfad ohne Query. Die Prüfung
  läuft in `Engine.OnRequest` **vor** der Secret-Ersetzung: der Platzhalter verlässt die VM
  nicht, die 403-Antwort nennt Methode, Host, Pfad und Regel
  (`X-Matchlock-Blocked: request denied by policy: POST api.github.com /user/keys (rule …)`).
  Ein Eintrag, der nicht parst, lässt `NetworkConfig.Validate` scheitern; käme er trotzdem
  bis zur Engine, wird daraus eine Regel, die alles verweigert — eine kaputte Sperre darf nie
  als keine Sperre lesen.
- Seit 23.12.2026 auch `!GET,HEAD HOST PATH-REGEX`: jede Methode **außer** den genannten, auch
  unübliche wie `PROPFIND`. So bleibt ein Host nur lesbar. Diese Form verweigert auch ein `GET`, das per
  `X-HTTP-Method-Override` (`X-HTTP-Method`, `X-Method-Override`) eine andere Methode verlangt.
- In `HandleHTTPS` wird nach `ReadRequest` der `Host` (ohne Port, ohne Punkt am Ende,
  ohne Groß/Klein) mit dem TLS-Servernamen verglichen; weicht er ab, antwortet der Proxy mit
  403 und `Host header does not match the TLS server name`, protokolliert als `blocked`. Ein
  leerer `Host` bleibt dem Server überlassen. Ohne SNI steht die Zieladresse als Servername,
  also muss der `Host` dann ebenfalls die Adresse sein.

**Grenze (dokumentiert).** Die Deny-Liste deckt nur, was sie nennt: GitHubs GraphQL
(`POST /graphql`), ein `git push` einer Workflow-Datei und GitHub-Enterprise-Hosts bleiben
offen; ein fein zugeschnittenes Token bleibt die erste Verteidigung. Der Host-Abgleich gilt
nur im MITM (443); der rohe Passthrough (22 und Co.) sieht keinen Header.

**Upstream-Bezug.** Kein Vorbild in Upstream. Das Muster (Pfadregeln vor der Ersetzung,
`421`/`403` bei Host ≠ SNI) stammt aus devvms `internal/proxy` (`secrets.go:584-623`,
`secrets.go:540-578`).

| Datei | Änderung |
|---|---|
| `pkg/api/config.go` | `NetworkConfig.DenyRequests`, `ParseDenyRequest`, `ValidateDenyRequests` (in `Validate`) |
| `pkg/api/errors.go` | `ErrRequestDenied`, `ErrHostMismatch` |
| `pkg/policy/denyrequest.go` | Regeln kompilieren, Pfad bereinigen, `Engine.deniedRequest` |
| `pkg/policy/engine.go` | Prüfung in `OnRequest` vor der Ersetzung |
| `pkg/net/http.go` | `hostMatchesServerName`, Abgleich in `HandleHTTPS` |
| `cmd/matchlock/cmd_run.go`, `cmd_gate.go` | `--deny-request` |
| `pkg/policy/denyrequest_test.go`, `pkg/net/http_blocked_test.go` | Regeln (Methode, Glob, Pfadbereinigung, kaputter Eintrag), Host-Abgleich |

## Patch 11: Wildcard-Einträge öffnen keine geschützten Adressen

**Warum.** Sandburg bekommt einen Lernmodus, der `--allow-host "*"` übergibt: alles soll
erreichbar sein und mitgeschrieben werden. Sandburg setzt aber immer auch
`--allow-private-ips` (Patch 1, die VM muss die Bastion-Ports auf der LAN-IP des Hosts
erreichen). Bisher passte `matchGlob("*", host)` auch auf IP-Literale, und `DialAddress`
ließ private Netze für Namen bewusst zu (Patch 6). Mit `*` hätte der Gast damit jeden Dienst
auf dem Mac erreicht (jeder Port der Host-IP, nicht nur die freigegebenen), Loopback-nahe
Klassen über Literale und jedes Gerät im LAN — direkt über `192.168.x.y` oder über einen
Namen wie `fritz.box`, der auf eine private Adresse zeigt.

**Regel.** Ein Wildcard-Eintrag (jedes Muster mit `*`: `*`, `*.github.com`, `example.*`)
gibt nie eine **geschützte** Adresse frei; das tut nur ein exakter Literal-Eintrag (mit oder
ohne Port). Geschützt sind die Klassen aus Patch 6 (`deniedRanges`: Loopback, unspecified,
Link-Local inkl. Metadaten, Multicast, Broadcast, Cloud-Metadaten), die eigenen Adressen
des Hosts (Interfaces und `HostAddresses`) und zusätzlich private/interne Netze: 10/8,
172.16/12, 192.168/16, 100.64/10 (CGNAT), fc00::/7 — jeweils auch in IPv4-mapped-Form.

- **IP-Literal als Ziel** (`EndpointRefusal`, `IsEndpointAllowed` ruft es auf): ein
  Wildcard-Eintrag passt nicht, wenn die Adresse geschützt ist. Exakte Einträge sind
  unverändert. Das gilt an allen vier Prüfstellen — HTTP (Host-Header oder Ziel-IP), HTTPS
  (SNI oder Ziel-IP) und beide Passthrough-Pfade (`stack_darwin.go`, `proxy.go`), die immer
  mit der Ziel-IP prüfen.
- **Name als Ziel** (`DialAddress`): passt der Name für diesen Port auf **keinen** exakten
  Eintrag, sondern nur auf Wildcards, löst der Proxy ihn selbst auf und verwirft geschützte
  Adressen einschließlich der privaten Netze — außer die Adresse steht selbst als Literal mit
  passendem Port in der Liste. Gewählt wird die geprüfte Adresse. Ein Name mit exaktem
  Eintrag verhält sich wie bisher (privat erlaubt, Intranet-Namen bleiben möglich).
  `DialAddress` ist der einzige Wählweg für Namen: HTTP und HTTPS (und damit WebSocket, das
  über dieselbe Verbindung läuft) wählen über ihn; der HTTP-Verbindungspool enthält nur
  Verbindungen, die vorher über ihn gewählt wurden. Der Passthrough sieht nie einen Namen.
- **Unabhängig von `--guard-resolved-ips`.** Für Namen, die nur ein Wildcard freigibt, löst
  `DialAddress` auch ohne Guard selbst auf und prüft; ohne Guard und mit exaktem Eintrag
  bleibt es beim Wählen per Name wie bisher.

Der Grund steht im 403 und im Audit:

```
X-Matchlock-Blocked: wildcard entry does not cover private/host address
X-Matchlock-Blocked: resolved address denied: fritz.box resolved to a private address; wildcard entry does not cover private/host address
```

Bestehende Sandburg-Konfigurationen bleiben gültig: `*.claude.ai`, `*.anthropic.com`,
`*.github.com`, `*.githubusercontent.com` zeigen auf öffentliche Adressen, exakte Namen
verhalten sich wie vorher, `HOST_IP:port` ist ein exakter Literal-Eintrag.

**Grenze (dokumentiert).** Ein öffentlicher Name des Hosts, der auf eine öffentliche Adresse
zeigt, die nicht auf einem Interface des Hosts liegt (Port-Forwarding am Router), ist nicht
geschützt. Mit `*` beantwortet der DNS-Filter (Patch 7) jede Anfrage; geschützt wird erst
beim Verbinden. Ein Name, der nur über Wildcards erlaubt ist, wird jetzt einmal mehr vom
Host aufgelöst, auch ohne Guard.

| Datei | Änderung |
|---|---|
| `pkg/policy/engine.go` | `EndpointRefusal` (Wildcard überspringt geschützte Literale), `IsEndpointAllowed` darüber |
| `pkg/policy/endpoint.go` | `privateRanges`, `protectedClass`, `exactNameAllowed`, Gründe `ReasonNotAllowed`/`ReasonWildcardProtected`, Resolver-Naht `lookupIPAddr`, `DialAddress` mit Wildcard-Regel |
| `pkg/net/http.go`, `stack_darwin.go`, `proxy.go` | Grund aus `EndpointRefusal` statt festem „host not in allowlist" |
| `pkg/policy/endpoint_test.go` | `*` gegen öffentliche, private, CGNAT-, ULA-, Metadaten-, Loopback- und Host-Adressen; Literal-Eintrag mit Port; Name nur über `*` vs. exakt; `*.github.com` öffentlich; mit und ohne Guard |

## Patch 12: Zur Laufzeit gefundene Geheimnisse (`--mask-*`)

**Warum.** Sandburgs `secretMasking` ersetzt Geheimnisse, die der Agent von Kundenhosts liest,
durch Platzhalter `SB_SECRET_<n>`. Für SSH- und SQL-Ausgaben macht das die Bastion. Was über
HTTP kommt (eine API-Antwort mit Token, eine ausgelieferte Konfigurationsdatei), läuft am MITM
vorbei; die statischen Secrets dieses Forks kennt man beim Start, diese Werte nicht.

**Flags.** `--mask-registry FILE` (die Registry der Bastion: `{"entries": [{"placeholder",
"value", "sources": [host…]}]}`), `--mask-service SOCKET` (Unix-Socket des Maskierers der
Bastion), `--mask-host HOST` (wiederholbar, Glob wie `path.Match`). Für `run` und `gate`.
Teilweise gesetzt → `ErrInvalidConfig`.

**Antworten** (`pkg/policy/dynmask.go`, nach dem statischen Maskieren in `OnResponse`): von
einem `--mask-host` wird der Body ganz gehalten (Limit 16 MiB), gzip ausgepackt, als eine
JSON-Zeile `{"source", "data": base64}` an den Socket geschickt und durch die Antwort ersetzt;
`Content-Length` neu, `Content-Encoding` weg, Header `X-Sandburg-Masked: <n>`. Binärtypen
(Bild, Archiv, PDF, octet-stream …) und was der Maskierer als binär meldet, gehen ungeprüft
durch (`X-Sandburg-Masked: unscanned-binary`, Entscheidung des Betreibers). Abgelehnt mit
Grund: zu groß, Scan fehlgeschlagen oder Maskierer nicht erreichbar, andere
`Content-Encoding`, `text/event-stream` (endet nie). Requests an diese Hosts bekommen
`Accept-Encoding: identity` wie bei Body-Secrets.

**Requests** (`OnRequest`, nach den statischen Secrets): ein Platzhalter aus der Registry wird
nur zu einem Host aus seinen `sources` zurückgesetzt — Header, Query (URL-kodiert),
Form-/JSON-/Text-Body (passend escaped, `Content-Length` neu); Multipart, Binär und
komprimierte Bodies bleiben unverändert. Zu jedem anderen Host bleibt der Platzhalter einfach
stehen: der Gast hatte den Wert nie, es gibt nichts zu verhindern, also kein `ErrSecretLeak`.

**Registry** wird bei geänderter mtime/Größe neu gelesen; ist sie kurz unlesbar (die Bastion
ersetzt sie per Rename), bleibt der letzte gute Stand. Ihre Werte gehen auch in `Redact` ein,
damit ein Echo des zurückgesetzten Werts nicht im `--record` landet.

**Gemessen** 17.12.2026 in einer VM (httpbin.org, postman-echo.com): maskiert, zur Quelle
zurückgesetzt, zum anderen Host Platzhalter, der Wert in keinem Log; 54–116 ms pro Antwort.
Tests: `go test ./pkg/policy -run Dynamic`.

**Nachtrag (17.12.2026): jede Platzhalterart.** Sandburgs `piiMasking` legt in dieselbe
Registry `SB_PERSON_<n>`, `SB_EMAIL_<n>`, `SB_IBAN_<n>` usw. Das Muster der Rückersetzung ist
deshalb `SB_[A-Z]+_[0-9]+`, nicht mehr nur `SB_SECRET_…`; erkannt wird weiter in der Bastion,
der Fork braucht dafür sonst nichts. Test: `TestDynamicRestoresEveryKindOfPlaceholder`.

## Patch 13: Modellanfragen maskiert (`--mask-api-host`)

**Warum.** Patch 12 hält fern, was Kundenhosts antworten. Sandburgs `apiMasking` braucht die
Gegenrichtung: Was der Agent im Projekt liest, soll das Modell nur als Platzhalter sehen.

**Was.** `--mask-api-host HOST` (wiederholbar, Glob). Ein `POST …/v1/messages` (auch
`count_tokens`, auch hinter Gateway-Präfix) an diesen Host wird ganz gehalten (bis 32 MiB, das
Limit der Messages API) und mit `{"mode": "api", …}` an `--mask-service` geschickt; gesendet
wird, was zurückkommt. Scheitert der Scan, geht die Anfrage nicht raus. In der Antwort setzt
der Fork die Platzhalter der Registry-Einträge mit Quelle `(vm)` (`api.DynamicMaskGuestSource`)
zurück: im SSE-Strom je `text_delta`/`input_json_delta` (JSON-escaped), wobei ein möglicher
angefangener Platzhalter bis zum nächsten Delta oder `content_block_stop` zurückgehalten wird;
in einer JSON-Antwort in `text` und `tool_use.input`. Thinking-Blöcke bleiben unberührt
(signiert). Eine unlesbare Antwort geht unverändert durch: Zurücksetzen ist Komfort, der Schutz
ist die Anfrageseite. Tests: `pkg/policy/dynapi_test.go`.

## Patch 14: Upstream-Proxy im Gate (`--upstream-proxy`)

**Warum.** Die Läufe im youtube-Projekt sollen YouTube über Webshare (rotierende
Wohnadressen) erreichen, nicht über die Adresse des Hosts. Bisher ging das nur,
indem der Gast selbst einen Proxy mit Passwort bekam (`passEnv` `WL_PROXY_URL`). Damit lag das
Passwort in der VM, und der `CONNECT` des Gasts an `p.webshare.io:80` landete im MITM
(`HandleHTTP`), der `req.Host` als Ziel nahm und es auf Port 80 wählte: YouTube antwortete 405.

**Was.** Das Gate selbst geht für benannte Hosts über den Proxy. Der Gast merkt nichts: keine
Proxy-Variable, kein Passwort, seine Verbindung endet wie immer im MITM. Allowlist,
Deny-Regeln, Secret-Ersetzung, Maskierung und Audit laufen unverändert; nur das Wählen zum Ziel
ändert sich: statt TCP zum Ziel `CONNECT host:port` an den Proxy mit
`Proxy-Authorization: Basic …`, dann wie gehabt TLS zum Ziel (Zertifikat gegen den Namen
geprüft) bzw. Klartext-HTTP im Tunnel. Für HTTP ebenfalls `CONNECT` statt absoluter
Request-Form: so landet der Proxy-Header nie in einem Request, den das Ziel sieht. WebSocket
läuft über dieselbe Verbindung und damit mit durch den Tunnel.

```bash
matchlock run \
    --allow-host youtube.com --allow-host "*.youtube.com" ... \
    --upstream-proxy "http://p.webshare.io:80@youtube.com,*.youtube.com,*.googlevideo.com,*.ytimg.com,youtubei.googleapis.com" \
    --upstream-proxy-auth-file p.webshare.io:80=/pfad/webshare-proxy \
    ...
```

- `--upstream-proxy URL@host1,host2` (StringArray wie `--secret-from-file`, sonst zerlegt
  cobra die Hostliste). Nur `http://`; Port 80, wenn keiner angegeben ist. Hosts sind exakte
  Namen oder Globs wie bei `--allow-host`; `*.youtube.com` trifft `youtube.com` nicht, das
  steht deshalb eigens da.
- `--upstream-proxy-auth-file PROXYHOST:PORT=/pfad`: Datei mit einer Zeile `user:password`.
  Sie wird beim Start geprüft (fehlt, leer, ohne `:` → Abbruch mit `invalid configuration`,
  ohne den Inhalt zu nennen) und bei jedem neuen Proxy-Tunnel neu gelesen; ist sie kurz
  unlesbar, gilt der letzte gute Wert (wie Patch 2).
- Zugangsdaten in der URL (`http://user:pw@…`) werden abgelehnt: sie stünden in argv, im
  `ps`, im Log. Ein Host, der über zwei Proxys liefe, ebenso.
- **Die Route erweitert nie die Allowlist.** Ein gerouteter Host, den die Allowlist nicht
  zulässt, bekommt das gewohnte 403; der Proxy wird gar nicht erst angesprochen. Der
  Proxy-Host selbst steht **nicht** in der Allowlist des Gasts: das Gate wählt ihn als eigene
  Verbindung (unter Linux markiert wie jede Gate-Verbindung).
- **Kein `DialAddress` für geroutete Hosts.** Aufgelöst wird beim Proxy, nicht auf dem Host;
  der Resolved-IP-Guard (Patch 6/11) schützt die Adressen des Hosts, die ein entfernter Proxy
  ohnehin nicht erreicht.
- **Verbindungspool nach Route getrennt.** Schlüssel ist `via <proxy> <ziel:port>`; ein
  Tunnel wird nie für einen direkt zu wählenden Host wiederverwendet und umgekehrt.
- **Fehler sind sichtbar.** Lehnt der Proxy den `CONNECT` ab (407 bei falschem Passwort),
  bekommt der Gast `502` mit der Statuszeile, aber ohne Proxy-Adresse (bei HTTPS nach dem
  Lesen des ersten Requests, wie Patch 5), und im Audit steht ein Eintrag mit Status 502 und dem vollen Grund (mit Proxy)
  in `block_reason`, `blocked = 0` (ein Netzfehler, keine Sperre). Header und Passwort stehen
  in keiner Meldung.

Gemessen am 19.12.2026 vom Mac aus mit dem Interceptor gegen Webshare (`ipv4.webshare.io`):
direkt die eigene Adresse, über die Route bei jedem Tunnel eine andere Wohnadresse (12 von 12).
Ein früherer Versuch lieferte einmal nach `200` keinen TLS-Handshake (`first record does not
look like a TLS handshake`): ein schlechter Ausgangsknoten des rotierenden Pools, der Gast sieht
dann `502`; der nächste Tunnel geht über einen anderen Knoten.

| Datei | Änderung |
|---|---|
| `pkg/api/upstream_proxy.go` | `UpstreamProxy`, `ParseUpstreamProxies`, `ValidateUpstreamProxies`, `ReadProxyAuthFile` |
| `pkg/api/config.go` | `NetworkConfig.UpstreamProxies`, Prüfung in `Validate` (auch gegen `no_network`) |
| `pkg/policy/upstream.go` | `UpstreamRoute`, `Engine.UpstreamRoute(host)`, `ProxyAuthorization` (Datei neu lesen, letzter guter Wert) |
| `pkg/net/upstream.go` | `dialViaProxy` (`CONNECT`), `dialTLSViaProxy`, `dialTLSUpstream`, Pool-Schlüssel, 502 und Audit bei Ablehnung |
| `pkg/net/http.go` | `HandleHTTP`/`HandleHTTPS` wählen über die Route |
| `pkg/sandbox/sandbox_darwin.go`, `sandbox_linux.go` | Upstream-Proxys schalten die Interception ein |
| `cmd/matchlock/upstream_flags.go`, `cmd_run.go`, `cmd_gate.go` | Flags für `run` und `gate` |
| `pkg/net/upstream_test.go`, `pkg/policy/upstream_test.go`, `pkg/api/upstream_proxy_test.go` | Tunnel für HTTP/HTTPS/WebSocket, Header nur zum Proxy, Pool-Trennung, direkter Host unberührt, Allowlist entscheidet, 407 → 502 ohne Passwort, Wildcards, Rotation, Ablehnungen beim Parsen |

## Patch 15: Mounts bleiben unter sich (`pkg/vfs/realfs.go`, `router.go`)

**Warum.** Der VFS-Server auf dem Host öffnete Pfade mit `os.Open`/`os.Stat` und folgte dabei
Symlinks. Der Gast kann zwar keine anlegen (`OpSymlink` ist nicht verdrahtet), aber vorhandene
benutzen und umbenennen. Gemessen am 23.12.2026 in einer VM mit erfundenen Dateien:

- Ein Link im Projekt, der nach draußen zeigt (`.venv/bin/python` auf das Homebrew-Python), war
  aus der VM lesbar **und beschreibbar**, mit den Rechten des Aufrufers.
- `.Sandburg.json` las und schrieb die echte `.sandburg.json` am Nur-Lese-Mount vorbei: Der
  Router verglich Pfade zeichengenau, das Dateisystem des Mac unterscheidet Groß- und
  Kleinschreibung nicht (auch nicht `ſ`/`s`, `ﬁ`/`fi`).
- Nach `mv .git .git2` lag `.git/hooks` unter einem Namen, zu dem kein Mount mehr passte.

**Was.** `RealFSProvider` hält einen Deskriptor auf das Wurzelverzeichnis und geht von dort
Element für Element mit `openat`/`O_NOFOLLOW`; an einem Link bricht er mit `ELOOP` ab. Der
Router löst den Link dann im Namensraum des **Gastes** auf und beginnt von vorn: Ein Link in
einen Nur-Lese-Mount endet in diesem Mount, einer aus allen Mounts heraus oder ein absoluter
gibt `EACCES`. Zwischen Prüfen und Öffnen liegt keine Lücke, weil die eigentliche Operation
nie einem Link folgt. Mountpunkte werden auf macOS gefaltet verglichen (NFD, Casefold, NFD;
gegen alle Codepoints auf APFS geprüft), unter Linux weiter zeichengenau. Ein Verzeichnis, das
ein Mountpunkt ist oder einen enthält, lässt sich nicht umbenennen, ersetzen oder löschen
(`EBUSY`, wie bei einem echten Mount).

**Folge.** Links nach draußen gehen im Gast nicht mehr. Was er braucht, bekommt einen eigenen
Mount. Tests: `pkg/vfs/confine_test.go`.

## Patch 16: Antworten für jedes Secret maskiert (`pkg/policy/bodysecret.go`)

**Warum.** Maskiert wurden Antworten nur für Secrets mit `replace_in_body`. Ein Token in Header oder
Query kommt aber genauso zurück, wenn der Server ihn spiegelt, etwa auf einer Fehlerseite mit der
URL. Gemessen am 23.12.2026 mit einem erfundenen Token gegen `postman-echo.com`: Der echte Wert stand
in der VM.

**Was.** `responseMatcher` nimmt jedes Secret, dessen Hosts passen. Diese Hosts bekommen damit
`Accept-Encoding: identity`, ihre Antworten und WebSocket-Frames laufen durch dieselbe Maskierung wie bisher
schon bei `replace_in_body` (streamend, SSE ohne Verzögerung, rund 400 MB/s). `x-gzip` wird wie `gzip` gelesen.

**Grenze.** Werte unter 8 Zeichen bleiben sichtbar. Antwortet ein solcher Host trotz `identity` mit `br`
oder `zstd`, wird die Antwort verweigert. `Range`/`If-Range` gehen an diese Hosts nicht mehr hinaus, ein
abgebrochener Download beginnt dort also von vorn. Über 1 MiB verliert eine Antwort ihr `Content-Length`. Was
Maskierung grundsätzlich nicht erkennt, steht in `docs/network-interception.md`. Tests: `pkg/policy/reflect_test.go`.

**Nachbesserung 23.12.2026** nach einer unabhängigen Prüfung, die den echten Wert auf fünf Wegen in die VM bekam:

- **Angefangenes Escape vor dem Platzhalter** (`%2` + `17-abc` liest der Server als `!7-abc`, das Echo passt
  auf nichts mehr). Solche Anfragen werden abgelehnt, in Query, Header und Body, auch für `SB_…`
  (`pkg/policy/splitescape.go`). Basic-Zugangsdaten sind ausgenommen, dort ist `DOMÄNE\` üblich.
- **101-Antwort beim WebSocket** ging an `OnResponse` vorbei, ein bestätigtes Subprotokoll enthielt den Wert:
  `MaskUpgradeResponse`.
- **Text der Statuszeile** ist Freitext des Servers und wird durch den Standardtext ersetzt.
- **Range-Anfragen** lieferten den Wert in zwei Hälften. Der Header wird entfernt.
- **Zwei `Content-Encoding`-Zeilen**: gelesen wurde nur die erste.

Dazu: Nach einem Wechsel der Token-Datei wird auch der vorige Wert noch maskiert, `SB_SECRET_…`-Werte auch in
Headern und WebSocket-Frames. Zwischenantworten (100, 103) galten als endgültig und verschoben alle späteren Antworten
der Verbindung, sie werden jetzt übersprungen. Das Ereignis bei einem ausgefallenen Upstream-Proxy enthielt die Query
mit dem echten Wert. Tests: `pkg/net/mask_bypass_test.go`, `pkg/policy/mask_bypass_test.go`.

**Bleibt offen.** Ein Endpunkt, der auf Wunsch nur einen Teil oder eine umgeformte Fassung zurückgibt
(`substr`, Großschreibung, Hash), ist mit Maskierung nicht zu fassen.

## Patch 17: Leseliste je Host (`--allow-request`)

**Warum.** Sperrregeln (Patch 10) sehen Methode und Pfad, nicht die Query. ActiveCollab 4 ändert Daten
aber bei einem reinen `GET`, sobald `async=1` in der Query steht; die Aktion selbst steht in
`path_info`. `!GET,HEAD` reicht dort nicht.

**Was.** `--allow-request JSON` (wiederholbar, `run` und `gate`): `host`, `methods`, `path`, `query`,
`headers`, `cookies`, `body`. Ein Host, den eine Regel nennt, nimmt nur noch passende Anfragen, alles
andere bekommt 403. Hosts ohne Regel und alte Konfigurationen bleiben unverändert.

- Alles ist Positivliste: Methode, ganzer Pfad, jeder Query-Parameter mit Wert, Header über
  einen harmlosen Grundstock hinaus, Cookies (keine), Body (keiner). Reguläre Ausdrücke müssen den
  ganzen dekodierten Text treffen, Groß- und Kleinschreibung zählt.
- Was zwei Server verschieden lesen könnten, wird abgelehnt statt gedeutet: doppelt kodiert,
  doppelter Parameter, `;`, `//`, `..`, `%2F`, Steuerzeichen, kaputtes UTF-8, absolute URL.
- Geprüft wird zweimal (`Engine.OnRequest`): die Anfrage des Gastes, dort muss ein
  `{"secret": NAME}`-Parameter genau der Platzhalter sein, und die fertige nach allen Ersetzungen.
- Meldungen nennen Parameter und Header beim Namen, nie einen Wert, und bei der zweiten Prüfung auch keinen
  Namen (ein Wert mit `;` und `=` liest sich als einer). Trailer werden immer abgelehnt. Das Audit-Ereignis einer
  abgelehnten Anfrage enthält keine Query mehr, bei **allen** Ablehnungen: Eine erst spät abgelehnte
  trägt dort schon echte Werte.

**Grenze.** Geprüft wird die Form, nicht, was der Server damit tut. Rohes TCP zur IP-Adresse des Hosts
und HTTPS mit der IP statt des Namens laufen an der Regel vorbei, wenn die IP selbst freigegeben ist (sandburg
tut das für SSH-Ziele); ein Secret wird dort nicht eingesetzt. Dateien: `pkg/api/allow_request.go`,
`pkg/policy/allowrequest.go`. Tests: `pkg/net/allow_request_test.go`.

## Patch 18: `--allow-sudo`

**Warum.** In einer Sandburg-Projekt-VM soll der Agent freie Hand haben, auch `sudo apt install` und
`pecl install`. Die Grenze ist die VM; Host-Isolation und Netz-Gate liegen außerhalb und ändern sich
nicht. Bisher gab es nur zwei Stufen: Standard (`no_new_privs` macht jedes setuid-Binary wirkungslos,
`sudo` scheitert mit „effective uid is not 0“) und `--privileged`, das zusätzlich seccomp und das
Kappen der Capabilities abschaltet. Das ist mehr als nötig.

**Was.** Der Launcher im Gast (`internal/guestruntime/agent/sandbox_proc.go`) kennt drei Modi, gewählt
über die Kernel-Kommandozeile (`matchlock.allow_sudo=1` bzw. `matchlock.privileged=1`, Letzteres gewinnt):

| | Standard | `--allow-sudo` | `--privileged` |
|---|---|---|---|
| Bounding-Set ohne `SYS_PTRACE`, `SYS_ADMIN`, `SYS_MODULE`, `SYS_RAWIO`, `SYS_BOOT` | ja | ja | nein |
| `no_new_privs` | ja | **nein** | nein |
| seccomp: `process_vm_readv`, `process_vm_writev`, `ptrace`, `kexec_load`, `kexec_file_load` → `EPERM` | ja | ja | nein |
| seccomp zusätzlich: `bpf`, `perf_event_open`, `init_module`, `finit_module`, `delete_module` → `EPERM` | nein | **ja** | nein |
| `/proc/sys` read-only (Bind-Mount, in guest-init vor dem Agent und im Launcher auf dem frischen `/proc` jedes Befehls) | nein | **ja** | nein |

Alle übrigen Capabilities bleiben im Bounding-Set, also alles, was Paketverwaltung braucht (`CHOWN`,
`DAC_OVERRIDE`, `FOWNER`, `FSETID`, `SETUID`, `SETGID`, `SETFCAP`, `SYS_CHROOT`, `MKNOD` …). Ohne
`no_new_privs` darf seccomp nur ein Prozess mit `CAP_SYS_ADMIN` setzen; der Launcher läuft als root
und hat sie im effektiven Set noch (das Kappen des Bounding-Sets wirkt erst beim `execve`). Root im
Gast über `sudo` bekommt danach die Capabilities des Bounding-Sets: kein `mount` (ohne `SYS_ADMIN`),
keine Module, kein `ptrace`, kein kexec, und den Read-only-Bind auf `/proc/sys` kann es nicht aufheben
(`kernel.core_pattern`, `kernel.modprobe` und andere Sysctls bleiben, wie sie sind).

Das alles ist Härtung im Gast, keine Grenze. Die zusätzlichen seccomp-Einträge machen den Zugriff auf
`bpf` und `perf_event_open` nur schwerer. User-Namespaces (`unshare -U`) bleiben wie im Standard möglich
und geben darin volle Capabilities; dort wirken nur noch die Sperren, die der Kernel in Namespaces ohnehin
setzt, und der seccomp-Filter. Ein Kernelfehler, der über einen erlaubten Syscall erreichbar ist, bleibt erreichbar.
Die Grenze bleibt die VM.

`/proc/sys` read-only kann Paket-Skripte stören, die Sysctls setzen (etwa `sysctl --system` im
`postinst` von `procps`). Meist endet das mit einer Warnung; im echten Lauf nicht geprüft.

**Grenze.** Root im Gast schwächt nur die Härtung im Gast; Host-Isolation und Netz-Gate sind davon
unberührt. Root kann im Gast die Netzkonfiguration ändern, rohe Pakete senden und Blockgeräte direkt
beschreiben, auch das Upper-Image; der Host liest es deshalb nie (siehe Patch 19).

**Guest-init.** Der Modus wird im Gast ausgewertet. Ohne ein `guest-init` aus diesem Fork ignoriert der
Gast `matchlock.allow_sudo=1` und bleibt beim Standard (`sudo` scheitert weiter). Bauen ohne Kernel- oder
Image-Build:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o guest-init ./cmd/guest-init
```

**Image.** Für `sudo` braucht das Image einen Eintrag wie
`agent ALL=(ALL) NOPASSWD: ALL` in `/etc/sudoers.d/agent` (Modus 0440) und für `apt` über den MITM
`Acquire::https::CAInfo "/etc/ssl/certs/matchlock-ca.crt";` in `/etc/apt/apt.conf.d/`.

| Datei | Änderung |
|---|---|
| `internal/guestruntime/agent/sandbox_proc.go` | `sandboxMode`, `sandboxModeFromCmdline`, `droppedCapabilities`, `blockedSyscallsFor`, `buildSeccompFilterFor`, `protectsProcSys`, `bindReadOnly`, `ProtectProcSys` |
| `cmd/guest-init/main.go` | `ProtectProcSys` vor dem Start von guest-fused und guest-agent |
| `pkg/vm/backend.go` | `VMConfig.AllowSudo`, `GuestHardeningKernelArg` |
| `pkg/vm/darwin/backend.go`, `pkg/vm/linux/backend.go` | Kernel-Argument über `GuestHardeningKernelArg` |
| `pkg/api/config.go`, `pkg/sandbox/sandbox_*.go` | `Config.AllowSudo` (`allow_sudo`) bis zur VM |
| `cmd/matchlock/cmd_run.go` | `--allow-sudo` |
| `pkg/sdk/types.go`, `create.go`, `builder.go` | `AllowSudo`, `WithAllowSudo` |

Tests: `internal/guestruntime/agent/sandbox_proc_test.go` (Modus aus der Kommandozeile, Schritte je
Modus, Capabilities für Paketverwaltung, seccomp-Programm ausgewertet je Syscall), `pkg/vm/backend_test.go`,
`pkg/api/config_test.go`, `pkg/sdk`.

## Patch 19: Persistentes Upper-Image (`--rootfs-upper`)

**Warum.** Was der Agent mit `sudo apt install` einrichtet, soll im nächsten Lauf desselben Projekts noch
da sein. matchlock legte das beschreibbare Overlay-Upper (`upper.ext4`) bei jedem Start neu im
Zustandsverzeichnis der VM an und löschte es am Ende.

**Grundsatz.** Durch die Sandbox darf auf dem Host nichts passieren. Mit `--allow-sudo` (Patch 18) kann
root im Gast das Blockgerät des Uppers roh beschreiben, ein wiederverwendetes Image ist also vom Gast
gebaut. Deshalb liest und schreibt der Host das Dateisystem darin nie: kein `debugfs`, kein `e2fsck`, kein
`mount`, kein `mke2fs` auf eine vorhandene Datei. Er reicht die Datei nur als Blockgerät an die VM durch.

**Was.** `--rootfs-upper PFAD` (API `rootfs_upper`, SDK `RootfsUpper`/`WithRootfsUpper`):

- Fehlt die Datei, legt matchlock sie mit `O_CREAT|O_EXCL`, Modus 0600, an und formatiert sie
  (`formatExt4Image`, aus `createExt4Image` herausgelöst). Nur diese frisch angelegte Datei wird je
  formatiert. Eine vorhandene wird genommen, wie sie ist (`--disk-size` gilt dann nicht); eine vorhandene
  leere Datei wird abgelehnt (`persistent rootfs upper exists but is empty`), statt sie zu formatieren.
- Geöffnet wird mit `O_NOFOLLOW`: ein Symlink (auch ein hängender) wird abgelehnt, ebenso alles, was
  keine reguläre Datei ist (Verzeichnis, FIFO, Gerät), und eine Datei mit mehr als einem Hardlink
  (`st_nlink != 1`), denn ein zweiter Name könnte in einem Ordner liegen, den die VM als Mount sieht.
- Für die Laufzeit der VM hält matchlock ein exklusives `flock` auf `<image>.lock` daneben (O_NOFOLLOW,
  0600, genau ein Link), nicht auf dem Image selbst: Virtualization.framework lehnt ein gesperrtes Image mit
  „The storage device attachment is invalid“ ab. Das eigene fd des Image ist vor `backend.Create` zu. Ein
  zweiter Start mit demselben Pfad scheitert sofort mit `persistent rootfs upper is in use by another VM: <pfad>`.
- Nach dem Öffnen und unmittelbar vor `backend.Create` prüft matchlock, dass der Pfad noch dieselbe Datei
  (Gerät und Inode) ist, die es gesperrt hat, und dass sie weiter genau einen Hardlink hat.
- Aufräumen und Lifecycle-Reaping löschen die Datei nie. Sie steht nicht in `Resources.RootfsPath`
  (nur das kurzlebige Upper steht dort), also löscht sie auch ein älteres `matchlock prune` nicht.

**Frisches guest-init und CA, ohne das Upper anzufassen.** Der Boot lädt nichts aus dem Upper: Der
Kernel startet mit `root=/dev/vda init=/init` von der Bootstrap-Disk, die der Host bei jedem Start neu
anlegt und danach nur löscht, nie liest. Dieses `/init` ist `guest-init` als PID 1. Erst nach dem
Overlay-Mount und `pivot_root` startet PID 1 Programme aus dem gemischten Root (`/opt/matchlock/guest-fused`,
`/opt/matchlock/guest-agent`). Mit `matchlock.overlay.persistent=1` auf der Kernel-Kommandozeile:

1. Vor dem Overlay-Mount liest PID 1 sein eigenes Binary (`/proc/self/exe`) und die CA dieses Laufs von der
   Bootstrap-Disk (`/matchlock/ca.crt`, vom Host dort abgelegt) in den Speicher.
2. Direkt nach `pivot_root`, bevor irgendein Gast-Prozess läuft, schreibt es `guest-init`, `guest-agent`,
   `guest-fused` nach `/opt/matchlock/` und die CA nach `/etc/ssl/certs/matchlock-ca.crt`. Ohne
   Interception entfernt es eine CA aus einem früheren Lauf.
3. Jeder Pfad wird Element für Element mit `openat2` (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_XDEV`)
   aufgelöst. Ein Verzeichnis, das der Gast durch einen Symlink oder eine Datei ersetzt hat, wird entfernt
   und neu angelegt. Die Datei entsteht unter einem temporären Namen (`O_CREAT|O_EXCL|O_NOFOLLOW`, Besitzer
   root) und wird per `renameat` über das Ziel gelegt: ein Symlink, eine Datei oder ein leeres Verzeichnis
   dort wird ersetzt, nie durchschrieben. Ein nicht leeres Verzeichnis am Zielpfad bricht den Boot ab.

Ohne `--rootfs-upper` bleibt alles wie bisher (der Host schreibt guest-init und CA ins frische Upper).

**`upper/` und `work/` ohne Symlinks.** Ein wiederverwendetes Upper kommt vom Gast. Er könnte `upper` oder
`work` in der Wurzel des Dateisystems durch einen Symlink ersetzen, dann würde das Overlay dorthin schreiben,
wohin der Link zeigt. guest-init öffnet deshalb die Wurzel des eingehängten Uppers mit
`O_NOFOLLOW|O_DIRECTORY`, legt beide Verzeichnisse mit `mkdirat` an, falls sie fehlen, und öffnet sie dann mit
`openat2` (`O_NOFOLLOW`, `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`). Ist eines davon ein Symlink oder eine Datei,
bricht der Boot ab (`ErrOverlaySetup`). Das gilt bei jedem Start, auch ohne geschützte Pfade, und auch für das
kurzlebige Upper, wo es nichts ändert (`ensureUpperDirsNoFollow`). Da zu diesem Zeitpunkt noch kein anderer
Prozess läuft, kann der Overlay-Mount die geprüften Pfade verwenden.

**Geschützte Pfade (`--rootfs-protect PFAD`, mehrfach; API `rootfs_protect`, SDK `WithRootfsProtect`).**
Nur zusammen mit `--rootfs-upper`. Der Host legt die Liste als `/matchlock/protect` (eine Zeile je Muster)
auf die Bootstrap-Disk. guest-init liest sie dort vor dem Overlay-Mount und räumt, bevor das Overlay die
rohe Upper-Schicht sieht, für jedes Muster weg, was der Gast dort hinterlassen hat:

- den Eintrag selbst (Datei, Symlink, Whiteout, Verzeichnis rekursiv), damit wieder das Image durchscheint;
- `trusted.overlay.opaque` und `trusted.overlay.redirect` an jedem Elternverzeichnis bis zur Wurzel der
  Upper-Schicht, damit das Verzeichnis des Images nicht verdeckt oder umgelenkt wird;
- ein Elternelement, das kein Verzeichnis ist (Symlink, Datei, Whiteout): es verdeckt den ganzen Teilbaum
  des Images und wird entfernt; darunter liegende Einträge aus dem Image erscheinen dann wieder.

Vorher löscht guest-init per `FS_IOC_SETFLAGS` die Flags `FS_IMMUTABLE_FL` und `FS_APPEND_FL` (`chattr +i`/`+a`)
an jedem Verzeichnis der Elternkette, an jedem zu entfernenden Eintrag und rekursiv an allem darunter. Sonst
könnte der Gast mit einem einzigen `chattr +i` dafür sorgen, dass das Entfernen scheitert und die Schicht nicht
mehr bootet. Geöffnet werden dafür nur reguläre Dateien und Verzeichnisse (`O_NOFOLLOW|O_NONBLOCK`). Symlinks,
Whiteouts und Gerätedateien öffnet guest-init nie, weil schon das Öffnen eines Geräts Folgen haben kann.
Trägt ein solcher Eintrag ein Flag (das geht nur, wenn root im Gast das Inode roh setzt, etwa mit `debugfs`
auf dem Blockgerät), schlägt das Entfernen fehl und der Boot bricht ab. Dann muss jemand das Image von Hand
aufräumen oder es verwerfen. Geschützte Pfade werden in diesem Fall nicht umgangen.

Jedes Verzeichnis der Elternkette, die Wurzel der Upper-Schicht eingeschlossen, wird außerdem gehärtet:

- die POSIX-ACLs `system.posix_acl_access` und `system.posix_acl_default` werden entfernt;
- Besitzer und Gruppe werden auf root:root gesetzt;
- der Modus wird `mode &^ 0022`, Schreibrechte für Gruppe und andere fallen also weg.

So kann ein unprivilegierter Prozess im Gast unter einem geschützten Pfad nichts neu anlegen. Weil das jedes
Elternverzeichnis bei jedem Start trifft, sollen Muster nur unter Verzeichnissen stehen, die im Image root
gehören. Ein Muster unter einem Benutzerverzeichnis wie `/home/agent/...` würde `/home/agent` bei jedem
Start an root übergeben. sandburg übergibt nur Pfade, die diese Bedingung erfüllen; matchlock prüft das nicht.

Aufgelöst wird wie bei der CA mit `openat2` (`RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`), Verzeichnisse werden
rekursiv entfernt, ohne einem Symlink zu folgen. Muster sind absolut, ohne `.`/`..`/`//`, und dürfen ein `*`
nur am Ende des letzten Elements nach einem Präfix tragen (`/usr/local/bin/sandburg-*`); Host und Gast
prüfen das beide. Wo das Upper nichts hat, gibt es nichts zu tun.

**Was das nicht leistet.** Das Zurücksetzen hilft gegen den einfachen Fall, dass der Gast eine geschützte
Datei ersetzt. Gegen Umwege über das, was die geschützten Programme zur Laufzeit lesen, hilft es nicht:
eine `.pth`-Datei in `site-packages`, ein ersetztes `python` oder `bash`, ein Skript in `/etc/profile.d`,
`LD_PRELOAD` über `/etc/ld.so.preload` und Ähnliches bleiben im Upper und wirken weiter. Hooks in der VM sind
mit sudo und dieser Schicht eine Hilfe, keine Grenze. Was verlässlich sein muss, gehört auf den Host.

**Guest-init.** `matchlock.overlay.persistent=1` und `/matchlock/protect` versteht nur das `guest-init`
dieses Forks. Ein älteres würde in einem wiederverwendeten Upper die Binaries aus dem Upper starten. Deshalb
lehnt der Host `--rootfs-upper` ab, wenn das gefundene `guest-init` (dieselbe Auflösung wie beim Start,
`DefaultGuestInitPath`) die Markierung `matchlock-guest-init-cap:persistent-upper-v1` nicht enthält:
`guest-init does not support the persistent rootfs upper: guest-init at <pfad> lacks "…"; build guest-init
from this fork (cmd/guest-init)`. Die Markierung steht in `internal/guestcap`; guest-init gibt sie mit
`--capabilities` aus. Bauen wie in Patch 18 beschrieben.

**Grenze.** Der Gast-Kernel parst das Upper beim Mount; das ist Sache der VM. Root im Gast kann den
Bootstrap-Datenträger unter `/.old-root` während des Laufs ändern; der Host liest ihn danach nicht, er löscht
ihn. Läuft die VM bei einem harten Abbruch von matchlock weiter, ist das `flock` schon frei. Das Image gehört
außerhalb jedes Ordners, den die VM als Mount sieht.

| Datei | Änderung |
|---|---|
| `pkg/sandbox/upper_disk.go` | `upperDisk`: `acquireUpperDisk`, `openNoFollow`, `flock`, `verify`, `release`, `refreshRuntimeFiles` (persistent: CA auf die Bootstrap-Disk, Upper unberührt) |
| `pkg/sandbox/rootfs.go` | `formatExt4Image` |
| `pkg/sandbox/sandbox_darwin.go`, `sandbox_linux.go` | Upper über `upperDisk`, `RootfsPath` nur für das kurzlebige Image, `OverlayUpperPersistent` |
| `pkg/sandbox/errors.go` | `ErrRootfsUpper*` |
| `pkg/vm/backend.go`, `pkg/vm/darwin/backend.go`, `pkg/vm/linux/backend.go` | `VMConfig.OverlayUpperPersistent` → `matchlock.overlay.persistent=1` |
| `cmd/guest-init/main.go`, `runtime_install.go` | Kommandozeilen-Flag, `readRuntimePayload`, `installRuntimePayload`, `replaceFileBeneath`, `--capabilities` |
| `cmd/guest-init/protect.go` | `readProtectList`, `resetProtectedPaths` (vor dem Overlay-Mount in `setupOverlayRoot`), `clearInodeFlags`, `resetParentDir`, `ensureUpperDirsNoFollow` |
| `internal/guestcap/guestcap.go` | Markierung `PersistentUpper` |
| `pkg/sandbox/upper_disk.go` | zusätzlich `checkPersistentUpperConfig`, `requireGuestInitCapability`, `validateProtectPatterns`, Liste auf die Bootstrap-Disk |
| `pkg/api/config.go`, `cmd/matchlock/cmd_run.go`, `pkg/sdk` | `RootfsUpper`, `RootfsProtect`, `--rootfs-upper`, `--rootfs-protect`, `WithRootfsUpper`, `WithRootfsProtect` |

Tests: `pkg/sandbox/upper_disk_test.go` (anlegen, wiederverwenden, ein vorhandenes Image bleibt Byte für
Byte unverändert, auch wenn es kein Dateisystem ist; CA landet auf der Bootstrap-Disk; leere vorhandene
Datei abgelehnt; Sperre gegen zweite VM; Symlink, Nicht-Datei und Hardlink abgelehnt; Austausch erkannt), unter macOS
und Linux. `cmd/guest-init/runtime_install_test.go` (Symlink auf `/opt/matchlock` nach außen, Symlink
als Zieldatei, Datei statt Verzeichnis, nicht leeres Verzeichnis, alte CA entfernt, kein Schreiben durch
einen Symlink), `cmd/guest-init/protect_test.go` (Muster, Liste, Einträge samt Verzeichnissen entfernt,
nur passende, Symlink als Elternelement und als Eintrag ohne Folgen, Datei und Whiteout statt
Elternverzeichnis, Whiteouts, `opaque` an allen Eltern, `immutable`/`append` an Einträgen und Eltern,
Elternkette auf root:root, 0755 und ohne ACLs, `upper`/`work` als Symlink oder Datei abgelehnt), Prüfung der Markierung und der Muster in
`pkg/sandbox/upper_disk_test.go`, `pkg/vm/darwin/kernel_args_test.go`.

## Installation

```bash
git clone https://github.com/sebastian-fahrenkrog/matchlock-fork.git matchlock
cd matchlock
git checkout patches-v2
go build -o ~/.local/bin/matchlock ./cmd/matchlock/

# Entitlement signieren, sonst darf das Binary keine VMs starten
codesign --force --sign - --entitlements matchlock.entitlements ~/.local/bin/matchlock

# guest-init passend zur Upstream-Version holen
gh release download v0.2.17 -R jingkaihe/matchlock -p "guest-init-linux-arm64"
install -m 755 guest-init-linux-arm64 ~/.local/bin/guest-init
```

`e2fsprogs` muss im PATH sein (`/opt/homebrew/opt/e2fsprogs/sbin`), sonst scheitert der
Image-Build an fehlendem `mke2fs`.

## Upstream nachziehen

```bash
git fetch origin
git rebase origin/main        # bei Konflikten: beide Seiten behalten, sie ergänzen sich
go test ./cmd/... ./pkg/...
```

Nach jedem Nachziehen die passende `guest-init`-Version mitnehmen — Host-Binary und
Guest-Init müssen zusammenpassen.
