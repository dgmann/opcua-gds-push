---
title: OPC UA GDS Push mit cert-manager – Spec
created: 2026-12-04
status: draft
tags: [opcua, gds, pki, cert-manager, kubernetes, operator]
---

<!-- Struktur nach mattpocock/skills `to-spec` (MIT). Keine Dateipfade, keine Codeschnipsel. -->

## Problemstellung

OPC-UA-Server (PLCs, Edge-Gateways, eigene Server) brauchen Application-Instance-Zertifikate, die zur `ApplicationUri` passen, von einer gemeinsamen CA stammen und rechtzeitig erneuert werden. Außerdem brauchen sie eine Trust List mit CA-Zertifikaten und gültigen CRLs. Heute geschieht das von Hand oder mit selbstsignierten Zertifikaten. Das ist pro Gerät aufwendig und fehleranfällig, und es lässt sich nicht nachvollziehen, welches Gerät wann welches Zertifikat bekommen hat. Abgelaufene Zertifikate oder fehlende CRLs fallen erst auf, wenn die Verbindung abbricht.

Ein klassischer GDS bringt eine eigene CA mit. Damit hängt das Certificate Management fest am GDS: Schlüsselverwahrung, Policies und Backend-Wechsel müssen dort gelöst werden, obwohl es dafür mit cert-manager im Cluster schon eine etablierte Schnittstelle gibt.

## Lösung

Ein Kubernetes-Operator auf Basis des OPC Foundation UA-.NETStandard-Stacks 2.0 übernimmt die Rolle des **CertificateManager im Push-Modell** (OPC 10000-12). Pro OPC-UA-Server gibt es eine deklarative Ressource in Git. Der Operator verbindet sich als Client mit dem `ServerConfiguration`-Objekt des Servers, lässt dort einen CSR erzeugen, lässt ihn über cert-manager signieren, prüft das Ergebnis, schreibt Zertifikat und Trust List auf den Server und aktiviert beides mit `ApplyChanges`.

cert-manager ist die **einzige Signier-Schnittstelle**. Welcher Issuer dahinter steht (Vault, step-ca, Enterprise-PKI …), ist für den Operator egal, solange er den festgelegten Issuer-Vertrag erfüllt. Die CRLs holt der Operator backend-neutral über die CRL Distribution Points der CA-Zertifikate. Statt Revocation gibt es kurze Laufzeiten mit automatischem Renewal: Ein Gerät wird gesperrt, indem es kein neues Zertifikat mehr bekommt.

## User Stories

### Deklaration und Betrieb

1. Als Betreiber will ich einen OPC-UA-Server als Kubernetes-Ressource beschreiben (Endpoint, ApplicationUri, Zertifikatstyp, Issuer, Laufzeit, Trust List), damit das Zertifikatsmanagement über Git und Flux läuft.
2. Als Betreiber will ich im Status der Ressource sehen, welches Zertifikat aktuell aktiv ist (Seriennummer, Gültigkeit, Issuer), wann zuletzt erfolgreich gepusht wurde und warum ein Versuch gescheitert ist, damit ich ohne Gerätezugriff Fehler finde.
3. Als Betreiber will ich Metriken zu Restlaufzeit, Push-Erfolg und Fehlern pro Server, damit ein Alert kommt, bevor ein Zertifikat abläuft.
4. Als Betreiber will ich Kubernetes-Events für jeden Schritt (CSR, Signatur, Update, ApplyChanges), damit der Ablauf nachvollziehbar bleibt.
5. Als Betreiber will ich einen Push manuell auslösen können (z. B. per Annotation), damit ich nach einem Gerätetausch nicht auf das nächste Renewal warten muss.

### Zertifikate

6. Als Betreiber will ich, dass der Private Key auf dem Gerät erzeugt wird und das Gerät nie verlässt (CSR-Pfad mit Neugenerierung des Schlüssels), damit der Operator und der Cluster keine Geräteschlüssel speichern.
7. Als Betreiber will ich, dass Zertifikate vor Ablauf automatisch erneuert werden (konfigurierbar, Standard bei zwei Dritteln der Laufzeit), damit kurze Laufzeiten keinen Mehraufwand bedeuten.
8. Als Betreiber will ich RSA- und ECC-Zertifikatstypen (RsaSha256, nistP256, nistP384) pro Server wählen können, damit sowohl ältere als auch neue Geräte versorgt werden.
9. Als Betreiber will ich, dass jedes ausgestellte Zertifikat vor dem Push gegen die OPC-UA-Anforderungen geprüft wird, damit ein falsch konfigurierter Issuer kein Gerät unbrauchbar macht.
10. Als Betreiber will ich ein Gerät sperren, indem ich seine Ressource deaktiviere oder lösche, damit es nach Ablauf seines kurzlebigen Zertifikats keinen Zugang mehr hat.

### Trust List

11. Als Betreiber will ich, dass die Trust List jedes Servers die CA-Zertifikate der konfigurierten Issuer samt aktueller CRL enthält, damit Server und Clients sich gegenseitig validieren.
12. Als Betreiber will ich zusätzliche vertrauenswürdige Zertifikate (Peers, weitere CAs) pro Server angeben können, damit auch Clients außerhalb dieser PKI zugelassen werden.
13. Als Betreiber will ich, dass CRLs regelmäßig neu geladen und vor ihrem `nextUpdate` auf die Geräte gepusht werden, damit keine Validierung an einer abgelaufenen CRL scheitert.

### Sicherheit

14. Als Betreiber will ich, dass der Operator Push-Methoden nur über SignAndEncrypt mit einem Benutzer mit SecurityAdmin-Rolle aufruft, und zwar mit Zugangsdaten aus einem Kubernetes Secret, damit keine Credentials im Repo liegen.
15. Als Betreiber will ich, dass auch das eigene Client-Zertifikat des Operators über cert-manager ausgestellt und erneuert wird, damit es keine Sonderbehandlung gibt.
16. Als Betreiber will ich über cert-manager-Policies (approver-policy) einschränken, welche ApplicationUris, Namen und Laufzeiten signiert werden dürfen, damit der Operator nicht beliebige Zertifikate beantragen kann.

### Onboarding

17. Als Betreiber will ich ein dokumentiertes Bootstrap-Verfahren für neue Geräte (Operator-Zertifikat auf dem Gerät vertrauen, SecurityAdmin-Benutzer anlegen, Serverzertifikat beim ersten Kontakt per Fingerprint bestätigen), damit der erste Kontakt nachvollziehbar und sicher ist.

## Implementierungsentscheidungen

**Stack und Laufzeit**
- OPC Foundation UA-.NETStandard 2.0.x (stabile Linie `release/2.0`, Stand 2.0.3 vom 04.12.2026) auf .NET 10 (LTS). Die 2.0-Linie ist frisch, mit API-Änderungen bei Minor-Updates ist zu rechnen. Abhängigkeiten werden gepinnt, Updates kommen über Renovate mit Review.
- Genutzt werden die Push-Client-Funktionen des Stacks (ServerPushConfigurationClient) sowie die neuen Zertifikats-Abstraktionen (referenzgezähltes `Certificate`, `CertificateIdentifier` nur als Metadaten, DI über `AddOpcUa`).
- Lizenz des Stacks: GPL 2.0 für Nicht-Mitglieder der OPC Foundation, RCL für Mitglieder. Die Lizenz dieses Projekts muss dazu passen. Das muss vor einer Veröffentlichung entschieden sein.

**Rolle und Umfang**
- Der Operator ist ein reiner **Push-CertificateManager**, also ein OPC-UA-Client. Ein GDS-Server mit Pull-Schnittstelle (Directory, `StartSigningRequest`/`FinishRequest`) ist nicht Teil der ersten Ausbaustufe. Er kann später über die GDS-Node-Manager-Factory des Stacks ergänzt werden, mit einer eigenen `ICertificateGroup`, die dieselbe cert-manager-Anbindung nutzt.
- Die Kubernetes-Ressourcen ersetzen die Application-Datenbank des GDS. Es gibt keine eigene Datenbank.

**Kubernetes-Schnittstelle**
- Eigene CRD für OPC-UA-Server (namespaced), mit: Endpoint-URL, ApplicationUri, Zertifikatstyp, Subject-Angaben, DNS-Namen und IPs, Issuer-Referenz (cert-manager `Issuer`/`ClusterIssuer`), Laufzeit, Renewal-Zeitpunkt, zusätzliche Trust-List-Einträge, Referenz auf das Credentials-Secret, Schalter zum Deaktivieren.
- Der Status enthält aktives Zertifikat (Seriennummer, `notBefore`/`notAfter`, Fingerprint), Zeitpunkt des letzten erfolgreichen `ApplyChanges`, Stand der Trust List (CRL-`nextUpdate`) und Conditions (`Ready`, `CertificateIssued`, `TrustListCurrent`, `Reachable`).
- Implementierung in .NET (KubeOps oder offizieller KubernetesClient mit eigener Reconcile-Schleife), damit Operator und OPC-UA-Stack in einem Prozess laufen.

**Ablauf eines Renewals (Reconcile)**
1. Sitzung zum Server mit SignAndEncrypt und SecurityAdmin-Benutzer öffnen.
2. `CreateSigningRequest` mit Neugenerierung des Schlüssels und vorgegebenem Subject.
3. CSR als cert-manager `CertificateRequest` mit `issuerRef`, Usages und Laufzeit anlegen, auf `Ready` warten (Timeout, bei Ablehnung Abbruch mit Condition).
4. Ergebnis prüfen (siehe Validierung), bei Fehler kein Push.
5. `UpdateCertificate` mit Zertifikat und Issuer-Kette.
6. Trust List schreiben (Open/Write/CloseAndUpdate) mit CA-Zertifikaten, CRLs und zusätzlichen Einträgen.
7. `ApplyChanges`. Der Server trennt danach die Channels mit dem alten Zertifikat. Der Operator verbindet sich neu, prüft, ob das neue Zertifikat aktiv ist, und schreibt den Status.
- Pro Server ist immer nur eine Transaktion offen. Bei `Bad_TransactionPending` wird mit Backoff erneut versucht. Schlägt ein Schritt vor `ApplyChanges` fehl, wird `CancelChanges` aufgerufen.
- Erledigte `CertificateRequest`s werden nach erfolgreichem Push gelöscht, die letzten n bleiben zur Nachvollziehbarkeit erhalten.

**Issuer-Vertrag**
Ein Issuer ist geeignet, wenn er Folgendes erfüllt:
- Er übernimmt die URI-SAN (`ApplicationUri`) sowie DNS- und IP-SANs aus dem CSR.
- Er setzt die Key Usages `digitalSignature`, `nonRepudiation` (cert-manager: `content commitment`), bei RSA zusätzlich `keyEncipherment` und `dataEncipherment`.
- Er setzt die Extended Key Usages `serverAuth` und `clientAuth`.
- Es ist eine private CA, keine öffentliche ACME-CA.
- Seine CA-Zertifikate haben einen CRL Distribution Point mit erreichbarer, regelmäßig erneuerter CRL.
- Er unterstützt die verwendeten Schlüsseltypen (RSA 2048–4096, ECDSA P-256/P-384). Brainpool-Kurven werden nicht unterstützt, weil cert-manager (Go-crypto) sie nicht kann.
- Der einfache cert-manager-`CA`-Issuer erfüllt den Vertrag nicht (keine CRL). Er reicht für Entwicklung und Tests ohne CRL-Prüfung, nicht für den Betrieb.

**Validierung vor dem Push**
- Jedes ausgestellte Zertifikat wird geprüft: Public Key passt zum CSR, URI-SAN gleich `ApplicationUri`, geforderte DNS-Namen/IPs vorhanden, Key Usages und EKUs vollständig, Subject-DN nicht leer, Kette bis zu einer CA der Trust List vollständig, Laufzeit innerhalb der Grenzen, Signaturalgorithmus passt zum Zertifikatstyp.
- Ein Verstoß stoppt den Push, setzt eine Condition mit Begründung und löst einen Alert aus. Das laufende Zertifikat auf dem Gerät bleibt unverändert.

**CRL und Revocation**
- CRLs werden über die CDP-URLs der CA-Zertifikate per HTTP geladen, gecacht und vor ihrem `nextUpdate` (mit Puffer) neu gepusht. Es gibt keinen backend-spezifischen Code.
- Revocation einzelner Gerätezertifikate wird nicht unterstützt. Stattdessen gelten kurze Laufzeiten (Standard 30 Tage, Renewal nach 20 Tagen). Deaktivieren oder Löschen der Ressource beendet das Renewal. Die Trust Lists der übrigen Server werden dabei nicht verändert, weil das Zertifikat von selbst ausläuft.
- Ist die CRL nicht erreichbar, bleibt die zuletzt gepushte CRL bis zu ihrem `nextUpdate` gültig. Danach gibt es einen Alert.

**Zugang und Geheimnisse**
- SecurityAdmin-Zugangsdaten pro Server liegen in einem Kubernetes Secret (im GitOps-Repo SOPS-verschlüsselt), das die Ressource referenziert.
- Das Client-Zertifikat des Operators ist ein cert-manager-`Certificate` mit `ApplicationUri` des Operators. Der Operator lädt es über einen eigenen Store-Provider aus dem Secret und folgt Erneuerungen ohne Neustart.
- Erwartete Serverzertifikate werden beim Verbindungsaufbau gegen die eigene CA geprüft. Beim Bootstrap gilt ein in der Ressource hinterlegter Fingerprint.

**Beobachtbarkeit**
- Prometheus-Metriken: Restlaufzeit pro Server, Zeitpunkt des letzten erfolgreichen Push, Fehlerzähler pro Schritt, CRL-`nextUpdate`.
- Strukturierte Logs ohne Schlüsselmaterial und Zugangsdaten.

## Testentscheidungen

- Unit-Tests für die Validierung (gültige und gezielt fehlerhafte Zertifikate: fehlende URI-SAN, falsche Usages, unvollständige Kette, leerer DN, falsche Kurve).
- Integrationstests in einem kurzlebigen Cluster (kind) mit cert-manager, approver-policy und einem Issuer, der den Vertrag erfüllt (step-ca oder Vault im Dev-Modus), gegen den Referenzserver des Stacks. Abgedeckt sind Erstausstellung, Renewal, Trust-List- und CRL-Update, Ablehnung durch Policy, Validierungsfehler, konkurrierende Transaktion, Verbindungsabbruch zwischen `UpdateCertificate` und `ApplyChanges`.
- Interop-Tests gegen mindestens ein echtes Gerät eines Fremdherstellers vor dem produktiven Einsatz, weil sich Push-Implementierungen in Trust-List-Grenzen, CSR-Unterstützung und Verhalten nach `ApplyChanges` unterscheiden.

## Außerhalb des Umfangs

- GDS-Pull-Schnittstelle, Application Directory und Discovery (spätere Ausbaustufe).
- Revocation einzelner Zertifikate.
- Schlüsselerzeugung durch den Operator mit Übertragung des Private Keys an das Gerät (`UpdateCertificate` mit Private Key) für Geräte ohne CSR-Unterstützung. Das wird erst ergänzt, wenn ein konkretes Gerät es braucht.
- Brainpool- und Curve25519/448-Zertifikatstypen.
- Automatisches Onboarding nach OPC 10000-21.
- Verteilung von Zertifikaten an OPC-UA-Clients, die kein `ServerConfiguration`-Objekt haben.

## Weitere Hinweise

- Offene Entscheidung: konkretes CA-Backend für den Betrieb (Vault PKI oder step-ca) und dessen CRL-Veröffentlichung.
- Offene Entscheidung: Zielgeräte für den ersten Interop-Test und ob sie Push mit CSR unterstützen.
- Offene Entscheidung: Lizenz des Projekts im Hinblick auf die GPL-2.0-Lizenz des Stacks.
- Offen: ob ECC-Zertifikate von einer RSA-CA akzeptiert werden oder ob pro Kurventyp eine eigene CA-Kette nötig ist. Das muss gegen die Zielgeräte geprüft werden.
- Der Stack setzt in 2.0.3 GDS-Requests an das Client-Zertifikat des Initiators fest. Das ist erst für die spätere Pull-Schnittstelle relevant.
