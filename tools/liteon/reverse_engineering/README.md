# Reverse engineering

Offline study of the pinned original firmware and of the Windows Flash Utility,
mostly through Capstone disassembly and bounded Unicorn emulation. These tools
produce maps and evidence; they do not build or flash anything. Install
`capstone unicorn` (plus `pefile` for the utility, `numpy` for the MT1959
comparison) in the research environment.

| File | Purpose | Documentation |
| --- | --- | --- |
| `analyze_utility.py` | Unpack the pinned `Flash_Utility.exe` and recover its INQUIRY and flash-read CDBs. Defines the utility's `EXPECTED_SHA256`. | [README](../README.md#reproduce-the-offline-evidence) |
| `map_firmware.py` | Signature and function/reference map of the BW-12B1LT 1.03 image. | [PORTING.md](../docs/PORTING.md) |
| `map_scsi.py` | SCSI dispatch map by bounded emulation. Provides the `Experiment` emulation harness and memory constants used by every `patch_verify` tool. | [SCSI_MAP.md](../docs/SCSI_MAP.md) |
| `trace_integrity.py` | Bounded emulation of the firmware's integrity-record selector. | [INTEGRITY.md](../docs/INTEGRITY.md) |
| `compare_mt1959.py` | Score each MT1959 OmniDrive patch site (including its compressed RAM overlay) against the MT1939 dump. | [NATIVE_ADAPTER.md](../docs/NATIVE_ADAPTER.md) |
| `audit_jb7.py` | Compare the JB7 dump with the PLDS and JB8 references using only the Python standard library. | [JB7](#audit-offline-jb7) |

## Audit offline JB7

`audit_jb7.py` confronta la ASUS BW-16D1HT 1.01 (HLDS/JB7) con la BW-12B1LT
1.03 (PLDS) e la BW-16D1HT 3.02 (JB8). Usa solo la libreria standard di
Python 3.9 o successivo: niente `pip`, Unicorn, WSL, driver, privilegi di
amministratore o drive collegato. Non modifica i dump.

Dalla radice del repository con i tre dump in `firmware/`:

```sh
python3 tools/liteon/reverse_engineering/audit_jb7.py --output jb7-audit.json
```

Usa `--jb7`, `--plds` e `--jb8` per specificare percorsi diversi; racchiudi
quelli con spazi tra virgolette. Senza `--output`, il JSON va su stdout;
un file esistente non viene sovrascritto.

Il report separa hash e marcatori, vettore di reset ARM, candidati al template
INQUIRY, record d'integrità, controllo delle somme secondo lo schema PLDS,
impronte dei blocchi da 64 KiB e confronti per regione. Gli offset nel JSON sono decimali e gli intervalli
terminano all'estremo escluso, tranne `end_inclusive`. Gli indirizzi di
riferimento per cercare le firme sono utilizzati solo se l'hash del dump
di riferimento è quello noto. Un hash diverso non impedisce l'ispezione:
`stock_hash_match` indica se il file è l'esemplare atteso.

Sul dump JB7 noto, il template INQUIRY standard da 96 byte inizia a
`0x1A694C` (vendor a `0x1A6954`). La voce a `0x1A6DF0` nella tabella HLDS
punta invece all'handler Thumb a `0x9FC1A`. La firma
`MSFtoLBA` coincide per 24 byte a `0xDCD18` con entrambi i riferimenti.
Una firma trovata è un punto da verificare nel disassemblato; una firma non
trovata non esclude un equivalente riscritto.

`prior_inquiry_emulation` riepiloga i 120 casi per firmware HLDS già eseguiti
in sviluppo con RAM e registri sintetici, e solo per i dump con lo stesso
SHA-256. Lo script non riesegue l'emulazione.

### Verifica offline del buffer INQUIRY

Il test `tests/test_liteon_jb7_inquiry.py` esegue le istruzioni Thumb originali
del dump JB7 con Unicorn nell'ambiente di analisi. Parte da `0xA6E38`, osserva
la copia di 96 byte da `0x1A6898 + 0xB4` e si ferma a `0xA6F2C` dopo due
scritture native ai byte 38 e 39 (indici da zero). Nel dump il byte 38 passa
da `7` a `0`; il 39 viene riscritto con `0`, invariato. Poi esegue l'handler
`0x9FC1A`: per le richieste standard non vuote osserva lo stesso buffer
(`*[0x02000DF4] + 0x87B0` nel modello) nel registro `0x040300E8` e la
lunghezza nel registro `0x04042154`. Verifica tre configurazioni sintetiche
della base e otto lunghezze per configurazione. Non simula l'intero boot,
la consegna dei byte via SATA o il flash.

L'analisi statica individua anche una routine d'integrità a `0x1966DE`,
chiamata con selettore `2` a `0x1963F8`. Questa tratta separatamente la
quarta voce dell'header (`0x10454`) e poi scorre record da 28 byte.
La routine di verifica a `0x1965E4` passa blocchi da 16 byte a registri
MMIO nell'area `0x04063000` e confronta quattro parole di output
con il tag salvato.

### Integrità e prova INQUIRY-94 in memoria

`tests/test_liteon_jb7_integrity.py` riproduce con OpenSSL 3 tutti e quattro
i tag stock JB7 e tutti e quattro i tag stock JB8 usando lo schema AES-CMAC
già presente nel progetto. In Unicorn, con il solo esito del verificatore
simulato, il selettore `2` JB7 verifica il tag dell'header, mentre JB8 per
lo stesso selettore non chiama il verificatore sul suo dump stock.
Il percorso JB7 che verifica l'immagine in RAM chiama `0x1967B0` con
selettore `1` da `0xA367E`: sui record stock controlla i tre intervalli
del firmware e poi l'header, e si ferma al primo esito negativo. I test
verificano la rilocazione di tutti gli indirizzi su due basi RAM sintetiche.
Il chiamante ha un'uscita d'errore distinta prima del percorso di scrittura.

Nel test INQUIRY-94, cambiare solo il valore scritto non basta: con richieste
da 95 o 96 byte il confronto userebbe ancora il limite originale. Il test
modifica in memoria entrambe le costanti del limite dell'handler, verifica
66 casi originali/modificati e conferma che il tag della regione del codice
va aggiornato prima del tag dell'header che lo contiene. Tutti i quattro
tag tornano a coincidere. Non viene prodotto alcun file da flashare.

Non sono verificati il protocollo di caricamento dell'immagine sul drive,
il funzionamento del motore hardware, il boot a freddo, il readback,
il ripristino o l'effettiva risposta via SATA. La prova INQUIRY-94 non è un
port completo di OmniDrive.

### Candidata offline e limite della prova fisica

`tools/liteon/patch_build/build_jb7_inquiry94.py` materializza la stessa
candidata in un file nuovo, solo dal dump stock con SHA-256 atteso. Usa
OpenSSL 3 sul computer di analisi. Verifica i tag stock e della candidata,
oltre all'insieme dei byte modificati. Non va incluso nel pacchetto
Windows né usato per flashare.

Build verificata su Linux, senza cross-compilatore nel caso INQUIRY-94:

```sh
cmake -S . -B build/jb7-offline -DJB7_OFFLINE_ONLY=ON
cmake --build build/jb7-offline --target jb7_inquiry94
```

Richiede `armips` e OpenSSL 3 nel PATH. Per confrontare due acquisizioni
già disponibili, aggiungere alla configurazione
`-DJB7_STOCK=/percorso/lettura1.bin -DJB7_SECOND_READ=/percorso/lettura2.bin`.
Non è un comando di acquisizione: senza il secondo file si rilegge solo
il dump locale. La build rifiuta input diversi dallo stock revisionato.
L'ASM `asm/liteon/jb7_inquiry94.asm` deve riprodurre esattamente le due
modifiche di istruzioni della prova. Dopo il ricalcolo dei CMAC, il builder
scrive un file temporaneo sul computer, lo rilegge integralmente e pubblica
`ASUS_BW-16D1HT_1.01_INQUIRY94.experimental.bin` nella directory di build.
SHA-256 atteso: `c3f7966a5ffdd87cc29d5499596fbec9b27f03f0c211e2fa7a006a4b88d9e221`.
Il target è esplicito e non viene incluso nella build predefinita OmniDrive.

Nelle tabelle comandi HLDS il codice `0x3C` entra a `0xA0EEC` su JB7 e
`0x9AD02` su JB8, mentre `0x3B` entra rispettivamente a `0xA2E48` e
`0x9CCB6`. Sulla JB7 il percorso `0x3C`, modo `03`, ID `0`, risponde
con un descrittore di quattro byte (`0xA110E`–`0xA1188`); non avvia
codice dal buffer. L'esperimento già riuscito sulla BW-12B1LT/PLDS ha
verificato la copia del file in RAM e il readback, non l'esecuzione
volatile del file. Sulla JB7, dopo la verifica dell'immagine in RAM la
finalizzazione può chiamare `0x196986` da `0xA36BA`, nel percorso di
programmazione. L'affinità con JB8 e il successo dello staging PLDS non
dimostrano un passaggio alla nuova INQUIRY senza scrivere la flash.
Perciò il programma Windows non invia comandi di staging o finalizzazione,
anche se il descrittore della modalità `03` è disponibile.

Il test del dispatcher esegue le istruzioni originali per tutti i 32
valori del campo modo su ciascun dump HLDS e si ferma prima di entrare
nel ramo selezionato. In particolare, il modo `08` JB8 ha un ramo dedicato,
mentre su JB7 va allo stesso ramo di default dei modi fuori tabella.
Il ramo `05` JB7 contiene una sottostrada che chiama direttamente la
routine di programmazione; anche il ramo `06` può raggiungerla attraverso
la finalizzazione. Queste osservazioni non dimostrano che non esista
un altro percorso volatile, ma escludono di trattare i modi di update
come equivalenti o presumibilmente sicuri. Un passaggio fisico unico
con prova attiva resta sospeso finché non c'è un percorso non persistente
verificato dall'ingresso del comando fino al ritorno.

Il ramo finale che salta la programmazione è stato seguito separatamente.
Da `0xA36A8`, l'emulazione con flag interno uguale a `1` salta il writer,
esegue l'alias ARM `0x338` (`MSR CPSR_c, R0; BX LR`) e torna all'epilogo
dell'handler. Con flag `0` o `2` raggiunge invece il writer (intercettato,
non eseguito in questo test) prima dello stesso epilogo. In questo ramo
saltare il writer non avvia l'immagine in RAM.

Per il port di dumping, le tabelle JB7 hanno già fornito questi punti
di partenza (offset di codice, senza bit Thumb):

| Tabella | READ(10) / READ(12) | READ CD |
| --- | --- | --- |
| `0x1A7008` | `0x19AEC8` | `0x171CEE` |
| `0x1A7120` | `0x15489C` | `0x15489C` |
| `0x1A7390` | `0x0B4A18` | Voce di rifiuto `0x53002` |

`tests/test_liteon_jb7_read_paths.py` verifica le voci e il ramo di ritorno
sul dump stock. Esegue anche il selettore a `0xAA3FC` e l'inizializzatore
nativo a `0xAA35A`, compreso l'azzeramento ARM, per 768 combinazioni
sintetiche (stato `0`, `1`, `FF` e tutti i 256 valori del byte media).
Con stato zero si installa la tabella comune. Negli altri casi sono possibili
sette tabelle specifiche o il ritorno senza cambiare la configurazione.
L'inizializzatore salva il puntatore alla tabella del firmware a `0x02000EF0`
e prepara nove voci vuote in RAM. Si tratta di dati del dispatcher, non
di un comando host per caricare o eseguire codice. Queste prove non identificano
il supporto fisico corrispondente a ogni stato né validano i settori letti.

Eseguendo gli handler fino alla preparazione dei parametri, `READ(10)` e
`READ(12)` scrivono il numero di settori a `0x02000E28` e l'indirizzo a
`0x02000E1C` in tutte e tre le tabelle. Con byte media sintetico `04`
l'indirizzo in questa fase è LBA + 150; con `40` e `C0` è LBA. Il test
copre 18 combinazioni, anche con conteggio zero e `READ(12)` oltre 65535.
Per `READ CD`, altre quattro esecuzioni confrontano i campi `10` e `F8`
(byte 9, subcanale zero). Con media `04` entrambi raggiungono la scrittura
del byte basso del registro formato `0x04050064`. Con media `40`, `10`
raggiunge la preparazione dei parametri, ma `F8` torna con sense `05/24/00`
prima di impostare il conteggio. Il test si ferma prima del trasferimento:
non dimostra una lettura raw riuscita né il formato dei byte via SATA.

La diagnostica Windows (schema JSON 3) registra la decisione in `ram_trial`.
Una baseline valida richiede un solo JB7 e due risposte INQUIRY da 96 byte
identiche e coerenti col modello. Anche con tale baseline, il motivo
`jb7_volatile_activation_path_not_verified_offline` mantiene la decisione
`stop_and_return_json`; non è implementata alcuna attivazione o ripiego flash.

Il refresh dei dati identificativi a `0xA6D64` è stato eseguito fino al
ritorno, con due basi relative e due sorgenti distinte e un osservatore
delle scritture. Nel buffer INQUIRY tocca esattamente gli offset 43–54,
non la revisione agli offset 32–35. È chiamato dall'inizializzatore e
anche da un percorso che può già aver chiamato il programmatore: non è
un setter volatile della revisione. La diagnostica confronta i 96 byte
effettivamente ricevuti con il template inizializzato e riporta separatamente
le differenze dentro e fuori dal campo di refresh. È un confronto di baseline,
non un criterio per autorizzare scritture.

### Riscontro sul lettore fisico (23 novembre 2026)

Nel log Windows delle 22:39:53 UTC (schema 4), il BW-16D1HT 1.01 su USB
restituisce due risposte INQUIRY identiche di 96 byte. Rispetto al template
inizializzato le sole differenze sono agli offset 43–53, interni al campo
aggiornato per esemplare. Sul BD-ROM (profilo `0x0040`), due READ(10) del
blocco logico 16 restituiscono 2.048 byte con lo stesso SHA-256. Il test
non misura il formato raw da 2.072 byte.

`flash_read_performed: false` e `optional_local_dump: null`: il file
ricevuto è un log diagnostico, non una copia della flash. Non stabilisce
che l'immagine stock di riferimento sia identica a quella installata,
né convalida un formato di aggiornamento o un flasher per il JB7.

### SDF A6: quale profilo corrisponde alla JB7

Dall'[installer Windows ufficiale MakeMKV 2.0.0](https://www.makemkv.com/download/)
sono stati estratti `sdftool.exe` e `appdata.tar:sdf_000000a6.bin`. SHA-256:

| File | SHA-256 |
| --- | --- |
| Installer (confrontato col digest pubblicato) | `f4e609bd34042a95b82a37d036d099a96e4480ff43d2bbb0bee009757bd74b72` |
| `sdftool.exe` | `3cb2fc2d0fe552f89d010396d7622bb1a56d2e51cf7af94fdfca14563b046f12` |
| Database A6 | `3103c447dfde75730918092ca60917958f83734fb66fb1b3038c59619356c1ce` |

Nel disassemblato PE, le chiamate a `0x1400077dc` da `0x1400024b3`
e `0x140002509` hanno rami distinti per l'assenza di *Drive Tool* e
*Drive Specific*. La distinzione si osserva anche interrogando il database.

**Replay offline.** È stato eseguito il selettore Linux `makemkvcon f`
(LibDriveIo/SdfTool 2.6, SHA-256 dell'eseguibile
`95aa3e96455c020fdb03a705408d88504a4645174ef1f2e4a392672adc0e2fd6`),
con **il database Windows A6** esplicitamente selezionato. Il server TIPS
su loopback restituisce l'INQUIRY a 96 byte del log del 23 novembre e
ricostruisce le risposte GET CONFIGURATION dai descrittori registrati
(feature `010C`: `211302051930`; `0108`: identificativo dell'esemplare).
Non collega il tool a un dispositivo. Riproduzione con il runner nel PATH:

```sh
python3 tools/liteon/reverse_engineering/replay_jb7_sdf_info.py \
  .local/jb7-diagnostics-20261123-223953-375034.json /percorso/sdf_000000a6.bin makemkvcon f
```

| Selezione A6 per `ASUS / BW-16D1HT / 1.01 / W100600` | Esito del replay |
| --- | --- |
| Drive Specific SDF | Presente: LibreDrive `06.3`, ID `9EC5F0DCACFE`, MT1939, Original (unpatched), 1.01 |
| Informazioni incorporate nel profilo | BD raw data: Yes; BD raw metadata: Partial |
| Identification SDF | Presente |
| Drive Tool SDF | **Non presente nel replay** |

Il selettore ha chiesto anche `READ BUFFER` (`3c060000300000002000`),
diverso dal descrittore letto su Windows. La sua risposta **non è nel JSON**:
la fixture ha restituito CHECK CONDITION sintetico. Quindi l'ID è quello
del profilo effettivamente selezionato con questi input, mentre l'assenza di
Drive Tool non prova che il dispositivo reale risponderebbe allo stesso modo.
`Enabled` è una stringa del profilo, non un'attivazione eseguita nel test.
Nessuna mappa di programmazione o compatibilità di flash deriva da questo ID.

**Stato al 25 novembre 2026.** Identificazione del profilo di lettura A6
completata nel replay. Restano aperte tre verifiche distinte:

1. **Selezione del Drive Tool.** Stabilire se il risultato dipenda dalla
   risposta di 32 byte al `READ BUFFER` sopra indicato. Primo passo offline:
   verificare nel dump stock se il comando viene rifiutato o se la risposta
   si può ricostruire. Se dipende dallo stato del lettore o dal bridge USB,
   basta acquisire l'esito della richiesta specifica (dati o status/sense);
   non serve ripetere tutta la diagnostica.
2. **Installazione.** Anche un Drive Tool presente non prova che accetti il
   `.bin` decodificato e programmi tutti gli intervalli previsti. Per la
   candidata INQUIRY-94 la verifica deve coprire le due modifiche al codice
   e i due tag d'integrità, preservando il resto dell'immagine.
3. **Dumping BD.** Né la stringa `BD raw data read: Yes` né il marcatore
   INQUIRY-94 dimostrano che l'host riceva 2.072 byte per settore. Manca un
   campione su disco di riferimento che verifichi anche i 24 byte aggiuntivi.
