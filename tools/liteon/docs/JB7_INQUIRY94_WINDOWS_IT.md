# ASUS BW-16D1HT 1.01 (JB7): prova firmware su Windows via USB

## Scopo e stato della prova

Il pacchetto è per **ASUS BW-16D1HT 1.01, piattaforma HLDS/JB7, collegato via
USB a Windows**. La candidata INQUIRY-94 abbassa il massimo restituito dal
gestore `INQUIRY` standard da 96 a 94 byte. Il campo che dichiara la
lunghezza nel template non cambia, e Windows o il bridge possono riportare
padding. L'esito si verifica confrontando l'intero firmware riletto.

È una prima prova fisica sperimentale. Il writer è stato verificato in
emulazione; l'autenticazione hardware, il trasporto Windows/USB e il
riavvio sul lettore reale restano da verificare. Se l'aggiornamento si
interrompe, il lettore può diventare inutilizzabile. Il pacchetto non
include un ripristino: i backup consentono il confronto e conservano
l'originale, ma da soli non garantiscono un recupero.

## Evidenze offline

- Il log Windows originale identifica una JB7 ASUS 1.01 con stringa
  `W100600` e due letture BD-ROM `READ(10)` uguali da 2.048 byte a LBA 16.
- Il `READ BUFFER` `3c060000300000002000` legge 32 byte a `0x3000` nella
  flash mappata dello stock. Il gestore originale è stato eseguito fino
  al ritorno in Unicorn: i byte cominciano con `MT1939 Boot Code`. Nel
  replay di MakeMKV/SDF A6, la risposta ricostruita fa selezionare un
  **Drive Tool SDF**; il rifiuto sintetico precedente non lo faceva.
  Entrambi i replay selezionano LibreDrive `06.3`, ID `9EC5F0DCACFE`.
  `--info` tenta anche un `WRITE BUFFER` preliminare da 16 byte, rifiutato
  dalla fixture. Il percorso di caricamento di `sdftool.exe` non è stato
  dimostrato: il pacchetto usa il protocollo nativo tramite Windows SCSI
  Pass Through e non richiede MakeMKV.
- Lo stesso gestore stock è stato eseguito anche per tutti i 512 blocchi
  da 4 KiB usati dal wizard per i dump. Nel modello la lunghezza e i
  byte di ogni trasferimento coincidono con il dump sorgente; su Windows
  l'effettiva acquisizione viene verificata prima di qualsiasi `WRITE
  BUFFER`.
- L'immagine cambia esattamente 34 byte: due immediati a `0x9FC50` e
  `0x9FC54`, il CMAC della regione di codice a `0x10428` e il CMAC
  dell'header a `0x10460`. La build ricalcola e verifica tutti e quattro
  i tag. Boot e input del controllo preliminare cifrato restano uguali.
- Il test in emulazione invia 64 blocchi da 32 KiB al gestore stock
  `WRITE BUFFER` modalità `06`, ID `0`. L'ultimo blocco raggiunge il
  writer senza un comando separato di finalizzazione. Il modello SPI
  osserva 29 cancellazioni da 64 KiB, quattro da 4 KiB e 7.488 pagine
  programmate; l'immagine finale coincide esattamente con la candidata.
  Il modello simula DMA, rilevamento SPI, segnali di completamento e
  verdetti dei controlli di autenticazione. Lo script Windows non
  altera i controlli del drive.
- Il percorso stock BD imposta il formato logico prima del lettore
  nativo. Il marcatore INQUIRY-94 non implementa il dumping raw;
  mancano ancora un campione da 2.072 byte consegnato dalla JB7 e
  un confronto dei 24 byte aggiuntivi per lo stesso settore.

## Esecuzione assistita su Windows

Il primo trial fisico si è fermato dopo il primo backup, prima di inviare
comandi di scrittura. Il backup da 2 MiB (`839487cf6318e7817aaca27eea28fcf0424b3b7cba2a90a7572be8d0a0ce7761`)
differisce dal riferimento per 172 byte fra `0x1E000B` e `0x1E0137`.
Il writer emulato non cancella né programma `[0x1E0000, 0x1EC000)`.
La versione aggiornata riconosce solo i due hash stock revisionati e,
per il dump fisico, usa i byte di quell'intervallo acquisiti dal lettore.
La candidata effettiva per questo esemplare ha SHA-256
`526c4760bb44fdfb5f63f559e29e4907d4b217be3322a90a8db0fea937a97db4`.
L'emulazione ripetuta a partire dal dump fisico ha prodotto esattamente
questa immagine: 34 byte di differenza rispetto al backup. Il flash
fisico rimane da verificare.

1. Estrai tutto lo ZIP in una cartella locale scrivibile. Tieni il `.bin`
   accanto allo script e lascia collegata una sola JB7. Rimuovi il disco,
   chiudi MakeMKV e gli altri programmi che possono accedere al lettore.
2. Apri **PowerShell come amministratore**, entra nella cartella estratta
   ed esegui:

   ```powershell
   py -3 .\jb7_inquiry94_windows.py --inspect
   py -3 .\jb7_inquiry94_windows.py
   ```

   Il primo comando, facoltativo, verifica il file senza aprire il
   lettore. Serve Python 3 con il launcher `py`; se la tua installazione
   usa `python`, sostituisci `py -3` con `python`.
3. Segui la richiesta di spegnimento/riaccensione iniziale. Lo script
   identifica il lettore, controlla che sia vuoto, legge la firma da 32
   byte e acquisisce due dump da 2 MiB in `jb7-trial`. Devono essere
   identici e corrispondere a uno dei due SHA-256 stock revisionati. Un blocco rifiutato,
   una risposta corta, un adattatore incompatibile o un hash diverso
   interrompono il flusso prima della programmazione.
4. Solo se vuoi iniziare il trial, digita esattamente ciò che indica
   lo script, ad esempio `FLASH JB7 E:`. Premendo solo Invio annulli.
   Prima di inviare il primo blocco lo script verifica di nuovo il
   lettore e la flash, salva l'intento di scrittura su disco e registra
   ogni blocco nel file `events.jsonl`. **Durante il trasferimento e
   la programmazione non scollegare nulla.** L'ultimo blocco può
   richiedere diversi minuti.

## Spegnimento USB, verifica a freddo ed esito incerto

Solo dopo che lo script conferma l'accettazione dell'ultimo blocco,
attendi che il LED sia a riposo, poi segui l'avviso a schermo:

1. Spegni fisicamente il box o scollega anche l'alimentatore esterno.
   Se il lettore è alimentato solo via USB, scollega il cavo USB.
   Scollegare solo i dati con l'alimentatore ancora attivo non basta.
2. Attendi 10 secondi, ridai alimentazione e ricollega l'USB. Quando
   Windows vede di nuovo il lettore, premi Invio. La lettera può cambiare.
3. Lo script identifica lo stesso esemplare, registra `INQUIRY` e
   acquisisce due dump a freddo. La prova passa solo se entrambi
   coincidono con tutti i byte della candidata.

Se lo script si ferma dopo l'intento ma senza confermare l'ultimo
blocco, **lascia il lettore alimentato, non riprovare e conserva la
cartella `jb7-trial`**. Il timeout non chiarisce se il lettore abbia
finito o se una scrittura sia parzialmente riuscita.

Se l'ultimo blocco è stato accettato ma si è interrotta solo la verifica,
`py -3 .\jb7_inquiry94_windows.py --verify-only` ripete lo spegnimento guidato e
la lettura senza scrivere. Se il wizard si è fermato prima della conferma
e `write-intent.json` è assente, puoi archiviare `jb7-trial` con un altro
nome e ripetere il preflight. Per riportare l'esito, invia `events.jsonl`
e l'eventuale errore visualizzato; conserva localmente i dump completi.

## Contenuto del pacchetto

- `jb7_inquiry94_windows.py`: wizard Windows, sola libreria standard Python,
  senza `sdftool.exe`.
- `ASUS_BW-16D1HT_1.01_INQUIRY94.experimental.bin`: candidata da
  2.097.152 byte, SHA-256
  `c3f7966a5ffdd87cc29d5499596fbec9b27f03f0c211e2fa7a006a4b88d9e221`.
- `JB7_INQUIRY94_WINDOWS_IT.md`: questo documento.

SHA-256 del riferimento stock:
`144be6b1b81d2d27dd96f7d29cd27c4f951d8cf9eb8ad3afe753fb4fa5731b4c`.
