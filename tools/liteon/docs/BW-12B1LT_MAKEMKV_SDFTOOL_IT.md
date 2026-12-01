# ASUS BW-12B1LT 1.03: OmniDrive, MakeMKV e SDFtool

## Dump del firmware su Windows

Con MakeMKV 2.0.0 installato, apri **PowerShell come amministratore**. Sostituisci `D:` con la lettera del lettore e adatta il percorso se hai installato MakeMKV altrove:

```powershell
$sdf = "${env:ProgramFiles(x86)}\MakeMKV\sdftool.exe"
$out = Join-Path $HOME 'FirmwareDump'
New-Item -ItemType Directory -Force -Path $out | Out-Null
& $sdf -d D: dump full -o "$out"
```

Il comando non riscrive il firmware. `dump full` richiede una lettura completa; `dump auto` può ripiegare sui soli dati utente. La destinazione è **`$HOME\FirmwareDump`**, di solito `C:\Users\<nome-utente>\FirmwareDump`. Per aprirla: `explorer "$HOME\FirmwareDump"`.

Per questo lettore ci aspettiamo un'immagine completa da **2.097.152 byte (2 MiB)**. La dimensione da sola non garantisce che il file sia identico al `.bin` decodificato della build. Non è stato confermato un dump completo con SDFtool su questo modello.

Se il dump fallisce, questi comandi non scrivono la flash:

```powershell
& $sdf -d D: --info
& $sdf -d D: help
```

`Drive Tool SDF not present` indica che SDFtool non ha selezionato una procedura per il lettore. Se compare `Drive Tool SDF present`, `help` mostra i comandi disponibili per il profilo selezionato, ma non dimostra che funzionino con quel firmware.

## Cosa abbiamo verificato su Linux

- Il flash con [`native_trial.py`](../device/native_trial.py) era già riuscito sul lettore usato per la prova. Il [probe Python](../device/read_flash.py) ha rilevato **ASUS BW-12B1LT 1.03**, firma **OmniDrive 1.0.4** e flash dichiarata da **2 MiB**. `complete: false` è normale senza `--dump`; `hardware_validated: false` è un valore fisso del report. La firma non distingue tutte le build 1.0.4.
- La build di `ASUS_BW-12B1LT_1.03_OmniDrive-1.0.4.bin` ha prodotto un'immagine decodificata da 2 MiB, con entrambi i checksum MT1939 corretti. Boot, finestra autenticata e aree riservate sono rimasti identici all'originale.
- Lo SHA-256 della build usata per quella prova era `db7979b10529b30732935dea22f12b4560f63316fc8da6fd6dac5eb3b951e413`. Per la candidata corrente, consulta `PATCH_SHA256` in [`native_trial.py`](../device/native_trial.py).

[`scripts/update_cmac.py`](../../../scripts/update_cmac.py) aggiorna i checksum durante la build: non fa dump né flash. Il flasher Python usa il protocollo ASUS `0x05`, con un profilo separato, verifica dei blocchi in RAM e finalizzazione. Per verificare l'immagine realmente installata si può fare un [dump completo a freddo seguito da `verify-readback`](FLASH_MT1939_IT.md#4-verificare-tutta-la-nuova-flash-dopo-la-riaccensione), senza riflashare.

## Perché non usare `rawflash` per questo `.bin`

`SDF.bin` è il database MakeMKV che contiene profili e procedure per i lettori; **non è il firmware**. Nell'installer Windows di MakeMKV 2.0.0 il file analizzato era `sdf_000000a6.bin`, dentro `appdata.tar`.

L'analisi statica del modulo `mtk19xx` estratto dal database e l'emulazione del gestore ARM ASUS hanno mostrato che il percorso `rawflash` standard usa `WRITE BUFFER` in modalità `0x06` e accetta un file da 2 MiB, ma:

| Marcatore nell'immagine inviata | Risultato in emulazione |
| --- | --- |
| `12B2S  Boot Code`, originale ASUS | Tutti i blocchi vengono ricevuti, ma la programmazione non parte. |
| `MT1939 Boot Code`, atteso dal gestore | Il gestore passa alla programmazione dopo 1 MiB, richiedendo solo l'intervallo `[0x10000, 0x100000)`. |

**3.257 byte modificati, inclusi entrambi i checksum, sono a partire da `0x100000`.** Cambiare solo il marcatore o replicare in Python il percorso `0x06` non basta. Questi risultati riguardano il modulo analizzato: non confermano la selezione automatica del profilo né sostituiscono un test fisico. Durante l'analisi non è stato eseguito SDFtool sul lettore e non è stata fatta alcuna scrittura.

In pratica: **SDFtool è da provare per il dump completo; per il flash di questa build resta il [flasher Python su Linux](FLASH_MT1939_IT.md).**
