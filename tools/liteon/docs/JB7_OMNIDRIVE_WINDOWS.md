# Windows firmware trial: ASUS BW-16D1HT 1.01 (JB7)

This package installs **OmniDrive 1.0.4 with the XGD fix** using MakeMKV's SDFtool. It is for the **MT1939 / JB7 revision running ASUS firmware 1.01**, or that same drive running the earlier JB7 INQUIRY-94 trial. Other BW-16D1HT revisions, including MT1959 drives on 3.xx firmware, are incompatible.

This is an experimental hardware trial. The JB7 write was modeled offline; MakeMKV flashing and cold readback have yet to be confirmed on a physical JB7. A failed flash can leave the drive unusable. The backups are evidence and preserve the original bytes; they do not provide an automatic recovery procedure.

## Back up, flash, and verify in one run

1. Install [MakeMKV](https://www.makemkv.com/download/) and Python 3. Extract the entire ZIP. Connect the JB7 through its powered USB enclosure, remove any disc, and close the MakeMKV window.
2. Open **PowerShell as administrator** in the extracted folder. Run this command once, replacing `E:` with the drive's Windows letter:

   ```powershell
   py -3 .\jb7_makemkv.py --drive E:
   ```

3. Leave the script running. It checks the drive and saves two backups. When prompted, type `FLASH JB7 E:` (using your drive letter). Keep the drive powered and connected while it writes.
4. When the script asks you to power-cycle the drive, wait for the activity light to stop. Switch off or unplug the **enclosure’s power supply**, wait 10 seconds, then restore power. Once Windows sees the drive again, type `COLD` in the **same window**. If Windows changed the letter, type it too, for example `COLD F:`.
5. Wait for `Verified: both cold dumps match all 2,097,152 bytes, including the original flash tail.` The line below it gives the path to `verification.json`. ZIP and send back the entire `jb7-results` folder.

## Send back

If the script stops, send the `jb7-results` folder with any partial output. If it reports an unknown write outcome, leave the drive powered and connected and send the logs before retrying or power-cycling. Dumps and logs can contain drive-specific data; send them privately.

If `py` is unavailable but Python is installed, replace `py -3` with `python`. For a nonstandard MakeMKV install, pass `--makemkv "C:\Path\To\MakeMKV\makemkvcon64.exe"` or point it at `sdftool.exe`.
