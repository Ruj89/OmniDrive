# ASUS BW-16D1HT 1.01 (JB7): Windows USB firmware trial

This package installs the experimental INQUIRY-94 firmware. It changes the maximum standard INQUIRY response from 96 to 94 bytes and does not add raw Blu-ray reading. The write path has been tested in emulation; flashing over Windows USB has not been validated on a physical JB7. A failed write can leave the drive unusable.

## Run the trial

1. Extract the entire ZIP to a writable local folder. Leave the `.bin` next to `jb7_inquiry94_windows.py`. Keep only one JB7 connected, remove the disc, and close MakeMKV and other applications using the drive.
2. Open **PowerShell as administrator** in the extracted folder. Run:

   ```powershell
   py -3 .\jb7_inquiry94_windows.py
   ```

   If Python is available as `python` instead of `py`, use `python .\jb7_inquiry94_windows.py`. No Python packages or MakeMKV installation are required. Optionally, run `py -3 .\jb7_inquiry94_windows.py --inspect` first to verify the binary without opening the drive.
3. Follow the on-screen power-cycle instructions. The script requires two identical full backups of a reviewed stock image. If you are rerunning after the first trial stopped on a stock hash mismatch, extract this updated ZIP to a **new** folder and keep the old backup. The updated script recognizes the exact dump from that trial and preserves the drive's reserved bytes. If the checks pass, type the exact confirmation shown, for example `FLASH JB7 E:`. Press Enter without typing the confirmation to cancel.
4. Leave USB and power connected throughout the write. Only after the script says the last block was accepted and the activity light stops blinking, power the drive off fully. If it has an external supply, switch off the enclosure or unplug its power supply. If it is USB-powered, unplug USB. Wait 10 seconds, restore power and reconnect USB, then press Enter when Windows sees the drive again.
5. The script reads two more full dumps. It reports success only if both match the expected INQUIRY-94 image for your drive byte for byte.

## If the script stops

- If it reports **“Write outcome unknown”**, leave the drive powered and connected. Do not retry. Keep the `jb7-trial` folder and the error message.
- If the script confirmed the last block and only the verification stopped, run `py -3 .\jb7_inquiry94_windows.py --verify-only` in the same folder. It performs the guided power cycle and readback without writing again.
- The backups are saved in `jb7-trial`. This package does not provide a verified recovery procedure.
- If a run stops before writing, keep `jb7-trial` and copy the exact PowerShell message. The updated log records whether confirmation was accepted and whether the final pre-write check succeeded. Use a fresh extraction for a new trial.
