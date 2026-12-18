# macos-ippusb-scanner-fix

Make the scanner of a **USB-connected multifunction printer** show up in macOS
Image Capture, Preview, and other apps that use Apple's scanning stack — when
macOS prints to the device over USB but lists no scanner.

One Python file, standard library only. It publishes a Bonjour record; it does
not forward traffic, install drivers, or touch printers/CUPS.

## Symptom

- The printer is connected by USB and prints fine (an AirPrint/IPP-USB queue).
- Image Capture shows no devices; "Open Scanner" is missing in Printers & Scanners;
  apps using the Apple driver (e.g. NAPS2) list nothing.
- macOS *does* expose the scanner. Check:

      dns-sd -B _uscan._tcp local.

  You see an entry on interface `-1` (local only). Resolving it shows
  `localhost.:<port>` and TXT keys starting with `usb_`:

      dns-sd -L "<name from above>" _uscan._tcp local.

  and `curl http://localhost:<port>/eSCL/ScannerCapabilities` returns XML.

If that is your situation, this tool may help. If Image Capture already lists
your scanner, you do not need it.

## What is going on (observed, not documented by Apple)

macOS's IPP-USB bridge serves the device's eSCL scanner on `localhost:<port>`
and registers a local-only `_uscan._tcp` record for it. Image Capture (`icdd`)
picks the record up but does not hand it to apps. A copy of the same record
with a **different UUID** is listed and works normally (session opens,
platen/feeder are reported). Re-adding the printer did not change this.

So the tool registers that copy and keeps it in sync.

## What it does

- Watches local-only `_uscan._tcp` / `_uscans._tcp` records whose host is
  `localhost.` and whose TXT has `usb_*` keys and a UUID (the records macOS's
  IPP-USB bridge creates). Any number of devices.
- Registers one local-only copy per record: same port and TXT, UUID replaced by
  a stable derived value (`uuid5(NAMESPACE_URL, "ippusb-scan-mirror:<uuid>")`),
  name suffixed ` (USB)`, marker TXT key `ippusb_mirror=1`.
- Follows port changes (replug, reboot) and withdraws the copy when the
  original disappears. Copies vanish when the process exits.

It does **not**: forward any traffic (scanning still goes through macOS's own
bridge), advertise anything on the network, need root, or keep any state.

## Requirements

macOS with `python3` (Xcode Command Line Tools or any Python 3.9+). Uses the
system `dns_sd` API from libSystem via `ctypes`.

## Try it

    python3 macos_ippusb_scanner_fix.py status   # read-only: list the records it sees
    python3 macos_ippusb_scanner_fix.py run      # foreground; Ctrl-C to stop

While `run` is active, open Image Capture or your scanning app and choose
"<printer name> (USB)".

## Run it at login (LaunchAgent)

Copy the script somewhere stable, then:

    sed -e "s#__PYTHON__#$(command -v python3)#" \
        -e "s#__SCRIPT__#$HOME/.local/libexec/macos_ippusb_scanner_fix.py#" \
        -e "s#__LOG__#$HOME/Library/Logs/macos-ippusb-scanner-fix.log#" \
        launchd/local.macos-ippusb-scanner-fix.plist > ~/Library/LaunchAgents/local.macos-ippusb-scanner-fix.plist
    launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.macos-ippusb-scanner-fix.plist

(Adjust `__SCRIPT__` to where you put the file.) To remove:

    launchctl bootout gui/$(id -u)/local.macos-ippusb-scanner-fix
    rm ~/Library/LaunchAgents/local.macos-ippusb-scanner-fix.plist

Uninstall it once Image Capture lists your scanner by itself; otherwise the
device would appear twice.

## Tested

| macOS | Device | Result |
|---|---|---|
| 27.2.1 (Apple silicon) | HP DeskJet 4200e (USB, via dock) | listed in Image Capture and NAPS2 (Apple driver); session opens |

That is the only combination verified so far. Reports for other printers and
macOS versions are welcome (open an issue with the `status` output and whether
Image Capture lists the copy).

## Tests

    python3 -m unittest discover -s tests

Offline only; no Bonjour traffic.

## License

MIT
