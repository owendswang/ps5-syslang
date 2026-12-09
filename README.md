# ps5-syslang

Small PS5 payload for switching the ShellUI system language.

## Build

It needs [ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk).
The modified `elfldr` source files are included in `third_party/elfldr`.

```bash
make
```

This builds one fixed-language payload for every known language code. To build a
smaller set, override `LANGUAGES` with `code:id` pairs:

```bash
make LANGUAGES="en-US:1 zh-Hans:11"
```

## Output

```text
build/syslang-ja.elf
build/syslang-en-US.elf
...
build/syslang-uk.elf
```

Intermediate hook build files are kept under `hook-build/`.

## Usage

Send the ELF for the target language code to `ps5-elfldr` (9021 port or `Payload Manager`). The loader finds `SceShellUI` and injects the embedded hook.

Examples:

```text
build/syslang-en-US.elf    English (United States)
build/syslang-zh-Hans.elf  Chinese (Simplified)
```

On JP region-locked consoles, the system language reverts to Japanese after a
reboot. Other regions should keep the changed language.

## Languages

Language IDs are fixed at build time. No runtime config file is read.

```text
 0 ja       Japanese
 1 en-US    English (United States)
 2 fr-FR    French (France)
 3 es-ES    Spanish (Spain)
 4 de       German
 5 it       Italian
 6 nl       Dutch
 7 pt-PT    Portuguese (Portugal)
 8 ru       Russian
 9 ko       Korean
10 zh-Hant  Traditional Chinese
11 zh-Hans  Simplified Chinese
12 fi       Finnish
13 sv       Swedish
14 da       Danish
15 no       Norwegian
16 pl       Polish
17 pt-BR    Portuguese (Brazil)
18 en-GB    English (United Kingdom)
19 tr       Turkish
20 es-419   Spanish (Latin America)
21 ar       Arabic
22 fr-CA    French (Canada)
23 cs       Czech
24 hu       Hungarian
25 el       Greek
26 ro       Romanian
27 th       Thai
28 vi       Vietnamese
29 in       Indonesian
30 uk       Ukrainian
```

## Others

Notifications are only shown for errors or when the target language is already active.

After the switch, ShellUI reloads into Settings. One second later the loader
injects a second hook that closes Settings (`ShellApp.ExitApp`), so the console
ends up on the home screen. Build options:

```bash
make SYSLANG_GO_HOME=0                 # stay on Settings, as before
make SYSLANG_GO_HOME_DELAY_MS=2000     # wait longer before closing Settings
make SYSLANG_GO_HOME_DEBUG=1           # show the home hook status as a notification
```

## Credits

- **[etaHEN](https://github.com/etaHEN/etaHEN):** Reference for the ShellUI hooking method.
- **[ps5-payload-dev/elfldr](https://github.com/ps5-payload-dev/elfldr):** by John Törnblom. Vendored ELF loader code, adapted for this project.
- **[ps5-payload-dev/sdk](https://github.com/ps5-payload-dev/sdk):** by John Törnblom and contributors. Payload SDK and runtime.
- **老拾:** For providing Y2JB backup with the JP region account and testing on FW 12.20.

## License

[GPL-3.0-or-later](LICENSE). See the [vendored-code notice](third_party/elfldr/NOTICE.md)
for upstream copyright and modification details.
