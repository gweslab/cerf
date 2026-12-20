# cerfman - the device manager, configuration and installation

cerfman is the internal name of the CERF Device Manager. It is C++ and Qt Quick code in `cerf-qt/cerfman/`. It is part of the frontend
executable: `cerf.exe` on Windows, `cerf` on Linux, and the `CERF.app`
bundle on macOS. `tools/host_branch.py` holds the path of that executable on each host.

cerfman links libCerfCore and reads `db.json` only through the libCerfCore readers. No
second copy of that data exists in any other language.

## Process modes

The command line of the frontend selects one mode:

| Command line | Mode |
|---|---|
| (none), or only `--layout=` | The manager window opens. |
| `--wait-for-pid=`, `--install`, `--upgrade`, `--post-upgrade` | The install stage runs. See § Self-update and installation. |
| anything else, for example `--device=<name>` | The emulator runs. |

On Windows, Linux and macOS, the manager starts each device as a separate emulator
process: the same executable with `--device=<name>` and the options of that start. The
emulator opens manager windows directly, in its own process.

The Android app has no command-line modes. Its manager runs each device inside the
manager process, as one more `CerfEmulator` instance with the options of that start.

When a fatal halts a device on Android, the manager opens the crash window and continues
to run. A desktop emulator process opens the crash window itself in a production build,
then exits with the halt code. A dev build exits at once.

A device can fail to stop after the user closes it or after a fatal halts it. A desktop emulator
process then exits.
On Android the manager closes the window of that device and opens the crash window. The
threads of the device stay allocated until the app ends, because CERF cannot join a thread
that does not stop.

A fatal that halts the manager instance ends the manager and every device that runs in it.
The app then opens the crash window. The app ends when the user closes that window. When the
instance that shows the crash window halts too, the app ends at once.

The manager writes its log to `manager.log` in the install root. The install root is the
folder that holds the global `cerf.json`.

## The configuration files

| File | Content |
|---|---|
| `devices/<name>/cerf.json` | The truth about the device: `meta`, `board.id`, `rom.primary`. A bundle update replaces it. Nobody edits it by hand. |
| `devices/<name>/cerf-user.json` | Every user setting of the device and the repository link. It survives a bundle update. It wins over `cerf.json`. |
| `<install root>/cerf.default.json` | The standard value of every global key. Each build ships it, and an upgrade replaces it. Nobody edits it by hand. |
| `<install root>/cerf.json` | The global keys that the user changed. No build ships it, so an upgrade never changes it. |

`docs/website/content/articles/cerf-json.md` is the schema. It owns what each of these
files can contain.

**CERF does not migrate a `cerf.json` key and does not read two forms of one key.** A
change of meaning takes a new key. A file that still holds the old key then loads, and the
old value has no effect. The changelog lists that change in its `schema` section. CERF
keeps reading an old form only when the loss of the old value is heavy. A setting that a
user sets again with one click is not a heavy loss.

A global object merges key by key between the two files. An array in `cerf.json`
replaces the whole array.

A new global key gets its standard value in `bundled/cerf.default.json`, never as a
fallback in code. A write of a global key goes through `FrontendConfig::Assign`.

When `bundled/cerf.local.json` exists, a dev build writes its top-level keys into the
`cerf.json` of the build directory. A key in that file replaces the key of the same name.
The Android package has no build directory. Its dev build puts those keys into the
`cerf.default.json` that it packs, so a key in the installed `cerf.json` still wins.

The manager writes a device setting only when it differs from the `cerf.json` value. It
deletes the file when the file becomes empty. The screen size and the color depth have
no such baseline: "Auto" is their absence, and the manager writes any other value.

A write takes the keys its caller owns. It reads the file, replaces those keys and
writes the file back. A caller that owns four keys must not write the full set,
because that removes the keys of every other caller.

CERF does not read a broken `cerf-user.json`. It does not report the broken file. A
write overwrites a configuration file that it cannot read or parse.

The emulator writes `board.configurable_screen_width` and `_height` into
`cerf-user.json` when the user resizes the window. It also writes them when the user
accepts the panel size for the touch calibration of a guest-additions run. It writes
`hud` when the user hides or shows the HUD. No other emulator path writes the file
outside the property sheet.

## The property sheet

The property sheet is the only place that edits a device setting, apart from the
emulator writes above. It holds one model
of the device. A page loads its values from that model when the sheet shows it and
stores them back when the user leaves it. OK writes the model. Cancel writes nothing.
No control writes on change.

In the emulator process, the sheet opens on the page that the action names, with every
control that needs a restart of the emulator disabled. The sheet takes the Guest
Additions state from the running device. Some fields take effect only after a
guest reset. When the user changes one, OK asks which reset to run.

In the emulator process, a change on the RetroArch Shaders page shows on the running device at
once. That preview writes no file. Cancel shows the saved shaders again.

In the emulator process, OK writes each setting that the user changed in the sheet, and the
Guest Additions state of the running device.

After OK in the emulator process, the emulator reads `cerf.json` and then
`cerf-user.json` again. It never applies its command line again, because a
command-line value replaces the value that the sheet just wrote. A service that keeps
its own copy of a setting registers a listener for that read.

The manager puts on the command line of an emulator only the settings that no
configuration file holds.

## Bundles

A bundle is one ROM package on a remote repository. Each repository serves version 2
of `manifest.json` and `analytics.json`. The repositories are the
`bundle_repositories` key of the global `cerf.json`.

A bundle update replaces the device directory with the new bundle. It keeps
`cerf-user.json`, every installed add-on package and every storage file inside the
device directory.

`devices/manifest.json` records each installed bundle. A bundle is out of date when
the SHA-256 of its archive in that file differs from the SHA-256 in the remote
manifest. A broken `devices/manifest.json` counts as empty. The next write
overwrites it.

The manager makes sure that the size and the SHA-256 of each archive match the
manifest. During extraction it rejects each file in the archive whose path is outside
the target directory.

## Export, import and clone

A device archive is a zip of one device directory. Its files are at the root of the archive, and it always holds `cerf.json`. Import also accepts an archive whose files are in one top-level folder.

Export and Clone copy each file that a `rom` or `storage` value names, in `cerf.json` and in `cerf-user.json`. A value is a string or an array of strings, under any key. The default storage image of the board counts when no value names its key. The copy rewrites each value in the file that holds it.

These rules apply to each copy:

- Export does not change the value of a file that it leaves out. Clone points that value at the file of the original device, so the two devices share the file. A value that names no existing file does not change.
- When the user does not keep the personal configuration, `cerf-user.json` keeps only `meta`, `rom`, `storage` and `board.id`. The `launcher` block stays only when the user keeps the repository link.
- A clone that keeps the repository link gets a copy of the `devices/manifest.json` record of the original, with no packages in the copy.
- The saved state is `state.img`, `crash-state.img` and their screenshot. The copy keeps their names.

## Saved states

Run boots `state.img` with `--boot=resume` and `crash-state.img` with `--boot=warm`.
On the same build, a full resume of a crash state usually reaches the same halt again.
The Resume state entry of the Run menu resumes either image in full.

The saved-state screenshot belongs to `state.img` when that image exists.

## Running devices

A running emulator writes `devices/<name>/cerf-status.json` with its pid, window handle
and a heartbeat. A heartbeat older than 7 seconds counts as dead. The property sheet of
a running device opens with every control disabled.

The manager brings a running device to the front and does not start a second one. On
Windows it uses the window handle. On Linux it sends a datagram to the abstract Unix
socket `cerf-show/<pid>`. On macOS the socket is the file `cerf-show-<pid>` in
`$TMPDIR`. On Android the manager shows the window of the running device directly.

Before the Android manager starts a second device, it asks the user, because a host crash
or a lack of memory stops every device that runs.

## Self-update and installation

Each channel picks the build for the `host_branch` of the installation. `build.py`
stamps that key into `cerf.default.json`. `tools/host_branch.py` is the only table
of host branches.

- The stable channel takes the release asset whose name ends with
  `-Release-<platform>.zip`.
- The unstable channel reads the `host_branches` object of `latest.json`. Its root
  keys stay the `win32-x86` build, because older installations read only them.

The manager downloads the update into `<install root>/upgrade/` and starts the staged
frontend with `--wait-for-pid=<pid> --upgrade`. The install stage then does these steps:

1. It waits for that process to exit. It does not continue while a frontend of the
   installation runs.
2. It removes each file that the list of the earlier build names and the list of the new
   build does not name. It compares the names of the two lists without regard to letter
   case on every host. It removes nothing when one of the two lists is missing. It keeps
   and logs an entry that is not a relative path inside the install root. It never removes
   a folder that holds files, or a file behind a symbolic link. It never removes the
   global `cerf.json`, because the lists of earlier builds name that file. The removal
   comes before the copy, because a new build can ship a folder where the earlier build
   had a file.
3. It copies the staged build over the installation. On macOS it replaces each
   application bundle whole, with its symbolic links. A file or a folder whose name
   differs from a new name only in letter case is the same entry. The copy writes into
   that entry. The installation then holds one entry for that name on every host.
4. It migrates the global `cerf.json` (`MigrateGlobalConfig`). The migration adds to the
   file what an earlier build left in the install root. It never changes a key that the
   file already holds.
5. On Windows, it creates the shortcuts that the options name. On an upgrade, it also
   rewrites the shortcuts and the Programs and Features entry that point into this
   installation, so integration from an earlier build follows the new executable.
6. It starts the installed frontend with `--wait-for-pid=<pid> --post-upgrade`. That
   process deletes `upgrade/`.

**A migration of what an earlier build left in the installation goes in step 4.** Code
that runs at the start of every process never migrates.

Each CI build of a desktop host lists its own files in `installed_files.json` in its
release folder (`tools/release_file_list.py`). That list is the only record of what a
build placed.

On Android, the app places its bundled files into the install root at the first start
of each installed package. It records the files that it placed in
`installed_files.json`. Before it places the files, it removes
each file of the previous record that the new package does not ship. The rules of step 2
apply to that removal. Then it runs the migration of step 4.

## Installing and uninstalling

`installers/windows_installer.ps1` installs CERF on Windows. It asks the user for the
install root, `%APPDATA%\CERF` by default, and for the install choices.
It downloads the build into `<install root>\upgrade\`. Then it starts
`upgrade\cerf.exe --install` with the flags that the answers name. The script needs
PowerShell 3.0 and .NET Framework 4.5.

`installers/linux_macos_installer.sh` installs CERF on Linux and macOS in the same way.
Its install root is `~/CERF` by default. It reads its answers from
`/dev/tty`, so it also works when `curl` pipes it into `sh`.

Earlier builds named the product CE Runtime Foundation, and their installations stay
where they are. The code that names the former product exists for those installations.
The Programs and Features key keeps its former name. A key with a new name adds a second
entry for the same installation.

The self-update of a released build looks for the staged frontend at the relative path
of its own executable. Every later release must keep a file at that path. The macOS release
therefore carries `CE Runtime Foundation.app`, whose executable starts `CERF.app` with the
same arguments. An installation that already held a bundle of that name keeps it. A Dock
item or a link that points at that bundle then still starts CERF.

On Linux, the release carries every library that `cerf` and the shipped Qt files link.
Only the libraries that AppImage's exclude list names, and the ARM64 dynamic loader that the
list lacks, stay on the system. The script
installs only the tools that it uses itself, with `apt-get`, `pacman`, `dnf` or `zypper`. Before the script starts the staged
frontend, `ldd` must find every library and symbol version that `cerf` and the platform
plugin of the session need.

`uninstaller-win32/` builds `uninstall.exe`, a Win32 program with the static C runtime.
It sits in the install root, copies itself to `%TEMP%`, runs from the copy, and removes
the installation. It removes the Start menu folder, the desktop shortcut and the
Programs and Features entry only when they point into this installation. The user data
in the install root stays unless the user asks for it to go too.

`launcher-stub-win32/` builds the root `launcher.exe`. It forwards its whole command
line to `cerf.exe`, or to `uninstall.exe` when the command line holds `--uninstall`.
Installers and self-updates of 7.0 start `upgrade\launcher.exe`, so the stub stays
in the Windows release. The 7.0 installer starts it with `--install` and the user's
choices. The install stage then creates the shortcuts that those choices name.

An installer is as old as the day the user downloaded it. As a result, it stages a
release and hands control to the frontend in that release. Everything that shapes an
installation belongs to the install stage, so the newest build always decides it.

The installer scripts, and the copy of the uninstaller in `%TEMP%`, run outside an
installation. No installation data is beside them, so their code must not load
`db.json` or another file that an installation ships.

## Rules

- Never run the installer, the uninstaller or the install stage against the
  integration of a real installation. They write to the installation directory, the
  Start menu and the registry.
- A new setting goes in the property sheet or in Settings of the manager.
