# Guest Additions

Opt-in (`--guest-additions`, off by default). At ROM load CERF replaces the
stock display driver of the board with the universal `cerf_guest` driver. CERF
then starts a set of host-integration features on top of that driver:
host-framebuffer rendering, host-accelerated blitting, a mouse-pointer cursor,
keyboard injection, dynamic screen resolution, shared host-folder storage, and
a guest task manager. The subsystem spans host C++ under `libCerfCore/src/boot/` +
`libCerfCore/src/peripherals/cerf_virt/` and guest CE code under `ce_apps/cerf_guest/` +
`ce_apps/cerf_guest_stub/`.

**A feature is usable only after the guest reports that it serves the
feature.** Each guest pump writes the guest-ready register of its feature when
it can serve requests. Before that report, the core refuses requests for the
feature. The core does not keep a request that it refuses. A reset that is not a
deep-sleep resume clears every report. The reports are hibernation state.

## How cerf_guest is injected (the universal mechanism)

`cerf_guest` is larger than a typical victim ROM slot. It must survive boards
that wipe DRAM at boot. It must also pass Windows Mobile module
authentication. One mechanism satisfies all three on every ROM class and every
CE version. These pieces are common to all ROMs:

- CERF injects a **tiny stub** (`ce_apps/cerf_guest_stub/`) as the victim
  display-driver module. The injector repoints the module record of the victim
  at the stub. A tiny stub stays under the per-CE-version slot-size limits
  that the full body exceeds.
- A `cerf_virt` MMIO channel
  (`libCerfCore/src/peripherals/cerf_virt/cerf_virt_guest_body.cpp`) delivers the **full
  cerf_guest body** separately. The stub and body are staged per guest
  architecture under `ce_apps/<arch>/`. `GuestAdditionsBinaries::ArchDir`
  (`libCerfCore/src/boot/guest_additions_binaries.{h,cpp}`) selects them from
  `GetCpuArch()` plus the CPU subtype of the ROM. The stub reads the body bytes
  and **manual-maps the PE itself**. The verified loader of the kernel therefore never
  sees the unsigned body. This mechanism loads past WM5 / WM2003SE module
  authentication. It gives each process that loads the module its OWN body
  image (per-process by construction). It also lives in CERF-owned memory that
  a firmware RAM wipe cannot reach.

Only **the placement of the stub into the ROM** differs by ROM class:

- **XIP / MultiXIP** (`libCerfCore/src/boot/guest_additions_injector.cpp`) - the ROM
  carries a TOC of XIP modules. As a result, the injector overwrites the TOC
  entry of the victim module (its e32/o32/load offsets) to repoint it at the stub.
  The section bytes and e32/o32 records of the stub need one host span. The
  injector picks one of two hosts:
  - **Squat, the primary host.** This host is the largest section of the
    victim inside the ROM image.
    For an in-place load, the section must be page-aligned and writable.
    An in-place code section has no MEM_WRITE flag, and the CE6 loader refuses
    such a section when its dataptr is not page-aligned.
    The injector zeroes the span, because the `.bss` of the stub lies past its
    raw bytes, and an in-place load does not clear that `.bss`.
  - **Band, the fallback.** This host is a CERF-owned PA band in the
    `cerf_virt` window (`libCerfCore/src/boot/cerf_injection_region.{h,cpp}`). Its VA is
    a static-window VA that the OAT of the board leaves unmapped. The MMU of
    the guest engine maps that VA to the band. But MIPS kseg0 and SH P1 map
    the low 512 MB of physical space with no translation. When the band PA
    lies there, the band VA is its alias in that window. The engine then maps
    nothing.

  On CE6 and later the stub runs in place from its host, because a kernel-VA
  base makes the loader skip its section copy. On CE5 and earlier the loader
  copies the stub to a section-1 vbase. The injector flags those sections
  MEM_WRITE|SHARED. The loader then copies them with ordinary loads, so a band
  host works as a copy source. The loader also makes no per-process slot-base
  fold when the device.exe carrier loads the stub.

  A hard reset replays the whole host span. CERF also restores an in-place host
  on every reset, because the writable data of the stub lives in it.

  **On a device whose own update path installs the OS at launch, the injector
  replaces the display driver at the first reset after the install.** At
  launch its storage holds no OS for the injector to patch. The board
  registers its install service as `GuestOsInstall`. Without it, the
  injector halts at launch.

  **An injection into a storage image never writes that image.** Some ROMs run
  in place from storage that the guest writes, for example NOR flash. The
  injection then writes a read overlay of the storage array. Before a program
  or erase command of the guest changes an overlaid byte, CERF removes the
  overlay of that byte. The guest then changes the bytes that the file holds.
  The overlay stays across resets, because the array keeps its contents.
- **IMGFS** (WM6+, `libCerfCore/src/boot/imgfs_injector.cpp` + `ce_imgfs_patcher.{h,cpp}`)
  - IMGFS is a flash filesystem (an FTL over the NOR/NAND image), not an XIP
  TOC. There is therefore no slot to overwrite. The injector allocates fresh
  FTL flash pages and writes the logical-sector-map entry of each page, so
  imgfs.dll adopts it. It then repoints the IMGFS **dirent**
  module-index / section-index records of the victim at the new pages. CERF
  injects the SAME stub.
- **Direct-addressed IMGFS** (`libCerfCore/src/boot/imgfs_stub_injector.cpp`) - a
  volume with no FTL, where a volume offset is a storage offset. Its directory
  blocks lie across the whole volume. The walk follows their chain, as
  `imgfs.dll` does, and does not scan a part of the volume. The stub goes only
  into chunks (the allocation units of the volume) that the victim owns alone,
  because one sector or page can hold the chunks of several files.
  `imgfs.dll` takes the kind of a directory entry from the low byte of its
  magic, the first word of the entry. The other bits are attributes, and they
  differ between images.
- **IMGFS behind a flash translation layer** (`libCerfCore/src/boot/guest_imgfs_storage.{h,cpp}`) -
  the direct-addressed volume lies in the logical sectors of a translation
  layer of the guest. Examples are TrueFFS on a DiskOnChip and msflash on NOR.
  A new storage implements `GuestImgfsStorage`, never a swap service of its
  own. The map follows the translation layer as the driver of the guest does.
  For TrueFFS it follows the unit chains and the slot tags, and for msflash
  the region table and the sector records. The injection overlays the flash
  bytes that hold the newest copy of each sector.

Every path flags the writable sections of the stub SHARED. The stub also keeps
its per-process state pid-keyed. See § The cross-process writable-state
invariant for the reason.

The manual-map shape of the body is a load-bearing contract: a single import
DLL (coredll), HIGHLOW-only relocations, no TLS. A rebuild of `cerf_guest` that
gains a second import DLL, MOV32 relocations, or a TLS directory silently
breaks the mapper of the stub.

The body imports coredll **by name**, not by ordinal. High ordinals are
per-CE-version with no cross-version contract, and the names are the contract.
The stub resolves each name with `GetProcAddress` in the process that loads it.
The trap: a coredll function that some target coredll does not export **by
name** cannot be resolved. Such a function is exported by ordinal only, or it
is absent entirely. The by-name manual-map then fails, and the whole body never
loads. The coredll of Pocket PC 2000 exports `CeSetExtendedPdata` ordinal-only.
The CE2.0 coredll lacks the CRT and the 64-bit compiler helpers entirely.

**Both ends of the version range are a trap.** A CE8 coredll exports no mangled
C++ name. It also exports no `memcpy`, `memset`, `_purecall`, and no compiler
division helper. A CE7 coredll exports all of them. Every target coredll must
export the name of a coredll import. Verify the oldest target and the newest
target before you add one.

**A hand-maintained import list is not evidence of what a target exports.** The
list that builds an import library states what the build assumes. It never
states what the library of a given ROM exports by name. Two things settle the
question: the export table of that ROM's own binary, and a failure to resolve
at run time. A list generated from one CE version holds the facts of that
version. A later edit that gives the list the name of another version changes
nothing.

Define such a symbol **locally in cerf_guest**. How that definition binds
depends on how the compiler references the name.

A direct call binds to the local definition, and the build emits no import. The
name can stay in the shared def.

An indirect reference does not bind to the local definition. The ARM compiler
emits the `__imp_` form for its division helpers. The linker then pulls the
thunk for that name out of the generated import lib. That thunk collides with
the local definition. Filter the name out of the import lib of that one target.
`tools/build_ce_app.py` takes the per-target list through `coredll_def_local`.

**Never delete a name from `coredll_byname.def` to force a local definition.**
Many `ce_apps/*/build.py` scripts share this file. The build makes
`coredll.lib` from it, and puts that library before the SDK library. The CRT
library of the SDK supplies none of these names. A deleted name is therefore an
unresolved external in every other app that imports it.

Keep an architecture-only compiler helper behind its own architecture guard. The
file then compiles to an empty translation unit in every other target.

A local `memcpy` or `memset` replaces the tuned routine of coredll on **every**
board. Both are on the staging and write-back path of each blit. This path is
hot-path guest code under the JIT. Align the destination, then run a word loop.
When the source is not word-aligned, read aligned words and merge two of them
into each output word. A byte loop over the whole span multiplies the
instructions that the JIT translates for each row.

## Shared host storage (AFS FSD in device.exe)

CERF mounts a host folder into the guest as a filesystem, on every CE version.
The user toggles the mount live at runtime. The FSD registers directly on the
**AFS API-set primitive** of coredll (`RegisterAFSName` + `CreateAPISet` +
`RegisterAFS`), the way the in-ROM `fatfs.dll` does. It therefore needs no
`fsdmgr.dll` at runtime and works uniformly CE3→CE7.

The FSD MUST run in **device.exe** (the legitimate FSD host). An FSD hosted in
gwes is illegal and corrupts cross-process loads. `cerf_guest` reaches
device.exe through a **driver-in-driver carrier**: it registers a `CDD_*`
stream driver and calls `ActivateDevice` on it, so device.exe loads the same
module and runs the FSD from `CDD_Init`. Guest side:
`ce_apps/cerf_guest/cerf_fs_*.c` + `cerf_driver_in_driver.cpp`. Host transport:
the `ServerPB` peripheral
`libCerfCore/src/peripherals/cerf_virt/cerf_virt_folder_share*` + `folder_share_*`.
The guest and the host share the protocol header
`libCerfCore/include/cerfcore/peripherals/cerf_virt/cerf_virt_folder_share_regs.h`.

The shared folder takes the configuration of the device when the guest file
system reports that it runs. Before that report, the core applies no change of
that configuration.

## The cross-process writable-state invariant

More than one process loads the injected module: gwes (display), device.exe
(the FSD carrier), and any DirectDraw-HAL client that loads the display driver
(`HALInit`). The vbase of the module decides whether the kernel gives each
process its own writable copy. **A CE5/FCSE kernel folds a `WRITE & !SHARED`
section to a per-process slot copy only when the vbase is in a slot / section-1
region. A module at a high shared-region vbase keeps one physical `.data`
shared across every process that loads it.** For this reason a low-vbase IMGFS
victim (WM6.0) tolerated a full kernel-loaded body, and a high-vbase one
(WM6.5) corrupted the globals of gwes cross-process. This is also the reason
the per-process manual-mapped stub body exists.

Where the writable statics ARE shared, a per-process `VirtualAlloc` address
stored in such a static is meaningless in the other process. Two rules follow.
Both are mandatory wherever those statics are shared:

- **Per-process runtime state must be keyed by process id.** One process
  initializes a flat static. The next process reads the value of the first
  process and then skips its own setup. (The debug-log channel and the
  mapped-body + resolved-export table of the stub are both pid-keyed for this
  reason.)
- **Writable injected sections are flagged SHARED.** The CE loader gives a
  per-process copy only to `WRITE & !SHARED` sections. With no per-process
  DLL-RW reservation, that copy folds to the bare slot base and faults the
  second loader. The SHARED flag keeps the section as one shared copy, and
  pid-keyed runtime state then makes it correct. This is one mechanism that
  works on FCSE and ASID kernels alike, with no per-board reservation.

**Scope: the stub, not the body.** `CerfMapBody` calls `VirtualAlloc` for the
image in each loading process. Every process that loads the stub therefore gets
its own body image, and the writable statics of the body are private by
construction. This holds on FCSE boards and on ASID boards. The shared copy is
in the stub, because the injector flags the writable sections of the stub
`MEM_WRITE | MEM_SHARED` to skip the per-process fold. Pid-keying therefore
covers mutable per-process state in any translation unit the stub build
compiles, and nothing in the body.

`cerf_virt_base.cpp` is the exception, and it is not state. It holds the
window-base sentinel. `GuestAdditionsBinaries::StampWindowBase` halts unless
that value appears exactly once in the image, so it stays one shared constant.

Corollary: a placement/reservation mechanism that was correct for a
kernel-loaded module becomes vestigial once manual-map delivers the body.
After any change to how the inputs of a load-bearing helper are produced,
re-audit that helper for vestigiality. Never assume that it is still required.

## The version axis

On CE 5 and older, all processes use one shared page table, and the cp13 FCSE
PID relocates the low VAs of each process. The hazard of shared writable
statics in the previous section exists only on these FCSE kernels.

On CE 6 and CE 7, each process has its own page tables and an ASID. Each
process therefore has its own copy of the writable data of an injected module.

## Display driver + blit pipeline

`cerf_guest` is the universal CERF display driver. Its body is the
GPE/DDGPE/DDI scaffolding of CERF (`ce_apps/cerf_guest/include/cerf_gpe.h`,
`include/cerf_ddi.h`) plus the driver built on it. It links `coredll` only. A
per-version compatibility layer reshapes the driver-interface data at the OS
boundary. That layer is the
DDI/DDHAL translation (`cerf_ddi_*.cpp`, `cerf_ddhal*.cpp`) and the
per-generation ddraw headers
(`include/ddraw_ce5.h` / `ddraw_ce6.h` / `ddraw_wm.h`). The single CE6-shaped
driver therefore runs unmodified across CE2.0 → CE7 and Windows Mobile 5/6.
Each OS sees the shapes of its own generation. The driver always sees CE6
shapes.

It is the guest-side partner of the host `libCerfCore/src/peripherals/cerf_virt/` virtual
framebuffer and `gpe_cmd` accelerator channel. The driver routes blits over
that channel, and the host performs them natively (`cerf_ddgpe_blt.cpp`
`BltPrepare` routing, `main.cpp` channel ABI).

**Guest additions replaces the display driver. It does not switch off the
panel of the board.** The board display controller keeps its full emulation,
and the guest continues to drive it. The bootloader and the OAL therefore
program the panel and paint their splash into it. This occurs many seconds
before the guest-additions driver starts.

The region of the guest-additions framebuffer also holds the offscreen surfaces.
A write to an offscreen surface is not a write to the displayed frame. Without
this rule, a first offscreen paint ends the splash early.

**Windows Phone 7 has its own DirectDraw HAL structures.** It reports OS
version 7.10, which no Windows CE release reports. GWES keeps the `HALInit`
block on its stack. A driver that fills a CE6-sized block there overwrites the
stack cookie of GWES (the value that the compiler checks for a stack overrun).

**Windows Phone 7 presents through the flip exports of the display driver.**
`amdgslldd.dll` loads `ddi.dll` and calls `ScreenUpdateByFlipEx`,
`ClaimFreeBuffer` and the other flip functions by name. The stub must export
them as well. The compositor renders with the GPU into memory that it supplies
(`DDSD_LPSURFACE`). GWES also marks such a surface `DDSCAPS_VIDEOMEMORY`, and
the driver still wraps the client memory. The display shows such a surface as a
layer, a scanout source outside the framebuffer region. A copy of each frame
through the staging arena (the shared buffer that carries pixels to the host)
runs on the guest CPU and slows the whole boot.

**On Windows Phone 7, a surface in video memory has a GPU address.** The
compositor reads the buffer of a window with the GPU, at the address that display
escape 0x3D1001 returns. The emulated GPU cannot read the framebuffer region of
the guest additions. The driver therefore allocates video memory from the GPU
library of the guest (`gsl_memory_alloc`), with the flags of the stock driver.
That memory is physically contiguous only for a flip surface (a surface with
`DDSCAPS_FLIP`). Only such a surface can be a scanout source.

**The video plane of Windows Phone 7 shows under the layer of the compositor.**
A mixer stage is one step in the blend order of the display hardware. The stock
driver puts the video on the higher stage and weights it by the inverse of the
alpha of the compositor layer. The stage order alone therefore gives the wrong
visual order.

`ClaimFreeBuffer` returns at the first refresh boundary after the shown frame.
The stock flipper releases a buffer only at vsync (the start of each display
refresh). Without that limit, the
compositor renders as many frames as the host can run.

**The graphics memory of Windows Phone 7 limits the screen size.** The compositor
reserves its slabs (large fixed blocks for its window buffers) from the GPU pool
of the guest. The size of a slab grows with the screen size, and the pool has a
fixed size. The driver therefore keeps the slab demand at or below the demand at
the panel size of the board. Other GPU allocations then keep the share of the
pool that they have on the device.

**HW means HW.** The `cerf_guest` accelerator must handle every blit class
(copy, fill, format-convert, palette, masked text, transparency, ROP, …)
host-side through the virtual accelerator channel. The guest driver has no
software render path. A complex, format-converting, masked, or transparent case
is never a reason to add one. Such a route is forbidden and is a bailout. "Let it
stay software" is never the fix.

**Display color model.** Direct-color on CE3+/CE2.11 (≥16bpp). But **CE2.0
must be indexed**: its gwes creates only `PAL_INDEXED`. The other palette types
of its `EngCreatePalette` end in a return-0 stub. A ≥16bpp
framebuffer therefore leaves `hpalDefault` = 0 and faults gwes (Exception 002)
in display init. A CE2.0 board forces 8bpp through its `ga_color_depth`
board-database field. The framebuffer bpp selects the path, never the OS
version (CE2.11 is already ≥16bpp).

The indexed depths are 1, 2, 4 and 8 bpp. A row of the framebuffer holds
`(width × bpp + 7) / 8` bytes on the host and in the driver. A pixel narrower
than a byte is MSB-first: the leftmost pixel uses the high bits of the byte.

**Guest Additions** supports 4K resolution on any device at max of supported bpp.
(Windows CE 2.0 usually supports indexed palettes only, if a device has only CE2.0
(a condition is that it's a known fact a device never received CE >= 2.11 ROM) this means
CERF supports at max 4K 8bpp for this device. for others 32bpp)
We decrease size only when it's required by a device specifics.

The host owns the default palette. At startup and at every reset that is
not a resume, the host loads the palette of the depth into the `cerf_virt`
palette registers. The driver creates its default palette from those
registers. A palette change of the guest writes the same registers, and the
host expands index→RGB on scanout. The driver accepts a change to every entry.

A DirectDraw flip moves the scanout offset of the guest-additions display to
the target surface. GDI continues to draw into the GDI primary. As a result, a
GDI read does not show a flipped surface while that surface is on screen. The
display shows the GDI primary again after a mode change, after a turn, and
after the driver destroys the surface on screen.

The WM6 and CE6 cores call the HAL flip for every flip chain. As a result, the
driver moves the scanout offset only when the front buffer is the primary.
After a flip, the CE 5.0 core moves the surface memory (`fpVidMem`) between the
members of the chain. As a result, the CE 5.0 HAL finds the driver surface of
each surface object (lcl) through its `fpVidMem`.

The guest reads the refresh rate once, when its display driver loads. The host
latches the rate at the first read after each boot. A reset clears the latch.
A deep-sleep resume keeps the latch. A state image carries the latch.

On CE 5.x, the kernel puts a reservation of 2 MB or more in the shared area,
which every process can use. A reservation of 32 MiB or more takes whole 32 MiB
sections. One `VirtualCopy` cannot cross the edge of a section. A DirectDraw
lock window obeys these rules.

**The floor is CE 2.0. CE 1.0 GA is impossible, not unimplemented.** GA
replaces the *loadable* display driver of the guest, the DDI `DrvEnableDriver`
that the body implements. That DDI is present from CE 2.0. CE 1.0 gwes is the
whole graphics stack. It renders every pixel into the physical LCD aperture
itself (GDI is an in-gwes apiset). It exports no `DrvEnableDriver`. Its only
external display hook is an optional dirty-rectangle flush
(`DEVICEMAP\DISPLAY\DriverName` → `DirtyRectInit`/`DirtyRectUpdate`), not a
renderer. With no replaceable driver, the core of GA cannot attach. The CE 1.0
desktop reaches the host through the native LCD aperture of the board. Do not
attempt CE 1.0 GA.

## OpenGL ES (libGLES)

CERF ships its own `libGLES_CL.dll` and `libGLES_CM.dll` (`ce_apps/cerf_gles/`). They
implement EGL and OpenGL ES 1.1. A user copies one next to the game EXE, and the game
loads it in place of the driver of its device. The DLL sends GL commands through the
`cerf_virt` GL channel, and the host engine (`libCerfCore/src/peripherals/cerf_virt/gles/`)
renders them on the host CPU into GA video memory.

`libGLES_CL.dll` keeps the export ordinals of the vendor DLLs, because CL games import by
ordinal. The DLL opens the channel, allocates its surfaces and presents them through display
escapes of `cerf_guest` (`cerf_gles_escape.cpp`). On CE 5 and earlier, the escape gives every
process the same view in the shared area. On CE 6 and later, every process has its own address space, so the escape maps
a view into the calling process.

**A kick returns before the host draws.** The host reads the whole command stage during
the kick, because the guest fills the stage again at once. The per-pixel work of the kick
runs later on the GL queue (`CerfVirtGlesQueue`), while the guest builds the next frame.
When the queue is full, a kick blocks the JIT thread, never guest time.

**Every reader of GL output waits for the queue.** A step that reads pixels or texture
data, or frees an object that a queued frame uses, drains the queue first (it waits until
the queue is empty). Every gpe
command drains it too, except a blit whose source the queue still writes. That blit runs on
the queue after the frame, as the 2700G queues its present into its ring. As a result, the
GA blitter never runs on two threads.

The DLL frees a surface only after a Finish op, which drains the queue. `cerf_guest` releases the slot of an exited
process before it frees the surfaces of that process.

**The DLL decides which client arrays a draw reads.** The driver of the device never reads
an enabled array with a null pointer. It also skips the texture coordinates of a unit with
texturing off, and the normals while lighting is off. Some games leave such an array enabled. The DLL does not send
it, and the host then uses the current value of that attribute.

**A swap waits for the display refresh.** A new surface has swap interval 1, the EGL
default, and `eglSwapBuffers` waits in guest time for the next refresh. `CerfRefreshDue`
computes the refresh boundaries for this wait and for the WP7 flip.

**A frame starts with depth and stencil at the clear values.** EGL 1.4 leaves both undefined
after a swap. The 2700G starts each frame at the clear depth unless its driver keeps a depth
buffer in memory, which it does only in a few special cases. Some games for that chip never clear
depth, for example yeti. Depth from an earlier frame then hides the geometry of the next frame.

## Screen rotation and live resolution

An app turns the screen with `ChangeDisplaySettingsEx` and
`DM_DISPLAYORIENTATION`. gwes then sends `DRVESC_SETSCREENROTATION` (6301) to
the driver, with the angle in `cjIn`. gwes reads the new screen size from the
GDIINFO of a second `DrvEnablePDEV` call. gwes does not call
`DrvEnableSurface` again, so it keeps the primary `dhsurf` from driver load.
The primary surface therefore keeps its object and changes its size in place.

The framebuffer keeps the size and the orientation of the panel. The primary
becomes a rotated surface with the logical size, and GDIINFO reports that
size. The guest reports the angle to the host, and the presented frame
carries that angle in `FrameRenderer::DisplayQuarter`. A frontend adds it to
the view turns of the user.

`DRVESC_GETSCREENROTATION` returns the supported angles in the high byte and
the current angle in the low byte. Some gwes builds receive this value in a
WORD, so the driver writes four bytes only when `cjOut` is 4 or more.

The live resize turns the screen twice. CE 4 and CE 5 gwes change the screen
size only through the rotation path. CE 6 gwes also changes it through
`DM_PELSWIDTH`, but only to a mode that the driver listed at load. gwes calls
the driver only when the angle changes. The resize pump therefore turns the
screen to the angle 180° away, then back to the angle it had.

During those two turns the guest reports the angle it had. gwes returns
`DISP_CHANGE_FAILED` while another call is in progress. The driver turns the
screen for the pump only from the angle that the pump expects. An app that
turns the screen between the two turns therefore keeps its angle.

gwes always turns touch-panel points by the angle. gwes turns mouse points
only when the event carries flag `0x200000`. The host sends every point in the
orientation of the panel, so the guest-additions pointer sets that flag while
the screen is turned.

A DirectDraw primary reports the pitches and the origin that it had when the
app created it. Every lock of that primary uses them, also after a turn. The
WM6 and CE6 cores report the primary lost after a turn. The CE 5.0 core keeps
it. The `Restore` of the CE 5.0 core does nothing for a surface that the core
did not mark lost. As a result, a live resize waits while the CE 5.0 core holds
a primary.

A CE5-style surface description has no `lXPitch`, so the driver refuses a
CE5-style primary while the screen is turned.

At 1, 2 or 4 bpp, a pixel takes part of a byte, and the pixels of a row run
from the high bits of each byte. A turned screen at these depths stores the
pixels in another order, and no pitch can describe it. The driver therefore
refuses a primary at these depths while the screen is turned.

The WM6 and CE6 cores build every surface of a flip chain from the one surface
description that the driver fills. After each flip, these cores swap the driver
surfaces of the front buffer and the back buffer. Every surface of a primary
flip chain therefore has the stride, the size and the layout that the primary
had when the app created the chain.

A reset turns the display back to angle 0. It turns the host view by the same
amount. A deep-sleep resume keeps the angle.

## Guest thread topology

The guest side runs two permanent pump threads. `DrvEnablePDEV` starts both.

- **Input pump** (`ce_apps/cerf_guest/cerf_input_pump.cpp`) - one 10 ms thread
  with the CE priority boost. It carries the pointer and the keyboard. It is
  the only pump that can block on `CerfWaitGwesApiSet()`, because it shares its
  thread with nothing.
- **Service pump** (`ce_apps/cerf_guest/cerf_service_pump.cpp`) - one thread
  calls each housekeeping task in turn.

Each housekeeping task is a `CerfXxxTick()` function in its own module. The
header of that module declares it. Three rules hold for every task.

- **A task owns a kill switch.** The first line of the task is
  `if (s_xxx_dead) return;`. The task sets that flag when it completes its work
  or when its timeout expires. The task also sets that flag when the coredll of
  this ROM does not export a necessary function. `CerfResizeTick` is the
  example, because CE 3 and older have no `ChangeDisplaySettingsEx`. That task
  resolves the export one time, writes a log line, and never runs again.
- **A task does not block.** It uses `CerfGwesApiSetReady()`. It does not use
  `CerfWaitGwesApiSet()`. A task that must do long work gives that work to a
  one-shot thread and returns. `CerfTaskManagerTick` does this, because its
  window walk waits as much as 250 ms for each window title.
- **A task keeps its state in file statics, and its first tick does the lazy
  init.** That init stays out of a `CerfStart*` function, under the
  no-user-API-before-full-boot rule in § Task manager.

The folder-share mount watch (`cerf_fs_afs.cpp`) has its own thread, because it
runs in device.exe and the service pump runs in gwes.exe. `CerfTmTitleWorker`
and the SYNC 2 shell replacement also own threads. `CerfTmTitleWorker` waits on
an event. The shell replacement thread is one-shot.

## Keyboard injection

Host keystrokes reach the guest through the same mechanism as the mouse-pointer
pump, with `keybd_event` in place of `mouse_event`. Both are coredll exports
that trap into the same GWES API set (API-set 81). Both are present unchanged
on every CE version from CE 2.11 to CE 7. One guest binary therefore drives
keyboard input on every guest OS, with no per-version code and no
guest-installed driver.

Windows Phone 7 exports no `mouse_event`, so its guest reports only the
keyboard as ready. The pointer stays on the stock source of the board, the
touch panel.

- Host channel: `libCerfCore/src/peripherals/cerf_virt/cerf_virt_keyboard.{h,cpp}` +
  `libCerfCore/include/cerfcore/peripherals/cerf_virt/cerf_virt_keyboard_regs.h`.
  Keys are edges (down/up) that must arrive once and in order. As a result, the
  channel is a ring buffer. The host appends one entry per host-key transition
  and increments the write sequence after the entry store.
- Pointer channel: `libCerfCore/src/peripherals/cerf_virt/cerf_virt_pointer.{h,cpp}` +
  `libCerfCore/include/cerfcore/peripherals/cerf_virt/cerf_virt_pointer_regs.h`.
  It holds each button change until the guest reads the buttons. Between two
  button changes, it keeps only the last position. The guest pump attaches with
  one read before its loop starts. That read keeps only the newest state, so
  input from before the pump runs never reaches the guest.
- Guest pump: `ce_apps/cerf_guest/cerf_input_pump.cpp`. GWES routes each key
  from the ring to the focused window. GWES then runs the active keyboard layout to produce
  WM_KEYDOWN / WM_KEYUP + WM_CHAR.

The guest-additions keyboard registers as one source in the host
`KeyboardRouter` (`libCerfCore/include/cerfcore/host/keyboard_router.h`, `libCerfCore/src/host/keyboard_router.cpp`) with the highest source
priority. It becomes the active source only after it reports `SourceReady`.

**A guest-additions input source is ready only after the input pump attaches,
after the GWES API set is ready.** Until then the routers keep the stock
devices, and a person cannot pick a guest-additions source. Board firmware and
the boot phases before GWES read the stock devices directly. The Jornada 820
OEM cold-boot confirmation screen needs them.

The guest-additions mouse registers the same way: one source in the host
`PointerRouter` (`libCerfCore/include/cerfcore/host/pointer_router.h`, `libCerfCore/src/host/pointer_router.cpp`) at the highest source
priority, gated by the same readiness. The user can switch it for the stock
pointer or pointers of the board. That switch is necessary because some apps
(for example calibrators) read the stock touch/mouse stream directly.

## Task manager - host UI + cerf_virt channel + guest pump

The guest task manager (Guest Additions status-bar widget → non-modal host
window) lists, kills, and switches to guest processes. It also runs guest
executables. It has three pieces:

- The MMIO command/response channel
  `libCerfCore/include/cerfcore/peripherals/cerf_virt/cerf_virt_task_manager.h`, `libCerfCore/src/peripherals/cerf_virt/cerf_virt_task_manager.cpp` plus the
  `_regs.h` contract. The host publishes one command at a time through a gen
  bump. The guest answers with response regs plus a kick. LIST rows stream
  guest→host one record at a time through a register window.
- The host window (`cerf-qt/desktop/qt_task_manager_window.cpp`,
  `cerf-qt/qml/TaskManagerWindow.qml`). The Guest Additions bar widget of cerf-qt
  (`cerf-qt/guest_additions_bar_widgets.cpp`) opens it.
- The guest-side pump `ce_apps/cerf_guest/cerf_task_manager_pump.cpp`.

Channel-design rules that bind every future `cerf_virt` channel:

- **No user API in a guest pump before full boot.** Pump start is
  display-driver init, mid-boot. A user API there (LoadLibrary included)
  corrupts gwes boot. Resolve dependencies lazily on the first command.
  Commands arrive only after boot. The task manager pump reports ready when
  the GWES API set is ready. On a guest without `IsAPIReady`, it reports ready
  when the shell is up.
- **Bulk guest→host data crosses through the MMIO regs page, never as a guest
  table VA that the host reads.** FCSE kernels lazily zero L2 entries under
  TLB-resident pages. A host-side walk therefore fails for memory that the
  guest reads without a problem. `PeekVaToHost` is reliable only for small
  just-written buffers (the gpe descriptors).
- **The virtual image of `cerf_guest.dll` stays small. Allocate big buffers at
  first use. Never declare them as large statics.** The `cerf_virt` body
  channel delivers the body, and the stub manual-maps it (VirtualAlloc). A
  large static array therefore bloats the image past the `kGuestBodyMaxSize`
  cap of the channel (`cerf_virt_addr_map.h`).
- **Kernel-loaded guest code (CE6+ drivers) cannot use callback-marshaled
  APIs.** gwes rejects caller-supplied function pointers from kernel space
  (EnumWindows). Use handle-walk equivalents (GetWindow chain).
