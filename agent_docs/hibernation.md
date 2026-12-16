# Hibernation - full machine-state save / restore

CERF can snapshot a running guest to a `.img` file and later resume it bit-for-bit
("hibernation" / "state saver"). This page is the **contract every peripheral
author must obey**, so a restore returns a live, correct machine instead of
a half-reset one. If you create or modify ANY peripheral, SoC block, board device,
codec, or worker thread, the § "Peripheral contract" rules below are mandatory.
A skipped rule does not produce a smaller feature. It produces a broken restore
(dead display, frozen scheduler, missed interrupts) that appears hours later on a
different device.

The host-side implementation is in `libCerfCore/src/state/`, and its public
headers are in `libCerfCore/include/cerfcore/state/`. The shutdown dialog is
`cerf-qt/qml/EmulatorShutdownDialog.qml`. The JIT pause lives in
`libCerfCore/include/cerfcore/execution/jit_runner.h`, `libCerfCore/src/execution/jit_runner.cpp`.

## What it is

Three outcomes from a saved `.img`:

- **Full restore** - resume the exact desktop (every register, all RAM, all
  peripheral state) as if the machine never stopped.
- **Warm boot** - deliver a reset of the power-on kind, load RAM from the image,
  and report the cause of a warm reset to the guest. A warm reset is a reset
  that the guest does not read as a power-on, for example the reset button. For
  an image of the same ROM, the warm boot also loads flash. The guest takes the
  boot path of its own warm reset, and keeps what that path keeps.
- **Cold boot** - ignore the image, boot from scratch.

**Why it exists:** real vintage HPC devices (Jornada 720, …) are battery-backed and
keep DRAM alive across suspend. Only a battery pull wipes it. The running OS
and its RAM-backed object store (the CE in-memory filesystem) therefore persist
across power cycles. CERF instead wipes all guest RAM on close. Every exit is
effectively a cold boot, and all guest state from since boot is lost. Hibernation
preserves the full running machine across an exit.

**Triggers:** the Actions-menu Save/Load state, and a Shutdown dialog on window
close (save-on-exit). At startup, the `--boot` mode selects what CERF does with the
state image in the device directory. `--state-path` names that image, and
`state.img` is the default.

## Crash state

When a halt stops a running guest, `CrashStateSaver` writes the machine to
`crash-state.img` in the device directory.

**The save runs on the JIT thread after its loop ends, never at the halt site.**
The halt site can be any thread, and the guest can still run there. At the end of
the JIT thread no guest code runs, so the save needs no pause. Every halt after
the JIT thread starts ends that thread, so every such halt reaches the save. A
halt during teardown does not reach it.

**CERF writes no crash state when the guest has not run.** The existing image then
stays. This holds in these cases:

- No guest instruction ran since the instance started. The machine is still the
  image that it started from, or a cold machine.
- The reset delivery of a warm boot from an image did not finish. The image holds
  the RAM that this delivery fills. A crash state at that point replaces the image
  with RAM that the delivery did not fill.

**The CPU state in the image is a restart point.** A full resume of it runs the
halting instruction or the halting reset delivery again. A peripheral or a thread
that changed its state before the halt keeps that change. A halt on another thread
stops the guest at a block boundary, so the state of the halting part is as the
halt left it.

**A halt inside a full restore keeps the machine from before the restore.** The
save waits for a restore on another thread to end, so a halt outside the restore
keeps the machine that the restore leaves.

## The `.img` format

The image starts with a magic and an identity header. Length-framed sections
follow. Each peripheral has its own frame inside the Periph section, with its
`MmioBase` as the frame id. Every field carries a tag with its name, kind and
size.

Hibernation compares the identity **before** it writes any part of the image into
the live machine.

## Compatibility

The image describes its own layout. The reader compares each field name, kind
and size, each frame id and each frame length with what this build expects. A
difference stops the full restore. A build that serializes a peripheral the same
way resumes an image from another build. A build that changes a layout cannot
resume an image that has the old layout.

**The stream takes scalars, enums and arrays of them only.** A struct written as
one blob can gain a field inside its padding, and its `sizeof` stays the same.
A size tag cannot see that change. Write a struct field by field, so an added
field adds a tag.

The field list of a struct is one visitor that save and restore share. A
`static_assert` on `StateVisitCoversAllBytes` makes the build fail when the
visitor does not name or skip every member exactly once. A struct with padding
carries its padding as a named member.

**Every field has a name, and the name is the identity of the field.** The same
name on the save side and the restore side is one field. A rename is a layout
change. When a field changes its meaning, its units or its set of values, give
it a new name.

**A load that cannot resume an image falls back to a warm boot.** Every load path
does this, also the load from the Actions menu. These cases start the warm boot:

- The image is for a different ROM.
- The image has a different peripheral set.
- A storage file changed after the save.
- CERF cannot write the rollback image.
- The reader refuses a section other than Ram and Flash.

**A full restore resumes only on the storage content that the image was saved
with.** The guest keeps its view of each storage in RAM, for example the free
blocks of a flash translation layer. That view over a storage that changed after
the save makes the guest write over data that it believes erased. A storage file
changes after the save when a later run, a host tool or the guest writes it.

CERF refuses the image in these cases:

- CERF cannot open the file, or its magic differs.
- Its guest-additions setting differs.
- The reader refuses the Ram section, or the Flash section of the same ROM.
- The image holds no readable frame of a memory controller that keeps RAM.

**For an image of another ROM, the warm boot loads RAM only.** The Flash section
holds the ROM that CERF saved with the image. The flash of this build keeps the
ROM that this build placed, and its replays match that ROM.

Every later build must keep the part of the format that the warm boot reads:

- The magic, and the frame and tag encoding.
- The header fields.
- The ids of the Ram, Flash and Periph sections.
- The peripheral count and the frame ids of the Periph section.
- Every field that the warm boot reads.

A change there refuses every image that users already saved with a released
build. A board that no released build supports has no such images.

**The warm boot reports a warm reset, never a power-on reset.** A guest treats
a power-on reset as a loss of RAM, and some guests clear RAM before the kernel
starts. Some other guests discard their RAM data after every reset and keep
their data in flash or on a disk. After the reset listeners, the
`ResetCauseLatch` of the SoC reports a warm reset. Only the reported cause is
warm. The units take a reset of the power-on kind, the same one on every load
path.

**A memory controller that keeps RAM keeps its configuration in the warm boot.**
On some SoCs, the reported warm reset means that no reset reached the chip. RAM
keeps its contents there only while the memory controller keeps the
configuration that refreshes it. The guest therefore does not program the
controller again. Such a controller registers its frame with
`Hibernation::RegisterRamKeeper`, and the warm boot applies that frame together
with RAM.

**The warm boot loads the image at the place of the wipe of a hard reset.** The
load comes after the reset listeners, and before the `GuestColdBoot` replays and
the release listeners. As a result, a boot stand-in in a release listener reads
the loaded RAM. Before CERF starts the guest, the first dispatch delivers this
reset.

Before the reset, the warm boot reads the region records of the image and
writes nothing. As a result, a refused memory layout leaves the running machine
as it was. Until the reset, a peripheral of the running machine can still write
guest memory, and the load replaces that write.

The replays write the bytes that this build registered as replays, for example
the ROM in RAM. A boot-time write with no replay keeps the copy from the image.
The guest-additions injection into an IMGFS in flash is such a write.

**A state operation holds the delivery of every reset that it does not request.**
While Hibernation saves or restores, the JIT does not deliver such a reset. It
delivers the reset after the state operation. A restore first delivers a reset
that is pending when the restore starts. The warm boot then lets only its own
reset through.

CERF refuses a save before the guest starts. At that time, the machine never
ran, and the reset of a warm boot can still be pending. Such a save replaces
the image with an empty machine. After the start, a save waits for the
first dispatch, and that dispatch delivers the warm boot.

The full restore is transactional. Before it applies an image, CERF writes the
live machine to `rollback.img` in the device directory. When the reader refuses
the image part way through, CERF restores the rollback image. The machine then
equals a save and restore of the live machine. Host coupling that every restore
resets stays reset, for example an open shared-folder handle
or an in-flight audio stream. A refused boot-time restore leaves the unmodified
cold-boot machine. A rollback that fails is a CERF bug, and CERF halts.

The magic moves only when the frame or tag encoding in `state_stream` changes.

**A `RestoreState` does not compare a value against a state that CERF never produces.**
Such a state reaches an image in two ways only. In the first, CERF corrupted the
state, and the defect to fix is the corruptor. In the second, a user edited the
file. A check against such a state is dead code.

An image can carry a value that CERF produced under another configuration, for
example a display depth that the user changed after the save. The reader refuses
it with `r.Reject`, never with `Fatal::Die`.

A buffer whose size this build fixes is read at that size, with no saved count.
The byte-block tag then refuses an image that saved another size.

A frame with no owner in this build refuses the image.

## Sections - what each captures

- **Storage** - the size and content hash of every storage file that the guest
  can write. Each entry has a key. The built-in storages are the
  `storage_types` rows of the database that bind the board. A built-in storage
  has its storage key from the device configuration, so a copy of the device
  directory compares its own files. A removable medium has its path as its key.
  A removable medium that replaces a whole file of guest data writes it through
  a `WholeStorageFile`. No file call can tell guest data from a host file.
- **Cpu** - the CPU state of the engine, field by field.
- **Mmu** - the persistent MMU state of the engine, with the cp15 registers or
  the TLB model that CERF keeps. The TLBs and SMC bitmaps are derived state.
  Restore flushes them and never serializes them.
- **Ram** - the volatile memory regions.
- **Flash** - the read-only memory regions. Flash writes since boot are machine
  state. A warm boot from an image of the same ROM applies this section too,
  because flash keeps its contents across every reset on real hardware. A
  region of the `kStorage` kind is not in the image. Its storage file holds its
  content, as a disk image holds the content of a disk. The peripheral of such a
  region writes each change to that file, and it saves only its own registers.
- **Periph** - every registered peripheral.
- **Presentation** - the guest-surface dimensions, so a custom resolution
  restores its window size.
- **Objects** - the state of the machine objects that drives guest-visible
  hardware. An example is the charge level / AC of the battery, which a board
  service feeds into GPIO/MCU lines. The saved state of each object uses its id
  path as its key, so a renamed object id is a layout change. Only a full restore
  applies it. On a warm boot the board service re-asserts it when it re-drives at
  startup.
- **Reset** - the reset cause and the registered boot-time guest-RAM write
  replays.

CERF **flushes** the JIT translation cache and never saves it. The `Run` of each
engine re-reads the live interrupt line on every iteration. The `PostRestore` of
the INTC re-drives that line from the restored state. An INTC without that
re-drive silently drops a restored-pending IRQ.

## The two-thread freeze model - read before touching any peripheral

A safe snapshot requires a quiescent guest. Two kinds of thread change
guest-visible state, and a pause of one does not pause the other:

1. **The JIT (guest CPU) thread.** `JitRunner::Pause()` parks it between translated
   blocks. Only a host thread can call `Pause()`. A call from the JIT thread
   deadlocks on itself.

2. **Peripheral worker threads.** A peripheral that owns a `std::thread` continues
   to change guest-visible state, whatever the JIT pause does. `EmulationFreeze`
   (`libCerfCore/include/cerfcore/state/emulation_freeze.h`) freezes them:
   - A worker holds `WorkerSection()` (a `shared_lock`) around the part of each
     iteration that reads or writes guest state.
   - Hibernation holds `SnapshotSection()` (a `unique_lock`) across the whole
     save or restore. The memory load of a warm boot runs on the JIT thread
     during the reset, and it holds `SnapshotSection()` itself.
   - **Lock-order invariant (a violation deadlocks):** take the freeze lock
     before any peripheral mutex. A worker never holds `WorkerSection` across a
     condition-variable wait, a sleep or a thread join. Acquire it, do the state
     touch, release it, then wait. A save or a restore never takes a lock that a
     host thread can hold while that thread waits for `WorkerSection`.

A peripheral whose state advances only on the JIT thread has no worker and needs
no `WorkerSection`. Every timer on the guest cycle clock is such a peripheral.

**A worker that runs work which the guest submitted finishes that work before a
snapshot and before a reset.** The worker registers a callback with
`EmulationFreeze::RegisterQuiesceListener`, and the callback returns when the
queued work is done. `SnapshotSection()` calls these callbacks before it takes
the lock, and a reset delivery calls them before the first reset listener. A
snapshot then never holds half-done work, and no reset listener races a write of
such work. The worker still holds `WorkerSection()` around each unit of that work
that writes guest state.

**A frontend thread that calls a lever is a host thread too.** A reset, a card
insert or a battery change from a menu writes guest state while a save can run. The core function that the frontend calls takes the worker
section, so a frontend never takes it. `EmulationFreeze` is not recursive. Code
that already holds the section calls the function that takes none, for example
`GuestCpuReset::SoftReset` in place of `WarmResetFromHost`.

## The peripheral contract - MANDATORY when you create or modify a peripheral

A `Peripheral` (or any object that holds mutable guest-visible state) gets a
maximum of three methods. **Every peripheral with mutable state MUST implement the
first two.**

### 1. `SaveState(StateWriter&)` / `RestoreState(StateReader&)`

Serialize **every mutable register, latch, counter and FIFO**, not only an
obvious `storage_[]` array. Examples:

- timer counters and DMA transfer registers
- the RTC base and the LCD framebuffer configuration
- the latched parameters of a blit engine
- FIFO contents and mode or command FSM latches

Save and Restore must be **exact mirrors** (same fields, same names, same
order). Length-prefix data whose size changes at run time, for example a FIFO.
Put a part that another build can lack, for example an optional card, in its own
`BeginFrame` / `EndFrame`. For `std::atomic<uintN>`, use
`.load(std::memory_order_acquire)` / `.store(v, std::memory_order_release)`.

`SaveState` writes no guest RAM, because the image holds RAM ahead of the
peripherals. Some peripherals write guest RAM late, at the next access after the
write falls due. Such a peripheral does those writes in a
`Hibernation::RegisterPreSaveListener` callback. Hibernation runs that callback
before it writes the image.

**A setting that the user changes while the machine is saved reaches the guest at
the next reset that is not a sleep resume.** A restore loads the value that the
image holds, and the guest keeps that value until it boots again. A part that
reads such a value only in `OnReady` keeps the copy of the image through every
later reset. A record of what the guest applied keeps the values that the guest
read, never a copy of the configuration taken later. A flag that only says
"applied" misses a change.

### 2. `PostRestore()`

It runs in a **second pass, after the `RestoreState` of every peripheral is
complete** (`Hibernation::RestorePeripherals`). It is therefore order-independent,
because all registers are already in place. Use it to re-assert **computed** state
that a single `RestoreState` cannot establish. The interrupt line
`source → INTC → JIT` is the most important case:

- An **INTC** re-notifies the JIT of its restored pending/mask state
  (`SetInterruptPending` / re-derive `HasPendingUnmasked`). A restored INTC that
  only reloads its registers never re-arms the JIT → missed or stale IRQ → hang.
- A **level-driving source** (GPIO edge/level lines, OST match level, an SA-1111
  cascade) re-drives its INTC source level.

Override `PostRestore` only when you own a computed line. **Fix the whole bug
class, not one instance.** If one INTC needs `PostRestore`, audit every INTC.

A service that is not a `Peripheral` can drive a peripheral input, for example a
board button on a GPIO pin. Such a service registers a
`Hibernation::RegisterPostRestoreListener` callback. Hibernation runs the callback
after the `PostRestore` of every peripheral.

**Post-restore listeners run before the Objects section restores the machine objects.** A
step that needs the restored state of a machine object runs at the end of the
`RestoreObjectState` of that object.

### 3. Worker-thread wrapping

If your peripheral starts a worker thread that touches guest state, wrap the
state touch in `emu_.Get<EmulationFreeze>().WorkerSection()`, per § The two-thread
freeze model.

## Patterns by peripheral shape

- **Unified peripheral** (`class Foo : public Peripheral` that holds its own regs)
  - SaveState/RestoreState directly on the class.
- **Split peripheral** (a stateless MMIO `Peripheral` that delegates to a
  state-owner registered `_AS` a base, for example the S3C2410 INTC) - the
  **state-owner** implements SaveState/RestoreState/PostRestore. The MMIO override
  delegates through `static_cast<Owner&>(emu_.Get<Base>())`. **Read BOTH `.h` and
  `.cpp`** before you call a peripheral a gap. Save/Restore is often inline in the
  header.
- **Codec / PMIC parts are Services, NOT Peripherals** → they are not in the
  `RegisteredPeripherals()` walk. Add virtual `SaveState/RestoreState` to the codec
  base (`Ac97Codec`, `Sa11xxMcpCodec`). Override it in the concrete and serialize
  its `reg_`. Then **forward from the SaveState/RestoreState of the owning
  peripheral** with `if (auto* c = emu_.TryGet<Base>()) c->SaveState(w);`
  (symmetric in Save+Restore).
- **Non-`Peripheral` stateful objects** (PCMCIA `PcmciaSlot` / `PcmciaCard`,
  sub-devices like a companion-ASIC `Ps2Mouse`) are not auto-enumerated → they need
  an explicit serialization walk + card-presence recreation
  (`PcmciaCardCatalog::TryCreate(id, binding)`).
- **Rebase timers** - a timer anchored to a baseline **never raw-serializes
  that baseline or a `std::chrono::time_point`.** It saves the live counter,
  re-anchors at the restored guest time, re-arms its events and re-drives its
  level from `PostRestore` - see
  [agent_docs/timers_clocks.md](timers_clocks.md) § Hibernation and deep sleep.
  A host-clock source re-anchors to `Clock::now()`.
- **In-flight host coupling** resets on restore, because no host sink, pen, or
  socket exists after a restore. Examples are an audio transfer in flight and a
  held pen. Clear this state in RestoreState or PostRestore.

## What NOT to serialize (host-side members)

Skip anything that is host machinery, not guest state. CERF reconstructs it and
never restores it: raw host pointers, `std::thread`, `HANDLE`, audio sinks,
`std::function`, pointers into the own buffer of the object,
`std::string`/`std::vector` TX-line accumulators. A **file-backed `DiskImage`**
(host `HANDLE`) is NOT serialized. It persists on host disk across the restart.
Only its in-flight transfer state (`AtaDrive`) is serialized.

## Verifying a peripheral's serialization

A peripheral that compiles is not a peripheral that serializes. For completeness,
read every `public Peripheral` (both `.h` and `.cpp`) and verify that it has
SaveState/RestoreState. Then do a **save → restore round-trip on the actual
device** and exercise it. A single clean round-trip on one OS does not prove
restore correct. Per-device runtime testing does.

## Common failure shapes

- A peripheral resets on restore (its registers reload but a `PostRestore`-computed
  line / cleared in-flight flag is missing) → dead display or frozen scheduler.
- A worker thread mutates state mid-snapshot (missing `WorkerSection`) → torn,
  inconsistent image.
- A rebase timer raw-saved its baseline → the clock jumps or stalls on restore.
- An INTC reloaded registers but never re-notified the JIT (missing `PostRestore`)
  → a pending IRQ is lost and the guest hangs.
