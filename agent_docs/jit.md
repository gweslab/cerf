# JIT - guest ISA → host block translator

The JIT translates guest code to native host code at the first
execution of each block, and caches the translation. CERF implements
the ARM (ARM-mode + Thumb), MIPS (MIPS IV, 64-bit) and SH (SH-3 and
SH3-DSP) guest ISAs. A board runs exactly one of them, chosen by
`BoardContext::GetCpuArch()`.

## Where the parts live

| Path | What is there |
|---|---|
| `libCerfEngine/include/cerfengine/engine.h`, `engine_setup.h`, `*_host.h` | the engine, the setup that the host fills, the host interfaces and hooks, and the host functions that the engine declares |
| `libCerfEngine/include/cerfengine/guest_engine.h` | the ISA-neutral engine interface `JitRunner` drives |
| `libCerfCore/src/execution/*engine_bridge*` | the CERF owner of the engine |
| `libCerfCore/include/cerfcore/execution/jit_runner.h`, `libCerfCore/src/execution/jit_runner.cpp` | the host thread that owns the dispatch loop |
| `libCerfEngine/src/jit_code_arena.{h,cpp}` | the executable-memory allocator |
| `libCerfEngine/include/cerfengine/isa_block_space.h`, `jit_block_index.h` | the translation index and jump cache |
| `libCerfEngine/src/x86_emit*.h` | host x86 encoding helpers, from Intel SDM Vol. 2 |
| `libCerfEngine/src/a64_emit*.h` | AArch64 encoding helpers for the host, from ARM DDI 0487 |
| `libCerfEngine/src/host_fp_env.h` | the host layer that runs a guest floating-point operation and reads its exception flags |
| `libCerfEngine/src/jit_block_emitter.{h,cpp}` | the loop that places, indexes and generates a block, for every engine |
| `libCerfEngine/src/guarded_block_entry.{h,cpp}` | the guarded entry into a block on hosts other than Windows x86, and the host-fault report, for every engine |
| `libCerfEngine/src/dram_host_regions.{h,cpp}` | the cached DRAM regions of the host, which give the index key of a block in RAM |
| `libCerfEngine/src/arm/`, `libCerfEngine/src/mips/`, `libCerfEngine/src/sh/` | the guest engines |
| `libCerfEngine/include/cerfengine/arm/arm_insn_kind.h`, `include/cerfengine/mips/mips_insn_kind.h`, `include/cerfengine/sh/sh_insn_kind.h` | the instruction kinds that the decoders produce |
| `libCerfEngine/src/cerfir/` | CerfIR, the guest-neutral block IR |
| `libCerfEngine/src/cerfir/cerfir_guest_model.h` | the guest data that a lowering reads |
| `libCerfEngine/src/cerfir/cerfir_host_lowering.h` | the file that selects the host lowering |
| `libCerfEngine/src/cerfir/x86/` | the x86-32 and x86-64 lowering of CerfIR |
| `libCerfEngine/src/cerfir/a64/` | the AArch64 lowering of CerfIR |
| `libCerfEngine/src/arm/cerfir/`, `libCerfEngine/src/mips/cerfir/`, `libCerfEngine/src/sh/cerfir/` | the ARM, MIPS and SH frontends of CerfIR |
| `libCerfCore/src/cpu/arm/`, `libCerfCore/src/cpu/mips/`, `libCerfCore/src/cpu/<core>/` | the page-walk, coprocessor, TLB and exception models that CERF gives the engine, for each ISA and for each core |

## The `GuestEngine` seam

`JitRunner` drives an abstract `GuestEngine` service and never names a
concrete engine. Each concrete engine registers as that base inside the
engine, and `Setup::isa` selects which one wins the slot.
CERF sets `Setup::isa` from the `CpuArch` of the board.

The seam is ISA-neutral throughout. Hibernation, reset, deep sleep and
guest-additions injection all reach the engine through it. The state
and power layers therefore carry no ISA knowledge.

## Boundary

libCerfEngine covers this, and nothing else:

- Translation, from decode to emit
- The dispatch loop
- The architectural CPU state and exception entry
- The TLB, its inline fast path, and the FCSE fold
- The cross-thread interrupt channel
- The halt and unwind wrapper around a run

The host supplies the rest. The engine declares, in namespace
`cerfengine::host`, each host function that its own code calls while guest
code runs. The program that links the engine defines them, so each call is
direct. A hook is a function pointer with its context. The host gives one
where it selects the function at run time, for example for each MIPS core.
Calls off the hot path go through the host interfaces.

The engine does not cover CE userspace or kernel behavior. Those are guest
code that runs in the cache. If `coredll.dll` does something wrong,
the fix is not in the JIT.

## Errors

`Engine::Start` returns a setup error to its caller. In a build with no
execution backend for its host, `Start` refuses. A consumer that names
engine classes links only on a host that has a lowering. Only a build
for such a host compiles the whole engine.

The x86 lowering has no Windows x64 calling convention. On a Win64 build it
refuses every call to a host function, so a block that makes such a call
does not lower there.

`Engine::Halt` stops a run on a guest condition that the engine does not
model. It unwinds to the wrapper around block execution or block
compilation in `Run()`, so it is valid only there. `Run()` then returns
`kHalted`, and `LastHalt()` holds the reason.

`Engine::Panic` reports a broken engine invariant to the host and does
not return. A service-locator error inside the engine goes the same way.

**A host failure that `RaiseHostFailure` raises leaves `Run()` as the same
exception.** On Windows x86 the exception passes through the JIT frames on
the SEH chain. The dispatch filter lets the MSVC C++ exception code pass.
On Linux, Android and macOS the exception crosses the JIT frames as a forced
unwind. The engine registers one unwind entry for its code arena, and that
entry carries the unwind.

On those hosts an exception that a host function throws in any other way
inside a block ends the process.

The engine reports a host fault inside a block after the dispatch filter
returns, never inside the filter. The report can then throw.

## How a block is translated

A block is a straight-line run of guest instructions. The engine
translates the first instruction and takes its physical address as the
block's identity. It then decodes forward until one of these ends the
span:

- the end of the page
- a write to the PC
- a context synchronization operation
- a decode reject
- a failed translate

The engine then allocates one arena slab and places the block record
at the slab head. It builds the CerfIR of the block, lowers it into
host code, then returns the unused tail to the arena.

A block that outgrows its slab evicts itself. It flushes the arena and
the block index, then compiles once more.

A block returns to the dispatcher at its end. The dispatcher resolves
the next block through the jump cache. The guest PC must be live in
CPU state before that exit, because the dispatcher reads the next PC
from there.

Each engine chains a direct branch whose target lies in the same page
as the block. A branch to the start of its own block jumps to that
entry and does not return. An exit to another page goes through the
jump cache in emitted code.

A block whose code continues on another page is never a chain target.
When the mapping of that page changes, the engine must not enter the
old translation again. The MIPS and SH dispatchers examine that page each
time they enter such a block. On ARM, a TLB invalidation of that page
removes the block from the jump cache. The compiler also examines the
page before it reuses the block. A chained jump does neither.

Each examination compares the current physical address of the other
page with the address that the block was translated from. It never
compares the key of the page in the index of blocks by memory. That key
does not identify the page on every engine.

An ARM block continues on another page only when its first instruction
is a wide Thumb instruction that crosses into a new 4 KB page. A core
with Thumb-2 has no 1 KB pages.

A chained block never reaches the dispatcher, so it observes nothing
that the dispatcher delivers. Emitted code polls two things in CPU
state before each chained jump: the chain-exit word, and the guest
cycle counter against the published deadline of the next timer event.
When the word is not zero, or the counter reaches the deadline, the
block returns to the dispatcher. Every signal that must stop a chained
block therefore owns a bit in that word. Every timer event is a cycle
count that the deadline carries - see
[agent_docs/timers_clocks.md](timers_clocks.md).

## The frontend contract

The decoder fills a decoded-instruction record and assigns an
instruction kind. Each kind maps to a CerfIR translator, which adds
the IR ops of that one instruction to the block.

No translation code is specific to both one guest and one host. A
frontend belongs to one guest and to no host. It reaches the host only
through `cerfir_host_lowering.h`. A lowering belongs to one host and to
no guest. The guest-specific part of a lowering is data from
`cerfir_guest_model.h`. The slow-path entries that this data names are
host-independent C++.

Frontend and guest-model code keep a host address at the width of a
pointer. Only a lowering puts a host address into host code.

An instruction with more than one memory access uses the generic memory
ops of the IR. No guest instruction gets a lowering of its own.

To add an instruction, add these items:

- An instruction kind
- A decoder mapping
- A CerfIR translator, and its entry in the translator table

The build fails when a kind has no translator. No build-script edit is
necessary, because the CMake build of the engine globs `src/*.cpp`.

A translator reaches per-instance state only through its block
context.

When a decoder returns success, the translator either implements the
instruction or halts on it. A decoder that returns failure means the
encoding is architecturally UNDEFINED or UNPREDICTABLE, and the caller
raises a guest Undefined-Instruction exception.

## Pinned-register dispatcher

Every translated block runs with the guest CPU-state pointer pinned in
one host register. ARM additionally pins the MMU-state pointer in a
second one. Each lowering names the two registers. Lowered code
addresses state fields off the pinned register and never recomputes the
base.

**The assignment is invariant across the whole lowering and every JIT
helper.** A change to it requires an edit at every emit site.

## Pinned guest slots

A guest model can name a run of 32-bit state slots as pinned. The
AArch64 lowering keeps those slots in host registers while guest code
runs.

**Memory and the pinned registers agree at every block boundary.** A
dispatcher must enter a block through the entry stub of the lowering,
because the stub loads the pinned registers.

**A call to a C++ function sees guest state in memory.** The function
can read and write any guest slot. The block continues with the values
that the function left. A memory tail gives its slow entry the same
view.

**A TLB miss helper sees guest state in memory, but the block keeps its
pinned registers.** A miss helper can read a pinned slot. It must not
write one.

**A helper that unwinds to the dispatcher in the middle of a block
leaves memory older than the pinned registers.** A guest that delivers
exceptions through such an unwind must not pin slots.

**The lowering tracks the state of each pinned register at compile time,
across labels and condition guards.** A write to a pinned slot inside a
branch that the lowering does not track breaks that state. A byte access
to a pinned slot has no pinned form. Both are compile faults.

## Invariants that span files

None of these is visible from any single file.

- **A halt inside a block leaves CPU state at the restart point of the
  halting instruction.** A saved image of it then resumes correctly. These
  rules make this true:
  - Every call from a block into host code finds the restart PC in CPU
    state. Each frontend gives `Builder::SetCallPc` the restart PC of each
    instruction. The restart PC is the address of the instruction. On SH,
    an instruction in a delay slot restarts at its branch. On MIPS, it
    restarts at the slot, because CPU state holds the pending branch.
  - The builder stores the restart PC once per instruction. For this
    reason, every builder path that writes a slot reports the write through
    `NoteSlotWrite`. The builder also counts the PC store of a memory access
    of the helper model, so that lowering path keeps the store.
  - A soft-TLB miss runs its helper with the restart PC in the PC slot.
    When the helper returns, the miss puts the old slot value back, because
    an ARM block transfer can hold its loaded PC in that slot. An ARM memory
    slow entry stores `guest_pc` before it translates an address or reaches
    a peripheral.
  - Before an instruction commits state, it runs every test that can halt.
    A part that it commits before a later call must give the same result
    when the instruction runs again.
  - The delay slot of SH RTE runs after RTE restored SR, so a halt there
    has no restart point in the block. `GuestEngine::SettleRestartPoint`
    puts SR back when the run ends.
- **A CERF service that resolves an ISA-specific engine service must
  gate `ShouldRegister` on `CpuArch` itself.** On a board of the other
  ISA the engine has no such service, and the lookup halts at boot.
  Nothing infers the gate, and neither the compiler nor the linker sees
  the omission.
- **A consumer links libCerfEngine as a whole archive.** The engine
  services register through static initializers. A plain static link
  drops their objects, and the first lookup of an engine service fails.
- **An engine service keeps its own copy of each host context that it
  passes while guest code runs.** A lookup through the engine or the
  bridge on each call adds loads.
- **A `cerfengine::host` function forwards to a private member of the
  CERF service that owns the body.** The member carries a forced-inline
  attribute, so the call reaches the body with no second call.
- **Every change to how a physical page maps to host memory invalidates
  the engine page map.** The map caches a host pointer for each page that
  host memory backs linearly. A new region needs no invalidation, because
  the map caches no negative result. A changed address decode needs it.
- **An instruction fetch goes through `PhysicalMap::Fetch`, and a data read
  goes through `PhysicalMap::Read`.** A device can route its data reads and
  still let the CPU execute from the memory behind them. An example is the
  boot block of a flash controller. A fetch through `Read` reaches the
  device and halts.
- **A guest read or fetch passes the cacheability of its own mapping to
  `PhysicalMap`, never a constant.** A device can route the reads
  of its physical range to itself, for example a flash chip outside
  read-array mode. A cached access still gets the array, because a real
  cache line holds it. If the read path passes `kCached`, a guest that
  polls the chip through a non-cacheable mapping sees the array. A
  constant `kCached` fits a read that no guest access makes. Examples are
  a host-side peek and a test of whether host memory backs a page. It
  also fits a guest access to memory that CERF owns, for example the
  guest-additions band.
- **A soft-TLB entry holds one 4 KB page and records the span of the guest
  mapping that holds the page.** An invalidation by MVA or by PA uses that
  span. The invalidation of one address of a section or a large page
  therefore drops every cached page of that mapping. An entry that records a smaller
  span than its mapping stays valid after such an invalidation.
- **The MMIO bus host increments its route generation after every change
  that can make a route stale.** The engine reuses the last route that it
  found while the generation stays the same. The host publishes the new
  routes before it increments the generation.
- **A block's physical identity comes from the fetch, never a
  re-walk.** An independent later walk diverges from the fetch during
  transitional MMU states. Two such states are a TLB-cached mapping
  the fresh walk cannot see, and a partially-built page table. The
  walk then mis-keys the block, or faults it spuriously.
- **On Windows x86, each dispatcher keeps its own `__try` frame around
  the block entry.** MSVC does not inline a function that contains
  `__try`, so a shared entry function adds a call to every dispatch.
- **On Windows x86, an engine whose helpers raise a guest unwind sets a
  jump target before it enters a block.** Without the target, the unwind
  falls back to a host exception. A host exception enters the kernel, and
  a guest that makes many system calls or TLB refills then runs below the
  speed bar.
- **Short jumps silently truncate.** `Jcc rel8` / `JMP rel8` carry a
  signed-byte displacement. When the emit between a jump and its
  target grows past that range, the back-patch truncates and the CPU
  jumps into garbage. The fixup helper fatals at emit time instead.
  The fix is the `rel32` form of that jump.
- **On x86-64, a host pointer is 64 bits wide, and a guest value is
  32 bits wide.** The lowering keeps every guest value in a 32-bit
  register. A test or a move of a host pointer must use the 64-bit
  operand size. A 32-bit test of a pointer fails for a pointer whose
  low 32 bits are zero.
- **On x86-64, blocks run with RSP aligned to 16 bytes.** Every call
  from emitted code to a host function must keep that alignment. Code
  that a block enters by `CALL` starts 8 bytes away from that alignment.
- **On AArch64, the upper 32 bits of a register that holds a guest
  value are unspecified.** A 64-bit read of such a register first
  extends the value, or reads a register that a 32-bit write just set.
  A 32-bit write clears the upper 32 bits.
- **On AArch64, a conditional branch has a short range.** `B.cond` and
  `CBZ` reach 1 MB, and `TBZ` reaches 32 KB. When the target is out of
  range, the label fixup raises an emit fault.
- **On macOS, every write to the arena runs inside a code-write
  scope.** The arena is a `MAP_JIT` region, and a code-write scope opens
  it for writes on one thread. While the scope is open, that thread can
  write the region and cannot execute it. The block records live in the
  arena too, so a change to a record is a write to the arena.
- **On every AArch64 host, every byte that a write to the arena changes
  must reach the instruction cache before the code runs.**
- **A guest floating-point operation whose exception flags matter runs
  inside the host floating-point layer.** A compiler can move ordinary
  arithmetic across the instructions that clear and read the host
  flags. A C runtime can also compute a square root outside the unit
  that sets those flags. The guest flags then depend on the host
  compiler. The layer clears the flags, runs the operation and reads the
  flags as one unit.
- **A flush never reclaims a permanent arena allocation.** The
  soft-TLB miss routines are permanent, because emitted blocks call
  them at a fixed address. If a flush reclaims those bytes, every such
  block jumps into unrelated code.
- **Emitted code reaches a coprocessor callback with `CALL`, so control
  RETURNS into the calling block.** A callback that frees the arena under
  that block returns into freed memory. An SCTLR write therefore pends its
  cache flush instead of performing it.
- **FCSE fold is identity on ASID kernels.** The cp13 fold separates
  per-process low VAs only on FCSE kernels (CE5 / ARMv5). CE6 / CE7
  leave the fold base at zero and distinguish address spaces by ASID
  instead. A VA-keyed structure that must stay process-private
  therefore has to incorporate the ASID, and must not rely on the fold.
- **An ARM jump-cache entry survives a full TLB invalidate only while the
  tables that mapped its fetch are unchanged.** The compiler reads that
  snapshot only when a walk in the same compile translated the fetch. A
  soft-TLB entry can be older than a change of the tables, so a fetch that
  such an entry served gets no snapshot. A
  DACR write runs the same check, because a hit in the jump cache skips the
  domain check of the fetch. The jump cache is keyed by the address after the
  FCSE fold, so an FCSE process ID write clears nothing. The cache has no ASID
  key, so a ContextIDR write clears it.
- **The interrupt line is a LEVEL, not an edge.** Peripheral threads
  publish the current level. The engine folds that level on the JIT
  thread at the top of each iteration. A publisher that sends less
  than the full current level leaves a stuck bit, and the guest
  re-enters its ISR forever. The line carries the level across
  threads. The chain-exit bit is a ONE-SHOT kick: an assertion sets
  it, and the dispatcher consumes it at the top of each pass. The
  dispatcher consumes the bit even when the interrupt stays masked,
  and then re-tests the line. A bit that stays set while the line is
  high returns every chained block to the dispatcher across the whole
  masked-pending span. One channel owns the line and that bit.
- **A reset re-enters at a PHYSICAL address.** The reset must
  therefore turn the MMU off and clear the FCSE fold base. Otherwise
  the fetch folds that address and walks it through the page tables of
  the process that ran before the reset. Deep-sleep resume overrides
  those reset values.
- **`SetResetPending` calls `OnRebootRequested` before it makes a
  reboot visible to the JIT thread.** A running JIT thread can deliver a
  visible reset at once. The host therefore completes its reboot
  notification before that delivery. A reset that resumes from deep
  sleep is not a reboot, and it does not call `OnRebootRequested`. A
  pending reset that a state restore brings back is not a request, and it
  calls nothing.

## I/O routing

An ARM translate returns null for two different reasons: a real fault,
or a resolved PA that lies in peripheral space. The MMU records the
peripheral PA, and a separate flag shows whether that record is live.
The flag alone separates the two cases. A peripheral can occupy
physical address zero.

**Every path that reaches the abort tail must leave that record in a
defined state.** The walker clears it on entry, and a path that never
runs the walker clears it itself. A translation-free path that does
not clear the record sends its abort into the interpreter.

A peripheral access happens exactly once. Emitted code either performs
it and completes the instruction, or it performs no access and leaves
the block. The interpreter then re-executes the full instruction.

The record that carries the peripheral address holds one address. An
access with more than one address therefore cannot complete inside the
block.

A peripheral access has a third outcome. The interrupt channel owns
one gate over the interrupt line, the CPSR interrupt mask, and the
sleep state. The dispatcher raises on that same gate, so one predicate
serves both. When the gate passes, no access happens, and the channel
sets the guest PC back to this instruction. Control then leaves the
block.

The guard takes two forms. The memory slow path carries it at the
peripheral branch of a translation, and clears the record itself. A
load-store helper carries it at its own peripheral branch, and clears
the record there. The helper form also applies only before the access moves any
bytes.

The dispatcher then re-reads the line. When the line is still high,
the dispatcher raises the interrupt, and the instruction runs after
the handler. A peripheral thread can clear the line first. The
instruction then runs again with no interrupt. The back-out does not
change the interrupt line.

This path runs only when two conditions are true together. The
translation resolved the access to peripheral space. The instruction
commits no state before this point. Every other access keeps delivery
at block boundaries.

---

# MIPS engine

`MipsJit` is structured in parallel to `ArmJit`: same arena, same block
index, same frontend contract. Each engine indexes each instruction set
in its own block space. The second set is Thumb on ARM and MIPS16 on
MIPS.

The parts that differ from ARM:

- **CP0 exception model.** Synchronous exceptions follow the model of
  QEMU `target/mips` `mips_cpu_do_interrupt`. The common entry sets
  EPC, the level bits and the cause code. It picks the refill vector
  when the level bit was clear, and the general vector otherwise. A
  guest exception raised inside a helper unwinds to the dispatch loop,
  and resumes at the already-set vector PC.
- **kseg fold.** In Kernel mode, `kseg0` and `kseg1` map directly,
  cached and uncached respectively. Mapped segments walk the software
  TLB. The EntryHi ASID distinguishes address spaces, and an ASID change
  flushes the VA jump cache.
- **Blocks are keyed by processor mode.** The dispatcher reads the mode
  from Status: Kernel, Supervisor or User. A block translates its fetches
  and its memory accesses with the address rules of that mode. In
  Supervisor and User mode, a CP0 instruction and CACHE first test
  Status.CU0. After every write to Status, control returns to the
  dispatcher before another block runs. As a result, the mode of a block
  stays valid while the block runs.
- **Wide operations go through helpers**, because the lowering keeps
  every guest value in a 32-bit register on both host widths. These are
  the doubleword loads and stores, the
  unaligned merges, the 128-bit products, doubleword division, and the
  variable doubleword shifts.
- **Loads and stores call the memory helpers.** The MIPS memory model
  has no inline TLB lookup.
- **A change to the TLB entries from outside the TLB model calls
  `MipsTlbModel::TlbReplaced`.** Without the call, a lookup can return an
  entry that no longer maps the page.
- **A write that can unmask an interrupt ends the block.** A write to
  CP0 Status or Cause, and RFE, return to the dispatcher, which then
  delivers a pending interrupt. A clock event that a memory helper
  dispatches can set a Cause bit, so that helper also requests a chain
  exit.
- **Unimplemented paths halt, never silent-UND.** A decoder reject
  halts the run with the opcode and the PC.
