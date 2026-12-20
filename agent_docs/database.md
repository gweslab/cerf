# The board database - `libCerfCore/db/`

The board database holds the board and SoC facts that CERF components share.

The build compiles the database into one `db.json`. That file ships inside the
CERF installation. It belongs to that CERF version. A user never edits it.

## Files

The database is a tree of directories and small JSON files. The SAD compiler in
`libCerfCore/sad/` compiles it, and `libCerfCore/sad/README.md` describes the
format. Every consumer reads the compiled database, never the files of the tree.

Each table is a directory. Each row is a file named after its `id`, and the
compiler writes that name into the row. A row with `device_specs` is a directory
with the same name. Its `index.json` holds the fields of the row, and its
`device_specs/` directory holds one file for each item. The `rom_types` and
`storage_types` tables repeat an `id` on purpose, so their files have free names
and each row keeps its own `id`. `parts/` holds one directory for each generic
part.

The database guarantees no row order. A reader that takes the first row of a set
gets the row that `$index` puts first:

- `$index` in each generic part sets the display order of the parts.
- The default palette of each depth has `$index`, so it comes first for its depth.
- The generic `primary` ROM type has `$index`, so the primary ROM comes first among
  the file types of a board.

## What belongs in it

A board or SoC fact belongs here when any other component can use it.
One caller today is enough.

## The shape

A field belongs to the table whose id determines it. Every SoC of one family
shares the same core, so the core is a family field.

A row states what is true of the board, and what CERF supports on it.

A row field is the last level of data definition. A change adds a field to a
table only when no existing field, part, part parameter or board configuration
parameter can state the fact.

A set that grows when a board or a SoC arrives is a string id. A closed set
that a new board never extends is a C++ enum.

## Board families

Every board belongs to a family. A family is one platform, and the boards in
it share most of their hardware. A member differs in a small set of parts.
Examples are the panel, the keypad, a radio, the RAM or flash size, the
region, and the vendor that sells the board. A hardware revision is a member
of its own. A panel or size variant is also a member of its own.

**The family research is the most important step of a bring-up.** It decides which
boards CERF runs, and every later step builds on its rows. It is extensive work, and
it usually takes one or two sessions.

The primary sources of a family are the operating system ports of the platform. Read
the Linux, NetBSD, OpenBSD, handhelds.org and Android ports first. Then read Rockbox,
the vendor ROM packages and pages, and Wikipedia in every language.

A family and all its known members enter the database in one change. A family with
rows for only some of its known members is a defect of the database.

**The burden of proof is on leaving a model out, never on adding it.** A model that the
vendor sells as a variant, a successor or a predecessor of a member is a candidate. A
candidate is a member until a source puts it on another platform. The absence of a
source that puts it on this platform never keeps it out.

A source puts a model on the platform when it shows that the model runs the code of a
member. One example is a ROM or an upgrade that the vendor ships for the model and for
members together. Another is an OS port, a bootloader or a driver that serves the model
and a member with one machine definition. A third is a statement that the model is
built on a member. A source about one model decides only that model and the models
built on it. A group that one spec forms, such as CPU speed, decides nothing. A part
that no source documents never keeps a member out, and its row records the parts that
are known.

A field on the family applies to every member. A board sets the field only
where the board differs, and the value of the board wins. The `device_specs`
of a board add to the items of the family, `board_config` merges by parameter,
and the `notes` of a board add to the notes of the family. A part names its
boards and families itself.

The code of a family serves every member. It reads a fact that differs
between members, for example the SoC or the RAM size. The fact comes from a
field that the table already has, from a part, or from a board configuration
parameter. The row of the member sets the Auto value of that parameter. A
member with no ROM image is still a member, so the code never limits itself to
the members that have a ROM image.

A member can differ in a part that CERF does not model yet. The member then
runs the family code for that part.

For example, a regional member has another keyboard layout. Its keys sit on
the same matrix pins as the keys of the other members, so the family keyboard
works on it. Only some key labels or host key bindings are wrong for that
member. Another member has a part that the other members lack, such as a
built-in modem.
The family code runs on that member, and the member has no modem in CERF.

Running the family code on such a member is not a guessed implementation.
Code never takes a family service away from a member. These are all removals:

- A board id check in `ShouldRegister` that skips the member
- A halt on that member
- A per-member answer that turns off one feature of the service

A member lacks a part only when a source names the absence. Without such a
source, the member has the part, because its family siblings and the
platforms that its family came from have it. An input path that nobody has
found yet is an open investigation, never an absence.

Family code finds a control that the members share by what the control is,
for example the LED button. A virtual key or a pin of one member does not
find the control on a member whose wiring differs. The control then
disappears on that member with no error. Find the wiring of each member in its own ROM.
Start from the routine that a sibling member uses for that control.

The board sets `support_level`. **The support level answers two questions. Does a
ROM run on this board? Does CERF model every divergence of this board?**

CERF models a part when the row of that part says `"supported": true`.

A divergence is a part of this board that differs from a part that CERF models
for the same job on a sister board. Examples are the RAM size, a keyboard layout
and a panel.

A part that CERF models on no member of the family is not a divergence. Its row
says `"supported": false`, and the level does not change. Infrared and backup
cells are examples.

The values are:

- `bootable_full` ("Full hardware coverage") - a ROM runs on this board in
  CERF, and every divergence of the board has `"supported": true`.
- `bootable_partial` ("Only shared hardware support") - a ROM runs on this
  board, and a divergence of the board has `"supported": false`. For example,
  the board has 32 MB of RAM, CERF models only 16 MB, and the ROM runs in 16 MB.
- `unknown_partial` - a source proves that the board has a distinct ROM of its
  own, and nobody has a copy of that ROM. Its known differences can still work.
- `no_support` - the board is broken in CERF, or a known difference breaks the
  guest.

A member with no distinct ROM runs a known ROM of its family. Its level comes
from how that ROM runs on it.

A `rom_types` or `storage_types` row binds through `board_ids`,
`board_family_ids`, or both. A `storage_types` row with neither field binds every
board. A `rom_types` row with neither field binds every board whose
`rom_placing_mode` is `flat_container`. That row describes an input of
`RomParserService`, and a board on another boot path never reads one.

A storage file is optional by default. A `storage_types` row with
`"required": true` names a storage that the device needs to boot.

**A new `cerf.json` key takes the names of its neighbors.** Before you add a key, read
every key of its block on the schema page and in the database. A key that only one board
or family reads carries the prefix of the other keys of that board or family. Only a key
that several boards share has no prefix.

The `primary` row of `rom_types` holds the image of the whole device. The image of one
part of a machine that a change adds takes a `rom_types` or `storage_types` row that
names that part. A BIOS flash and a disk on a drive channel are such parts.

Settle the member list from platform evidence first, then name the family. An
argument for a name never decides which models are members.

The name of a family is the name of its platform. Use the public name of the
vendor for the platform. If no public name exists, use the name that the ROM
gives its platform. If the ROM gives no name, use the name of the design that
the other members came from.

## Generic parts

`device_generic_parts` is the table of generic parts. A generic part is one
kind of hardware, for example an LCD panel, an LCD controller, a GPU, a NAND
chip or a Wi-Fi radio. In the display order, generic parts that share an icon
sit next to each other.

The split follows real hardware, and it is as specific as the hardware is. The
test is the question of a user: "Is my part X a Y?" An LCD panel, an OLED panel
and an LCD controller are three generic parts. Wi-Fi, cellular and IrDA are
three generic parts with one icon. A PC Card socket and a CompactFlash slot are
two generic parts, also when CERF models both with the same socket code.

CPU suspend, guest additions and the RTC host sync are features of the emulator, not
hardware. The `device_specs` of a family or a board hold them.

For each feature, a family has one of three states, and a user reads each state as
a fact about the device. `"supported": true` says that the feature works.
`"supported": false` says that the device can have the feature and CERF does not
give it yet. A missing item says that the device cannot have the feature.

One example of a missing item is guest additions on a device that cannot run them.
Another is an RTC host sync on a device that has no RTC. Before
you write a state, find out whether the device can have the feature at all.

## Parts

`parts/` is the table of parts. A part is one identity: one chip, one panel,
one keyboard. A chip or a connector that serves several generic parts has one
row in each of them. Each row names the part and the function that it serves in
that generic part, for example `Qualcomm MSM8255 GPS`. Two rows of one board
never show the same name, because a person reads two equal names as two parts.

**A part is supported only when a person gets its function.** A part whose use
halts CERF or has no effect has `"supported": false`. A part that answers the
guest with values that nobody can change has no effect, also when its model
answers the guest.

**A `supported` value is the result of a test.** A user reads it as a fact about the
hardware. A change writes `true` or `false` for a part or a feature that CERF models
only after the test. The test uses the part the way the device uses it. A person uses a
function that a person reaches. The code of the guest uses a part that only the guest
reaches. Examples are the memory and the flash that the guest boots and runs from. A halt of the
board before the guest uses the part is a fact about the board, not a test of the part.
`false` records a test that failed, or a function that CERF does not model. A row that a
change creates before any run reaches its part holds `false` as an open test, until a run
reaches the part. A value is the result of the newest test, and a run that uses the part
replaces the value of an older run.

**Every hardware component of the real board whose kind a source names has a part
row**, also when CERF does not support it. A user reads a missing row as hardware
that the device does not have.

**A read-only ROM chip that holds the OS image is not a part.** The ROM file of the
device stands for it. A flash chip that holds the OS image is still a part.

**A part row is for hardware that a person asks about on its own.** A camera flash,
a vibration motor, a keyboard and a SIM slot each get a row, because a person
asks whether each one works. A key, a status LED, a button and a switch get no
row and no generic part. The part that they belong to covers them: the keyboard
row covers its keys.

**Identity decides what a part is, never the code.** Two chips from two vendors
are two parts, also when they behave the same and CERF runs the same code for
both. That code exists once. Each part carries the parameters that the code
reads, for example the row, column and bank bits of a RAM chip.

The model of a chip registers when the board has that part. Code that serves
several parts reads their parameters, never their ids.

### Names

A part with a known name has that name, for example `Epson S1D13505`. Its id
names the vendor and the model: `epson_s1d13505`. A difference that a person
can describe is a known name too, for example `French keyboard` or
`Monochrome STN`.

A part that nobody can describe has `"unknown_name": true`:

- When it is the only such part of its generic part in a family, it has no
  name. Its id is `<family>_<generic part>`. It shows as the name of its generic
  part.
- When a family has several different such parts of one generic part, and no
  shown parameter tells them apart, they take the names `A`, `B`, `C`. The id
  ends in the letter: `hp_600_lcd_panel_a`. They show as the generic part name
  and the letter: `LCD panel A`.
- When such a part is in several families, its id names the vendor, for example
  `hp_lcd_controller_1`.

**Copies of one part are one row.** One module with several LEDs or chips inside
it is one row too, for example a flash with two LEDs. Two different parts on one
board are two rows, each with its own name. Letters never name copies. They name
alternatives that different members of a family carry. A count of copies is a
part fact only where the generic part has a parameter for it, for example
`chip_count` of a RAM part.

### Parameters

A parameter is a fact of the part. Each generic part has its own parameters,
and a part never carries a parameter that its generic part does not have:

- `lcd_panel`, `oled_panel` - `width` and `height`, the panel size in pixels.
  `technology` - `monochrome_stn`, `color_dstn` or `color_tft`.
  `clamp_viewport` is true when the renderer of the panel cuts the guest frame
  to `width` and `height`.
- `ram` - `size_mb` is the size of all chips of the part together. A part has
  `chip_count`, the number of chips, only when a source gives the number. A part
  on the SA-1110 and a memory module also have `row_bits`, `column_bits` and
  `bank_bits`, the address bits of their chips. A part has `data_bits`, the width
  of its data bus, only when a source gives the width. A memory module has
  `sides`, the number of its sides that carry chips. Each side holds an equal part
  of `size_mb`. A memory module also has `chip_data_bits`, the data width of each of
  its chips.
- `dram_card` - `size_mb`.
- `nand` - `chip_count`, the number of dies that share one chip select as a
  cascade. A part has it when the controller of the chip addresses each die of
  the cascade.
- `graphics_memory` - `size_mb`, the size of the memory that the graphics chip
  addresses on its own bus.
- `gpu` - `on_die_frame_buffer_kb`, the size in KB of the frame buffer memory
  inside the graphics chip.
- `l2_cache` - `size_kb`, the size in KB of the data memory of the cache.
- `nor_flash` - `size_mb` is the size of all chips of the part together. A part has
  it only when a source gives the size.
- `battery` - `chemistry`.
- `keyboard` - `layout`, the identifier that Windows gives to the layout on the
  keys, for example `00000414`. A part has it when board code reads it.
- `mic` - `host_level_gain_db`, the sensitivity of the microphone. It is the
  total codec input gain, in dB, that brings the speech signal of the microphone
  to the level of a host microphone sample. The source of the value is the
  highest default input gain among the audio drivers of the board. A part has it
  when the codec of the board applies its input gain to host samples.
- `touch` - `adc_left`, `adc_right`, `adc_top` and `adc_bottom`, the raw ADC
  values at the first and the last column and row of the screen. When a ROM of
  the board stores a default touch calibration, the values come from that
  calibration and the calibration points of its touch driver. When no ROM stores
  one, the guest calibrates any range, and the values are a range that CERF
  chooses. A part has them when the model of the touch controller reads them.

The first part of a board with a width and a height gives the panel size of the
board.

### Connections

Each connection names `board_ids`, `board_family_ids`, or both. A board has the
part when a connection names its id or the id of its family.

**A part connects to the family only when every member has it, unchanged.**
Otherwise it connects to the boards that have it. A part that a board
configuration parameter offers has no connections: the parameter puts it on the
board.

When members differ in a part, each variant is a part of its own.

### Clear facts and open facts

A hardware fact is clear when a generic part, a parameter or a board
configuration parameter can state it. A clear fact goes into `parts/` or
`board_config`, never into text.

A component of the real board is a clear fact when a source names its kind, also
when CERF does not model it. A component whose kind no source names is an open
fact. An example is a flash memory with no known NOR or NAND type. It gets no part
row and no new generic part until a source names its kind.

When a change records a component of a known kind and no generic part describes
it, the change adds the generic part. That is a new `device_generic_parts` row
with its own id, its own name and a picture of that hardware. An `icon` names an
asset of `assets/icons_sources`, and a `symbol` names a Material Symbols glyph.
Open the picture before you name it.

The picture shows the hardware that the name of the generic part names. A
controller, a driver, a codec, a gauge or a GPU names the hardware that it
serves. For example, the LCD controller takes the panel picture, and the fuel
gauge takes the battery picture. An asset that shows that hardware comes first.
Without one, the row takes the glyph that the frontend draws for that hardware,
or else a Material Symbols glyph that shows that hardware. When no asset and no
glyph shows that hardware, the row takes the chip picture `board`. Examples are
a bridge, a companion chip and a sensor. Another state of an icon, for example
its inactive form, is a different icon.

A missing generic part is never a reason to leave the component out, or to put
it into the name of another part. For example, a graphics controller beside the
panel gets a part of its own.

`internal__spec_divergences` is a legacy field, and nothing new goes into it. The
database does not record a property that no part can carry, for example the
sealing of the case.

## Board configuration

A board configuration parameter lets the user of one device change a fact of
its board, for example the RAM or a memory card. Its default choice is Auto.
Auto takes the value that the family or board row gives. A real model stays a
member of its own. Its row sets the Auto value for that model. A part that the
user plugs in is never a member of its own.

A parameter is one of two kinds:

- A part picker has `"part_picker": true` and one `generic_part_id`. The user
  picks a part, for example the RAM or the LCD panel. The name of the parameter
  is its `name`, or the name of its generic part when it has no `name`. A picker
  has a `name` only when a board has several sockets for its generic part. The
  `name` is then the name of the socket, for example `DIMM socket 1`. Each entry
  of `enum_values` is a part,
  `{ "part_id": "..." }`, or a choice with no part, such as
  `{ "id": "none", "name": "None" }`. The picked part is a part of the board, and
  its `supported` says whether CERF supports it.
- A configuration sets something on the board that is not a part, for
  example the MIPS16EN pin. It never shows as a part. A configuration also
  carries a level that the board wires, for example a strap or a hardware
  revision. A configuration offers all of its `enum_values`, so its row gives only
  its `default`.

A part picker offers a part that a user can change on the real device while it is
off. The user solders it, plugs it in or connects it. The `values` list of the row
holds every part that a user can fit to the board. A value can break the guest, for example a
compatible panel that the ROM does not drive. A RAM part belongs in the list
when the board can take it. A size that the vendor never fitted also belongs in
the list when the guest supports it.

Hardware that a person plugs in while the device runs is never a part and never a
part picker. Examples are a PC card and an expansion pack. A machine socket takes it
at runtime. The socket is a part of the board, also when it sits on an accessory
that CERF keeps attached.

A stored value is a value that a released build can write to a user file. A change
that gives a stored value another effect, or no effect, gives the parameter a new id
with `_v2`, for example `ram_v2`. The old key in a user file then names no parameter,
and CERF ignores it. A new value, a new name or description, and any change to a
parameter that no released build carried keep the id.

A parameter with `"live": true` takes effect while the device runs. The core reads it only
through `BoardConfig::LiveEnum`. Every other parameter takes effect at the next start.

The values of one parameter can depend on another part of the board, for example
the panels that a graphics controller can drive. Such a dependency needs a
mechanism of its own in the database. The first board that needs it gets that
mechanism, never a flat `values` list or an exception for one board.

A part belongs to the whole family or to a subset of its members. When every
member has the slot or the pads for the part, the family row holds the
parameter. Otherwise the row of each member with the slot or the pads holds it.
A `values` list with only `none` never states that a member lacks the slot or
the pads.

A part that a user can change and that CERF does not model yet still gets its
part picker. Its `values` list holds the parts that CERF supports, for example
the one RAM part that the code maps. A member whose real part differs sets its
default to its real part, and that part has `"supported": false`.

## CPU configurations

A `cpu_configs` row with a `soc_id` is the CPU of that SoC. A row without a
`soc_id` is a shared base, not a preset. Only `inherits_cpu_config_id`
reaches it.

A row takes every value of the row that it inherits. Its own values replace
the inherited values. A SoC row and the rows that it inherits give a value to
every parameter of its architecture.

Only a fact that the silicon fixes goes into `cpu_configs`. A rate or a state
that the guest programs stays in code. The CPU clock is one example.

**A CPU parameter states what the core is, never what CERF does.** A value
that records what CERF models, supports, stubs or halts on is not a CPU
parameter. It goes in the engine or core code, next to the path that it
guards. Each value of a parameter comes from a manual page of that core. A
parameter takes the name of its register or field in that manual, for example
"SCTLR read-only bits".

## Guest-additions palettes - `guest_additions/palettes/`

A palette row is one palette of the guest-additions display. `bpp` is the
indexed depth of the palette. `values` holds `1 << bpp` `[red, green, blue]`
colors. The first palette for a depth is the default of that depth. A device
configuration stores a chosen palette as its colors, never as its `id`. The
manager names such a palette by its colors.

## Guest-additions color schemes - `guest_additions/color_schemes/`

A color scheme row is one set of Win32 system colors for the guest additions.
`values` holds `[red, green, blue]` colors in the order of the system color
indexes. A device configuration stores a chosen scheme as its colors, never as
its `id`.

## HUD presets - `huds/`

`huds/devices/` holds the on-screen HUDs of the frontend. `huds/elements/` holds
the named elements that the HUDs share.

A HUD binds through `board_ids`, `board_family_ids`, or both. A HUD that names
the board wins over a HUD that names its family.

A key is the name of a Windows virtual-key code, for example `VK_RETURN`. A
button has `keys` or an `action`. An action is the object path of a
`MachineButton`, a list of object ids from the root, for example
`["notification_led", "button"]`. A `sticker` is an `icon` or a short `label` in its own
cell, and it takes no press. An example is the icon that the device prints above a
key.

An action button shows only while its `MachineButton` is available, for example the
button of a headset while a headset is plugged in.

A button with `keyboard`, the object path of a keyboard that a person plugs in, sends its
`keys` to that keyboard. It shows only while that keyboard is plugged in and the guest can
use it.

A panel with `device`, the object path of a device that a person plugs in, holds the
controls of that device. It shows only while that device is plugged in. When the device is a
keyboard, the guest must also be able to use it. While the panel does not show, it takes no
space. In any other panel, an empty cell keeps its place.

The panel of a device takes no size from the screen, so it has no `width` or `height`. Its own grid of keys
sets its size, and each unit is as large as the smallest control of the board. The panel
can therefore be longer than the screen edge.

A `lamp` cell shows the lamp at its `object` path. The `shape` of a lamp is `circle`, a
round LED, or `disc`, a widened oval LED whose whole face lights. A lamp with no
`shape` is a `circle`. A button with a `lamp` is an LED button, and that lamp is its
whole face. A `display` cell shows the characters of the character display at its
`object` path. Lamp and display cells take no press.

An indicator is a lamp that lies over its panel and takes no cell, so it moves no key.
`x` and `y` place its center as fractions of the panel as the preset draws it. `size`
is its height as a fraction of the shorter side of the panel. `aspect` is its width
divided by its height, 1 when absent. In the touch layout, the indicator moves and turns
with its panel.

An LED-only HUD carries its indicator on an empty panel. It needs no layout of the device.

A face is an icon or a label, never both. A control takes the Material Symbols icon of
its meaning wherever one exists. The face is the same on every device, whatever its
keycap prints. Examples are Enter, Tab, Shift, Backspace and the keys of office
programs. When `external/material_symbols` lacks the symbol, you add it from upstream
Material Symbols.

A control keeps a label when the only symbol of its meaning is a trademark, for example
the Windows logo. It also keeps a label when the symbol reads as another meaning, for
example a lock for Num Lock. A symbol of another meaning never stands in for such a
label, for example a home icon for the Windows key. A control also keeps a label when
no Material Symbols symbol carries its meaning, for example Esc or Fn.

A `rocker` is a device rocker or dial: `up`, `down` and an optional `center` press,
with no left and right. It is one cell, so it keeps up above down when the touch layout
turns its column into a row. A device control that is not a d-pad is never a `dpad`.

A preset holds the layout of the device, never its geometry. It keeps the keys of the
device, their rows and their order. Every control is a full key that a finger can press,
and no cell is smaller than one unit. No control has an unusual position unless the user
asks for it. The arrow keys always line up as a group.

A preset starts from the original layout and changes it where the change makes the HUD
easier to use. It moves further from the hardware only when the user asks. A photo of the
device shows which keys exist and where they sit in the layout. The photo never sets the
size or the position of a cell.

A device control that sits elsewhere on the case, for example the power button, is a
full key of the preset. Its position on the case sets neither its place nor its size on
the HUD.

Panels on one side stack outward in list order.

A cell with a `grow` of n takes n units of its row or column. Cells at the same unit
position in two rows or columns with the same total `grow` line up.

The width and the height of a panel are fractions of the length of the screen
edge that the panel sits on. The screen of a HUD is the panel size of one of its
bound boards (see § Parameters). That board has the panel size that is the closest to the size
of the framebuffer.

## Where an id constant lives

Declare each id constant once, in its own header, next to the thing that it
names:

- `libCerfCore/src/boards/<family>/<family_id>_family_id.h` declares
  `namespace BoardFamilyId { inline constexpr std::string_view <Name> = "<id>"; }`
- `libCerfCore/src/boards/<family>/<board_id>_id.h` declares the same in
  `namespace BoardId`. This header exists only when one member's hardware
  differs from its family and the code for that difference must name the
  member.
- `libCerfCore/src/socs/<chip>/<soc_id>_id.h` declares the same in `namespace SocId`.
  A SoC whose only tree is its core strategy keeps the header under
  `libCerfCore/src/cpu/<core>/`.

The constant name is the PascalCase of the id:
`"nec_mobilepro_900_series"` becomes `NecMobilepro900Series`.

A gate includes only the id headers that it names:

    return emu_.Get<BoardContext>().GetSocId() == SocId::Sa1110;

Do not gather these constants into one shared header.

A template that varies per SoC takes the constant by reference:

    template <uint32_t kBase, const std::string_view& kSoc>
