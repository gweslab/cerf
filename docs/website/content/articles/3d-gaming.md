# 3D Gaming on Windows Mobile

Classic Windows Mobile games draw in 3D with OpenGL ES. 

They load a `libGLES*.dll`, a library usually made for one graphics chip. Some games we know actually were bundled with such a `.dll` implementation, for example a 2700G build and a GoForce build split is a normal thing you see when you download the game back at the time.

## On a device with an emulated 3D chip

CERF emulates the 3D chip of some devices. Today this is the Intel 2700G of the Dell Axim X50v and X51v. More devices can follow.

On such a device, use the build of the game for its chip. On the Axim, this is the 2700G build. The game then draws through the emulated chip. It works, but it runs slowly.

### Why it runs slowly

CERF emulates the whole device:

- the processor, its memory management, the chips
- the original operating system with its drivers

The game talks to the emulated 3D chip through the driver of the device, as on the real device. This costs time that the real device does not spend:

- The operating system switches between processes many thousands of times each second. After each switch, CERF builds the address translations of the processor again.
- Each read or write of a register of an emulated chip takes much more time than on the real chip.
- Many more emulation bottleneck factors

These games use the full processor of the device. Many of them do not reach 30 frames per second *even on the real device*. CERF cannot run them faster than the device does, and the emulation cost above comes on top.


!!! note "CERF vs other emulators"
    People often compare CERF with high-level Windows CE emulators and even modern hypervisors (such as VMware/VirtualBox). They do not share the same cost at all, especially the high level ones. The high level ones literally skip *everything* below the game runtime itself. No operating system, no slow paths, nothing. Take JIT, recompile whole game, implement everything outside the game perform work you want instead of reaching to the operating system and emulated chips and you receive hundrends of FPS on modern hardware. This is obviously the reason of every performance bottleneck we have in CERF.

In the scope of 3D games that use OpenGL ES we have an interesting workaround - you can use our implementation of libGLES library that talks to host directly over our virtual IO. 👇

## In-house GLES / On other devices

We bundle our own `libGLES*.dll` files with the emulator.

With [Guest Additions](guest-additions.md) on, a game that loads them
draws its 3D on your PC. This works on the Axim and hypothetically on many other devices.

!!! note "Whole Guest Additions renderer is a software renderer"
    These games were made for the graphics chips of handheld devices, and a PC processor is enough for them. For example Quake Mobile and Call of Duty 2 we've tested during implementation run at the speed of the real device this way. A graphics card cannot make a game run faster than the real device. For the guest itself it is an actual accelerated hardware rendering routine.

### Set up a game

1. Turn on Guest Additions for the device.
2. Copy the folder of the game into your shared folder.
3. Copy every `libGLES*.dll` from the `ce_apps\arm\` folder of CERF. Put them in the folder of the game, next to its
   EXE file. If the folder already holds a `libGLES*.dll` with the same name, replace it.
4. In the guest, open File Explorer.
5. Open the folder of the game in `\CERF Storage`, and start the game.

A game loads only the file it was built for.

### Hacking older device

Once you try to run games on a device that is not Axim (at least as of today) you might be met with a problam that a guest CPU is incapable of more advanced instructions and routines.

- We build libraries for WM 2003 SE and newer.
- Most of these games were built for the XScale processor of their time. The Dell Axim X50v has one.
- Quake Mobile also needs the Wireless MMX instructions of the XScale PXA270, which the Axim X50v has.
- A game in Thumb code, for example the GoForce version of Call of Duty 2, needs Windows Mobile 5.0 or later.

The Device Emulator boards can also run XScale games. In the configuration of the device, turn on these items under
CPU Configuration:

- CLZ
- BLX (register)
- ARMv5 unconditional instructions
- Interworking loads to PC
- PLD

!!! warning "This literally modifies the CPU, and exactly as the tab warns you - you may get the guest OS broken"
    These are just a few options which seem to be inert enough for the ROM and to get some games working. This is not a universal instruction obviously and if you want to run something that can't run on a target CPU you have to play with the hack toggles yourself. 

Tony Hawk's Pro Skater 2 runs this way on the Windows Mobile 2003 Second Edition emulator. Quake Mobile does not run
there, because the emulator has no Wireless MMX.

### Tips

- Use the screen size that the game was made for, usually 240x320 or 480x640 in portrait. Some games lay out a fixed area. Tony Hawk's Pro Skater 2 fills only a quarter of a 240x320 screen. Quake Mobile on the Axim X50v quits on a 640x480 landscape screen.
- Use 16 bits per pixel, the format of these games. 24 and 32 bits also work. At 8 bits, the game shows the nearest palette colors.
- Call of Duty 2 needs an owner name. Set it on the Today screen before you start the game.
- A saved state does not keep the files that a game holds open in `\CERF Storage`. Quake Mobile stops after a state load for this reason.
- CERF syncs the arrow keys on your PC keyboard with the current screen rotation, if a device has a dpad. Right click the keyboard widget to disable if you have any problems with this.
- Use stock keyboard and stylus. Some games treat Guest Additions mouse as active input messing with your experience. Some games have binding on stock soft buttons which are inaccessible on Guest Additions keyboard
- And vice versa - some games have binding which only Guest Additions keyboard might bring - this device lacks such IRL
