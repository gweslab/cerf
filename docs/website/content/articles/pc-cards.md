# PC Cards and serial ports

Here is the list of fun PC Cards we support in the emulator. We enumerate here only the interesting ones.

## Serial Modem PC Card

A modem that answers the guest's `AT` commands, takes the call and speaks PPP. Dial-up networking
then reaches the internet over an emulated phone line.

The dial-up procedure is in [Getting the guest online](networking.md).

## Serial Port Forwarder

Connects the serial port of the guest to the host:

- **A host serial port.** Bytes, the baud rate and the control lines pass through.
- **TCP server.** The emulator **listens** on an address, and a program connects to it.
- **TCP client.** The emulator **connects** to the server. If the server is not up yet, CERF tries again until it is.
- **Pipe.** On **Windows**, this **is a named pipe**, `\\.\pipe\<name>`. On **Linux and macOS**, it is a **Unix socket**.
- **Pseudo-terminal.** CERF creates a terminal device, for example `/dev/pts/3`. The status bar icon shows the tooltip with path.

TCP address formats:

- `host:port`
- `[IPv6 address]:port`
- or only a port for `127.0.0.1`

!!! example "To try a TCP server link, connect to its address with `nc`, for example `nc 127.0.0.1 9991`, or open the address in PuTTY in Raw mode."

!!! warning "A link accepts one connection at a time. CERF refuses a second connection while the first one is open."

!!! note "A host serial port copies a real cable. Every other link carries only the bytes. The guest sees a carrier while a program is connected. Many guests start their sync program when the carrier comes up. If a program was already connected before the guest booted, connect it again."

!!! note "The port or the address stays in use while the link is inserted. A saved state keeps the link, and CERF opens it again when you load the state."

!!! example "With a virtual COM port pair, the guest can reach a desktop that runs ActiveSync. See [Connecting to ActiveSync](activesync.md) tutorial."

## HP VGA out PC Card (F1252A)

An external display card. Its monitor output arrives as a window on the host.

It works on many HP handhelds.

<div class="cerf-wall cerf-wall--pair" markdown>

![The HP VGA control panel on a Jornada 720](/assets/articles/pc-cards/hp-vga-control-panel.png)

![The external VGA output in its own host window](/assets/articles/pc-cards/hp-vga-output.png)

</div>
