# Zune sync and XAP sideload Windows Phone tutorial 

This guide connects the emulated **Nokia Lumia 800** to the **Zune software** and the **Windows
Phone SDK 7.1** on your computer through USB/IP.

## 1. Host software

**1.** Install a USB/IP client.

=== "Windows"

    Install **usbip-win2** from [github.com/vadimgrn/usbip-win2](https://github.com/vadimgrn/usbip-win2)

=== "Linux"

    Install the `usbip` tools of your distribution (often in `linux-tools` or `usbip`), then load
    the client driver:

    ```
    sudo modprobe vhci-hcd
    ```

    Zune runs only on Windows. On Linux the phone shows up as an MTP device.

**2.** Install **Zune 4.8** (the last version we know)

**3.** If you want to deploy apps later - install the **Windows Phone SDK 7.1**. You care about **Application Deployment** utility.

## 2. Developer unlock

If you want to install apps you need to unlock the developer features of your Windows Phone.
You would do that normally on Microsoft Portal but it's long gone. 

What you need is this simple registry edit to be applied:

```
[HKEY_LOCAL_MACHINE\COMM\SECURITY\LVMOD]
"DeveloperUnlockState"=dword:00000001
```

The problem is that you can't edit registry. Either you patch your eMMC/ROM files, or you apply the hack CERF provides.
This requires a switch to the Guest Additions mode.

- Open the device's **Properties**, go to **Guest Additions**, and turn on **Enable Guest
Additions**.
- On the same page scroll down and find **Developer Unlock** switch and toggle it on. Save settings.
- Boot your device. It now should have the developer state.

## 3. Plug in the cable

**1.** On the status bar, open the **USB** widget and choose **Insert cable** &rarr; **Host computer
(USB/IP)**.

**2.** CERF asks for the address of the **USB/IP server**. Keep `127.0.0.1:3240` unless the host
client runs on another computer.

**3.** The phone sees a cable from a computer. It might need a few (or more) seconds to switch its USB port on.

## 4. Attach the phone on the host

**1.** List the devices that CERF offers. The phone is bus id `1-1`.

=== "Windows"

    ```
    usbip list -r 127.0.0.1
    usbip attach -r 127.0.0.1 -b 1-1
    ```

=== "Linux"

    ```
    usbip list -r 127.0.0.1
    sudo usbip attach -r 127.0.0.1 -b 1-1
    ```

**2.** Windows installs the phone driver. Start Zune if it does not start on its own.

**3.** The first time a computer connects, Zune asks you to unlock the phone. Unlock the phone screen
in CERF.

**4.** Done. Zune now shows the phone.

![Zune connected to Lumia 800](/assets/articles/wp-sync/zune_connected.png)

### Deploying an app

**1.** Keep Zune running.

**2.** Start **Application Deployment** from the Windows Phone SDK.

**3.** Choose **Windows Phone Device** as the target, pick the `.xap` file, and click **Deploy**.

![XAP deploy finished](/assets/articles/wp-sync/xap-deploy-done.png)

**4.** Wait patiently - it might take some time and it also might get the guest OS frozen.

**5.** Done!

![Freshly installed UC Browser](/assets/articles/wp-sync/uc-browser.png)
