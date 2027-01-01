# FieldLink

Techs open FieldLink on their phones. It runs on a server in your office, and that server does the talking to your MikroTik and Ubiquiti (airMAX) devices. The phones never touch the antennas directly.

    phone, anywhere  -->  Cloudflare tunnel or VPN  -->  FieldLink server in the office  -->  antennas and routers

**Tested so far only against simulated devices.** Try it on a spare antenna on the bench before you use it on a tower. The checklist is in step 6.

## 1. Try the demo

Needs Python 3.10 or newer.

- Windows: double-click `try-demo-windows.bat`
- Linux: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python run.py --demo`

Open the address it prints and log in as `demo` / `demo-password`. The antennas are pretend. The browser warns about the certificate; continue past it.

## 2. Install it on the office server

The server must stay on, have a fixed IP address, and be able to reach the antennas' management addresses.

**Windows**
1. Install Python from python.org and choose *Install for all users*.
2. Put this folder at `C:\FieldLink`.
3. Run `start-windows.bat`. Open the address it shows and create the admin account with the setup code from that window.
4. Right-click `autostart-windows.ps1`, *Run with PowerShell*. It now starts with Windows, and the firewall is opened on private networks.

**Linux** (Debian 12, Ubuntu 22.04 or later)
1. `sudo bash install-linux.sh`
2. Create the admin account with the setup code it prints.

To update later, unzip the new version and run the same script. Users, devices and settings stay.

## 3. Let the phones in from outside

The antennas only ever talk to the office server. A phone anywhere in the world talks to the server, so it needs a safe way in. Use **one** of these two. Never forward FieldLink's ports from the internet: whoever gets in can change your whole network.

### Way A: Cloudflare Tunnel with Cloudflare Access

Good when you already have a domain on Cloudflare. No VPN app on the phones, and it works behind any internet connection. Two logins protect it: Cloudflare Access (only the email addresses you list), then FieldLink's own.

The examples use `fieldlink.example.co.za`. The extra names `fieldlink-1`, `-2` and `-3` are for the antennas' own web pages, one antenna each at a time. They must be spelled like that.

**The easy way:** `sudo python3 setup-cloudflare.py` on the FieldLink server does all of this. It needs a Cloudflare API token; the permissions are listed at the top of that file. It makes a tunnel of its own (service `fieldlink-tunnel`), so other tunnels on the server aren't touched. Run it again to change who may log in.

By hand:

1. **Access first**, so the address is never open. In Cloudflare Zero Trust, *Access > Applications > Add > Self-hosted*. Add all four hostnames to the one application. Add an *Allow* policy that lists each tech's email address. As login method use *One-time PIN*, because Google refuses to log in inside phone apps. A session of one week saves techs from logging in all day.
2. **Then the tunnel.** Add these to the tunnel that runs on the FieldLink server, each with *No TLS Verify* on (it stays inside the server):

   | Public hostname | Service |
   |---|---|
   | `fieldlink.example.co.za` | `https://127.0.0.1:8450` |
   | `fieldlink-1.example.co.za` | `https://127.0.0.1:8801` |
   | `fieldlink-2.example.co.za` | `https://127.0.0.1:8802` |
   | `fieldlink-3.example.co.za` | `https://127.0.0.1:8803` |

   If it offers *Enforce Access JSON Web Token validation*, switch that on too and pick the FieldLink application. The tunnel then refuses anyone who didn't pass Access.
3. In `settings.ini`, set `tunnel_webpages = 3` and restart FieldLink. Leave `extra_names` as it is.
4. Open `https://fieldlink.example.co.za/install` on each phone, also for techs who are mostly in the office. That address works everywhere.

FieldLink refuses visitors who come through Cloudflare without Access in front, and says so. That also rules out the quick `trycloudflare.com` links, which are open to anyone. When a tech leaves, remove their email from Access and switch off their FieldLink user.

### Way B: a VPN

If the office router is a MikroTik on RouterOS 7 with a public IP address, WireGuard is built in. Replace the capital letters:

    /interface wireguard add name=techs listen-port=13231
    /ip address add address=10.10.0.1/24 interface=techs
    /interface wireguard peers add interface=techs public-key="PHONE-PUBLIC-KEY" allowed-address=10.10.0.2/32 comment="Sam phone"
    /ip firewall filter add chain=forward action=drop in-interface=techs place-before=0
    /ip firewall filter add chain=forward action=accept in-interface=techs dst-address=SERVER-IP protocol=tcp dst-port=8450,8801-8810 place-before=0
    /ip firewall filter add chain=input action=accept protocol=udp dst-port=13231 place-before=0

In the WireGuard app on each phone: address `10.10.0.2/32` (a different one per phone), endpoint `OFFICE-PUBLIC-IP:13231`, allowed IPs `SERVER-IP/32`, and the router's public key from `/interface wireguard print`. If a phone is lost, remove its peer and switch off its user.

These rules let phones reach FieldLink and nothing else. If you already have a VPN, allow TCP 8450 and 8801-8810 to the server. No public IP? A VPN that doesn't need one, such as Tailscale or ZeroTier, works too.

### Put the app on the phones

Open the install page: `https://fieldlink.example.co.za/install` with the tunnel, or `https://SERVER-IP:8450/install` on the office network or VPN. On a PC that page shows a QR code to scan. The address you open is the one the app will use.

- **Android:** tap *Download the Android app*, open the file and tap *Install*. The server writes its own address and certificate into the file as it is downloaded, so there is nothing to type and no browser warning. You can also download it once on a PC and send `FieldLink.apk` to your techs, for example over WhatsApp.
- **iPhone, with the tunnel:** in Safari, tap Share, *Add to Home Screen*, *Add*.
- **iPhone, with the server's IP address:** in Safari, tap *Add to my iPhone*, then install the profile in Settings and switch on trust for it. Apple doesn't allow a one-tap install outside the App Store. The profile adds the icon and this server's certificate. The key that signed that certificate is thrown away when it is made, so it can't be used to vouch for any other site.

The app shows the server's own pages, so it updates along with the server. Download it again only if the server is reinstalled or gets a new address or certificate; it then installs over the old one.

## 4. Prepare the devices

**MikroTik.** FieldLink uses the API (port 8728) and SSH (console and backups). Allow only the server:

    /user add name=fieldlink group=full address=SERVER-IP password="A-LONG-PASSWORD"
    /ip service set api disabled=no address=SERVER-IP/32
    /ip service set ssh disabled=no

The plain API sends its password unencrypted between the server and the router. If that path isn't trusted, enable `api-ssl` on the router and tick *Encrypt the MikroTik API* on the device.

**Ubiquiti.** On the antenna's web page, *Services*, switch on SSH with password login. Covers airMAX M (airOS 6) and AC (airOS 8). UniFi, airFiber, LTU, EdgeRouter and UISP cloud management are not supported.

**On a public IP address.** Both kinds work, but the device's own firewall has to let your office in. Let in *only* your office's public address, never everyone.

MikroTik, reached over the encrypted API and SSH:

    /ip service set api-ssl disabled=no address=OFFICE-PUBLIC-IP/32
    /ip service set ssh disabled=no address=OFFICE-PUBLIC-IP/32
    /ip firewall filter add chain=input action=accept protocol=tcp dst-port=8729,22 src-address=OFFICE-PUBLIC-IP place-before=0

If the router is also managed on the inside, list both addresses: `address=SERVER-IP/32,OFFICE-PUBLIC-IP/32`. The same goes for the user's `address=`.

Ubiquiti, reached over SSH (and https for its web page): airOS can't limit SSH to one address by itself, so do it on the router in front of it. Old airOS versions open to the whole internet have been taken over by worms; update them.

Several antennas behind one public address need a port forward each, for example 2221 to the first one's port 22. Type `PUBLIC-IP:2221` to reach it.

FieldLink refuses to send a password unencrypted to a public address. You can override that per device under *Ports*, but don't unless you must. The encryption hides the password from anyone listening, but RouterOS without a certificate can't prove its identity, so a VPN to the router is still safer.

## 5. Add everything

**Just need to get into one antenna?** Any tech can tap *Connect to an address*, type its public or internal IP and its username and password, and gets the full app for it. FieldLink works out whether it is a MikroTik or a Ubiquiti. It disappears a day after it was last used unless someone taps *Save to the list*.

A device can have an internal and a public address. The internal one is used whenever it answers, and the public one otherwise.

For the rest, in *More*: save your device logins, then *Scan a range*, *Add a device*, or *Import a list*. Add a user for each tech, so the log shows who did what.

| Role | Can do |
|---|---|
| Viewer | See status and signal |
| Tech | Connect to any address, change settings, troubleshoot and restart ports, console, restart, backups, see device logins |
| Admin | All of that, plus devices, logins and users |

## 6. Auto-undo, and the bench test

Before a change, the device saves its current settings and starts its own countdown. If nobody taps **Keep changes** in time, it puts the old settings back and restarts. The countdown runs on the device, so it still works when the change has cut you off.

Know its limits:
- Going back **restarts the device**, so a forgotten Keep on a tower router drops everyone behind it for a minute or two.
- On a Ubiquiti antenna, a power cut during the countdown cancels it, and the new settings stay.
- On a MikroTik, going back also reverses anything else changed on that router during the countdown, from WinBox for instance.
- It doesn't cover changes made on the device's own web page.
- MikroTik needs RouterOS 6.43 or newer. From 7.17, `device-mode` can block the scheduler. FieldLink then refuses the change and says why.

Do this on one spare MikroTik and one spare Ubiquiti of each firmware you run:
1. Status shows the right model, version and signal.
2. Change the name and keep it. Still there after a restart?
3. Change it again and **don't** keep it. Does it go back by itself?
4. Change the IP address to a wrong one and wait. Does it come back on the old address?
5. *Open its web page* loads and you can log in.

Only then use it on live sites, starting with the easy ones to reach.

## 7. Troubleshooting a site

Open a device and tap **Troubleshoot**. At the top it says what stands out, in plain words, and what to check. Below that:

| Shows | Can do |
|---|---|
| Uptime, power loss, voltage and temperature, and when the office lost contact | |
| Every port: up or down, speed, drops, damaged packets, last time it went down | MikroTik: restart a port, test the cable on a port without a link |
| PPPoE and other PPP links, and which PPP clients keep dropping | MikroTik: reconnect, or disconnect one client so it logs in again |
| The device's own log, cut down to drops: ethernet, PPP, wireless, power | |
| | Ping the gateway, the internet or any address from the device |

Counts update every few seconds, so move a cable and watch for the yellow *+1*. When a device is down, the tab says for how long and whether its neighbours at the same site are down too.

Good to know:
- A device forgets its log when it restarts. FieldLink's own record of lost contact (checked every minute, kept 60 days) doesn't.
- Restarting a port or PPPoE turns it off for about 8 seconds. The router plans the switch back on first, so it returns even if that cuts you off.
- On Ubiquiti, switch on *System Log* under *Services*, or there will be few events to show. How much it reports differs by firmware.

## 8. Text size, colours and contrast

Under *More > Text size, colours and contrast*, each person can pick larger text, light or dark, and high contrast for bright sun. The choice stays on that phone. FieldLink also follows the phone's own text size and dark mode.

It is built to work with a screen reader and a keyboard: status is always given in words as well as colour, the Keep countdown is spoken at 60, 30 and 10 seconds, and *More time* restarts it. *Aim antenna* reads the signal aloud every few seconds with a screen reader on, and its tone rises as the signal improves.

### No connection, and updates

- **Red strip:** the phone is offline, or the office server can't be reached. The last readings stay on screen with the time they are from. It reconnects by itself.
- **Blue strip:** the server was updated. *Update now* reloads the app; *Later* hides it for an hour. It appears within about 20 seconds of running `deploy.sh`. Pushing to GitHub alone doesn't trigger it.
- The Android app shows the same strip when the server hands out a newer app.

## 9. Looking after it

- **Back up the `data` folder**, including `secret.key`. Without that file the saved passwords can't be read. With it, they can, so keep the copy somewhere safe.
- Device settings are backed up nightly (last 30 different versions). MikroTik backups are text exports: use them to look things up or import by hand. Ubiquiti ones can be restored in the app.
- Forgot the admin password: stop FieldLink, then `python run.py --reset-password NAME` from the `.venv`.
- Ports, countdown and other choices are in `settings.ini`.
- If the server's IP address changes, put the new one in `extra_names` and restart. Then install the phone app again from the new address.

| Problem | Look at |
|---|---|
| Phone can't open it | VPN on, if you use one? Can a PC in the office open `https://SERVER-IP:8450`? |
| "FieldLink is closed on this address" | Cloudflare Access isn't protecting that hostname. See step 3, way A |
| An antenna's web page shows a Cloudflare error | Its hostname (`fieldlink-1` and so on) is missing from the tunnel or from the Access application |
| "No answer on API port" | `/ip service print` on the router: is `api` on, and is the server's IP allowed? |
| "Identity key has changed" | Normal after a reset or swap: *Edit device > Ports and security > Accept a new identity key* |
| Web page doesn't open | Allow ports 8801-8810 through the VPN and the server's firewall |

## 10. Changing FieldLink

    git pull                                 get the latest
    python -m pytest tests                   check nothing broke (needs: pip install pytest)
    git add -A && git commit -m "What changed"
    git push
    bash deploy.sh servers@YOUR-SERVER       put it on the office server
    bash deploy.sh servers@YOUR-SERVER v1.0.0    go back to an older version

For a release, raise the number in `app/__init__.py`, add a line to `CHANGELOG.md`, and tag it: `git tag -a v1.2.0 -m "What's new"`, then `git push --tags`.

Keep the repository private, and never add the `data` folder: it holds the antenna passwords. `.gitignore` already leaves it out.

The Android app is in `android/`, already built as `app/fieldlink.apk`. It rarely needs rebuilding. When it does, `android/build.sh` explains how. It needs the signing key `fieldlink-android-signing-key.jks`, which is **not** in this repository. Keep that file safe and private: without it, phones must uninstall the app before they can take a new build, and anyone who has it can make an update your phones will accept.
