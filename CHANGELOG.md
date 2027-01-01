# Changes

## Unreleased
- `setup-cloudflare.py` sets up the Cloudflare tunnel, the email login in front of it and the addresses in one go.

## 1.6.0
- A red strip shows when the phone is offline or the office server can't be reached. What was on screen stays, with the time it is from, and it reconnects by itself.
- A blue strip shows when the server has a newer FieldLink, with Update now and Later. It never reloads by itself.
- The Android app (1.2) says when a newer app is ready and hands it to Android's installer.

## 1.5.0
- Works from any network through a Cloudflare tunnel with Cloudflare Access: the whole app, the antennas' own web pages and both phone installs.
- Refuses visitors who come through Cloudflare without Access in front.
- The log and the login lockout use the visitor's own address, not the tunnel's.
- Cloudflare's login proof is never passed on to an antenna.
- Android app 1.1: shows the Cloudflare login inside the app.

## 1.4.0
- Android app: download it from the server's /install page. It already knows your server, with nothing to type.
- iPhone: one profile adds the icon and trusts the server's certificate.
- The install page shows a QR code on a PC.
- Backups download properly on phones, and a device's own web page opens from the iPhone home screen app.

## 1.3.0
- Easier to read and use: stronger contrast, larger text, bigger buttons, and status always in words as well as colour.
- Choose text size, light or dark, and high contrast under More.
- More time button while a change waits to be kept. The yellow bar stays on screen.
- Works with screen readers and keyboards. Live screens update without losing your place.
- A device's sections are all visible instead of scrolling sideways. Devices that are down come first in their site.
- Show button on password fields.

## 1.2.0
- New Troubleshoot tab for MikroTik and Ubiquiti: port and ethernet drops, PPP drops, uptime, power loss, damaged packets and an events list.
- Says in plain words what stands out and what to check.
- Ping from the device. On MikroTik also: restart a port, reconnect PPPoE, disconnect a PPP client, test a cable.
- The server records when it loses contact with each device.

## 1.1.0
- Connect to any MikroTik or Ubiquiti airMAX by typing its public or internal IP.
- A device can have both an internal and a public address.
- Passwords aren't sent unencrypted to public addresses unless you allow it.
- Runs on Python 3.10, so Ubuntu 22.04 works.

## 1.0.0
- First version.
