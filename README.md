# Hive Board

A companion app for [the Hive](https://github.com/ihsan-sa/hive), open-source software that runs a team of AI agents on your own computer.

An iPad app for the whiteboards on your Hives (each Hive is one dash, reached at its https address). It opens on one
list of every whiteboard on every Hive you've added, newest first, with a **New whiteboard** button. Tap one and it opens full screen, drawn by the dash's
own whiteboard page, so everything the browser version does works the same.

What the app adds over Safari:

- **Apple Pencil squeeze and double-tap** do what your Pencil settings say (Settings, Apple Pencil): switch to the
  eraser and back, or open the colour palette (it opens next to the Pencil's tip on a squeeze). Squeeze and hold
  (half a second or more) to erase only while you hold: let go and you are back on the pen.
- Full screen, no address bar, no Safari gestures stealing strokes.
- Sign-in per Hive. Google won't sign in inside an app's web view, so the app opens a Safari sheet for the
  Cloudflare sign-in and gets a token for that Hive. The token lasts as long as the Hive's Cloudflare Access session
  (often a day; a longer session in Cloudflare means fewer sign-ins). When it runs out the app signs in again, which
  usually takes one tap on iOS's **Continue** alert while your Google session lasts. If it runs out while a board is
  open, the board closes to the sign-in and reopens after it. The dash writes strokes a few seconds after you lift the
  Pencil, so the last few seconds before a sign-out may need redrawing.
- The token is kept in this iPad's Keychain and in the app's own web view as a cookie, and is never sent anywhere
  but its Hive. **Sign out** under **Hives** clears both. Deleting the app clears the cookie, but iOS may keep
  Keychain items after an app is deleted, so sign out first if you are handing the iPad on.
- Any number of Hives (a dash behind Cloudflare Access, or one with no gate) under **Hives**.

### First launch

The app has no Hives built in. Add yours once, either way:

- Tap **Add a Hive** and type a name and the dash's address (for example `dash.example.com`).
- Or open a set-up link on the iPad, such as `hiveboard://add?H2=dash.example.com&H4=h4.example.com` (each pair is a
  name and an address, in list order). The app shows the Hives it found and adds them when you tap **Add them**.

## Install it

### Route 1: TestFlight (the main route)

Once the signing build is switched on, every push to `main` uploads a signed build to TestFlight, and the TestFlight app
on the iPad offers it within about 15 minutes. These steps are yours because they make an Apple key; each takes a few
minutes and is done once. (Building your own copy under another team? Change `ca.hivelab` in `project.yml` to a
prefix of yours and use that bundle id below.)

1. **Register the bundle id.** In [Certificates, Identifiers & Profiles](https://developer.apple.com/account/resources/identifiers/list),
   click **+**, choose **App IDs**, then **App**. Description `Hive Board`, Bundle ID **Explicit**:
   `ca.hivelab.hiveboard`. No capabilities are needed. Click **Register**.
2. **Make the app record.** In [App Store Connect](https://appstoreconnect.apple.com/apps), click **+**, **New App**:
   platform iOS, name `Hive Board` (any free name works; it is only shown in TestFlight), language English, bundle id
   `ca.hivelab.hiveboard`, SKU `hiveboard`, access **Full Access**.
3. **Make an API key.** App Store Connect, **Users and Access**, **Integrations**, **App Store Connect API**, **Team
   Keys**, click **+**. Name `hive-board-ci`, access **Admin**. Download the `.p8` file (Apple lets you download it only
   once) and note the **Key ID** and the **Issuer ID** shown above the list.

   Why Admin and not App Manager: uploading works with App Manager, but the build has to be signed on the runner first,
   and Xcode's cloud signing with an API key needs an Admin key. With an App Manager key it stops with a
   "Cloud signing permission error".[^1][^2]

   What this key lets the build do: on its first signed run Apple creates a **cloud-managed distribution certificate**
   and an **App Store provisioning profile** for Hive Board in your team, on this key. An Admin key is broad: whoever
   holds it could also manage your team's users and other apps, which is why it goes only into a GitHub environment that
   only `main` can use, and the job writes it to a private file for one step and deletes it after. Revoking the key on
   the same page stops all of this at once; the certificate stays in your account, where Apple manages it.
4. **Find your Team ID.** [Membership details](https://developer.apple.com/account#MembershipDetailsCard), the 10-character
   **Team ID**.
5. **Add four secrets to the `testflight` environment.** On GitHub, this repo, **Settings**, **Environments**, click
   `testflight` (the first build made it; if it isn't there, **New environment** with that name). Check that
   **Deployment branches and tags** shows **Selected branches and tags** with `main` only, so only `main` can use these
   secrets (set it so if not). Then under **Environment secrets**, **Add environment secret**, one at a time:

   | Name | Value |
   |---|---|
   | `ASC_KEY_ID` | the Key ID from step 3 |
   | `ASC_ISSUER_ID` | the Issuer ID from step 3 |
   | `ASC_KEY_P8` | the whole text of the `.p8` file, including the `-----BEGIN PRIVATE KEY-----` and `-----END PRIVATE KEY-----` lines |
   | `APPLE_TEAM_ID` | the Team ID from step 4 |

   Then delete the downloaded `.p8` from your laptop. GitHub never shows a secret again, even to you.
6. **Start a build.** **Actions**, **build**, **Run workflow** (or push anything to `main`). With the secrets present the
   `testflight` job signs the app with Apple's cloud-managed distribution certificate and uploads it; without them that
   job only notes that the secrets are missing, and the unsigned `.ipa` is made either way. Pull requests never reach
   the secrets.

   If Apple refuses to sign the unsigned archive, the job tries a second way by itself (a warning in the run says so):
   it archives with a development signature first, which also makes an **Apple Development** certificate and a
   development profile on the key. That way can stop with "no devices" if the team has none registered. If it does,
   register the iPad once: plug it into the laptop, open iTunes, click the iPad icon, then click **Serial Number** on
   the Summary page until it shows the UDID; right-click to copy it, and add it at
   [Devices](https://developer.apple.com/account/resources/devices/list) with **+**.
   Then run the workflow again. Each run that takes this second way can make one more Apple Development certificate,
   because every runner starts empty. If Apple says the certificate limit is reached, revoke the older "Apple
   Development" certificates at [Certificates](https://developer.apple.com/account/resources/certificates/list).
7. **Add yourself as an internal tester.** App Store Connect, **Apps**, **Hive Board**, **TestFlight**. Under
   **Internal Testing** click **+**, make a group called `Me`, and add yourself (your Apple account must be a user on the
   team, which the account holder is). Turn on **Automatic distribution** so every new build reaches the group by
   itself. The first build may show "Missing Compliance" for a moment; the app declares it uses no non-exempt
   encryption, so it clears by itself.
8. **On the iPad**, install [TestFlight](https://apps.apple.com/app/testflight/id899247664) from the App Store, sign in
   with the same Apple account, and tap **Install** next to Hive Board. TestFlight builds last 90 days, and each new push
   replaces the old one.

### Route 2: from Windows with a free Apple ID (fallback, re-sign every 7 days)

This needs no developer account but has to be redone every 7 days, because Apple's free signing expires.

1. On GitHub, **Actions**, the latest green **build** run, **Artifacts**, download `HiveBoard-unsigned-ipa` and unzip it
   to get `HiveBoard-unsigned.ipa`.
2. Install [Sideloadly](https://sideloadly.io/) on the laptop (it needs iTunes and iCloud from Apple's site, not the
   Microsoft Store versions). Plug in the iPad and tap **Trust** on it.
3. Drag the `.ipa` into Sideloadly, type your Apple ID, click **Start**. It signs the app with your free Apple ID and
   installs it.
4. On the iPad: **Settings, Privacy & Security, Developer Mode**, on (the iPad restarts). Then **Settings, General, VPN &
   Device Management**, tap your Apple ID, **Trust**.
5. After 7 days the app stops opening. Plug in and press **Start** in Sideloadly again (your boards are on the Hives,
   so nothing is lost).

[AltStore](https://altstore.io/) (with AltServer on Windows) does the same and can refresh over Wi-Fi while AltServer
runs on the laptop.

## How it works

- **The list** comes from each Hive's `GET /api/sheets` (a route in the dash: every whiteboard on the board, newest
  first). Each Hive is asked on its own, so a Hive that is down or signed out shows a note and the others still list.
- **A board** opens `https://<hive>/?wb=<sheet>#comms/<thread>` in a WKWebView, which is the dash's own full-screen
  whiteboard. A new one is thread `wb-YYYYMMDD-<6 hex>`, sheet `board`, opened with `&new=1`.
- **The Pencil.** `UIPencilInteraction` gets the double-tap and the squeeze (iPadOS 17.5 and an Apple Pencil Pro for
  squeeze), reads `preferredTapAction` / `preferredSqueezeAction`, and calls `window.wbPencil.tap(action)` or
  `window.wbPencil.squeeze(action, x, y)` in the page. The dash's `sheet.js` defines `window.wbPencil` only when it
  sees the app's message handler, so the browser version is unchanged. The page tells the app when a board opens and
  closes (`hiveBoard` messages), and the app goes back to the list when the board is closed.
- **Sign-in** is the same handoff `cloudflared access login` uses. The app makes a one-time key pair, opens
  `https://<hive>/cdn-cgi/access/cli?...` in an `ASWebAuthenticationSession` sheet, and waits at Cloudflare's transfer
  store for the token sealed to its key (NaCl box, opened in `NaCl.swift` and checked against tweetnacl in the tests).
  The token is used only if the team's signing key signed it, for that Hive's Access app, with time left
  (`Gate.check`). It goes into the web view as the `CF_Authorization` cookie for that host and is sent the same way when the list is fetched. Nothing else about you is stored.

## Build it yourself

You don't need a Mac: GitHub Actions builds it (`.github/workflows/build.yml`) on every push to `main`. On a Mac:

```sh
brew install xcodegen
xcodegen generate
open HiveBoard.xcodeproj
```

`tools/icon.py` draws the app icon and `tools/vectors.js` makes the crypto test vectors (`HiveBoardTests/Vectors.swift`).

[^1]: [Cloud signing permission error with App Manager API key — Apple Developer Forums](https://developer.apple.com/forums/thread/698117)
[^2]: [xcodebuild -allowProvisioningUpdates with API key fails — Apple Developer Forums](https://developer.apple.com/forums/thread/776036)
