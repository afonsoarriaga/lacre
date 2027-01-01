# Screens and wording

What Lacre shows and says, screen by screen, as of 1.0. Change the wording here first, then
in the code. Technical reasons are in [DECISIONS.md](DECISIONS.md).

1. [Principles and words](#1-principles-and-words) · 2. [First launch](#2-first-launch) ·
3. [Read](#3-read) · 4. [Compose](#4-compose) · 5. [PIN and touch](#5-pin-and-touch) ·
6. [My Key](#6-my-key) (6a [On a YubiKey](#6a-putting-your-key-on-a-yubikey), 6b
[On this Mac](#6b-a-key-on-this-mac)) · 7. [Contacts](#7-contacts) ·
8. [Menus and other apps](#8-menus-and-other-apps) · 9. [Other errors](#9-other-errors) ·
10. [Keyboard and accessibility](#10-keyboard-and-accessibility) · 11. [Look](#11-look)

## 1. Principles and words

**Principles**
1. Drop anything, get the right result: Lacre recognises it and does the one obvious thing.
2. Few words, no jargon outside Details.
3. Safe defaults, no knobs: no Settings window. What you write is always encrypted to you too.
4. Trust has two states: **Verified by you** ✅ or **Not verified yet** ⚠️.
5. Plain results and errors, each with what to do next, and a button when possible.
6. Setup takes under a minute, and your public key is found by itself.
7. Clear hardware moments: the PIN (attempts shown when fewer than 3 are left) and touch.
8. Mac-native: one window, sheets for everything that pops up, drag in and out, dark mode,
   VoiceOver.

**Words.** Use: Encrypt, Decrypt, Sign, Contacts, key, PIN, verified. "Key" alone means someone's
public key ("Ana's key", "your key"). Not in the main text: keyring, subkey, armor, MIME, trust,
web of trust, keyserver, session key, PGP. Two exceptions say what's precise: "Your OpenPGP keys
live on…" and **Update your OpenPGP certificate** (RFC 9580 §10.1: a transferable public key "is
also known as an OpenPGP certificate"). GnuPG is never named, and no command is ever shown.

**Say what really happens.** The device decrypts and signs with your private key, which your PIN
unlocks; the PIN itself signs nothing. Messages are encrypted for your key, not for the device. On
a Mac, "Touch ID or your Mac's password" unlocks the key.

**The device's name.** "YubiKey" in this document stands for the device that holds your keys,
named after its maker: **YubiKey**, **Ledger**, **Nitrokey**, or **security key** for other
OpenPGP cards. A Ledger is confirmed on its screen instead of touched.

**Conventions.** Buttons in Title Case, sentences in sentence case. ✅ always means "Verified by
you" and ⚠️ "Not verified yet"; VoiceOver reads the words. `{name}` is a contact's name from their
key (or the name you gave them, or their email).

**One window**, with a sidebar:

| Sidebar | Shortcut | What it is |
|---|---|---|
| **Read** | ⌘1 | Drop or paste a message: Lacre decrypts it and checks who signed it (§3). |
| **Compose** | ⌘2 | Write a message, with files if you like: Sign & Encrypt, Encrypt or Sign (§4). |
| **Contacts** | ⌘3 | The people you write to: the list on the left, the person on the right (§7). |
| **My Key** | ⌘4 | Your key and where it lives, with a status dot (§6). |

Drop or paste anywhere in the window and Lacre goes to the right section: a message or a
signature to Read, someone's key to Contacts, text or files to Compose (a file that's encrypted
goes to Read). Pasting into a text field pastes there.

At the bottom of the sidebar, **Apple Mail** On/Off (§8a). Above it, only when there's a newer
version: **Lacre {2.2} is available**, which opens lacre.cc in the browser. Not in the App Store
version: the App Store updates it.

## 2. First launch

One step at a time; each continues by itself when it's done.

| State | Title | Text | Buttons |
|---|---|---|---|
| Welcome | **Welcome to Lacre** (under a sealed envelope) | "Lacre makes your private key and locks it to this Mac. Touch ID or your Mac's password unlocks it each time you read or sign a message." · "Made a key with Lacre before? **Use Recovery Phrase…**" · "Have a YubiKey? Just plug it in and you're ready to go." | **Create My Key…** (§6b) |
| Mac without a Secure Enclave | **Plug in your YubiKey** | "Lacre keeps your private key on your YubiKey. Plug in one with OpenPGP keys, or an empty YubiKey 5 for Lacre to set up." | (continues when plugged in) |
| An empty YubiKey 5 | **Your YubiKey is empty** | "The YubiKey ending in {1234} has no keys yet. Lacre can make your key and put it on this YubiKey." · "Made a key with Lacre before? **Use Recovery Phrase…**" | **Create My Key…** (§6a) |
| Reading | **Reading your YubiKey…** | | |
| Finding your key | **Finding your key…** | "Looking it up from your YubiKey's details." | |
| Done | **You're ready, {first name}.** (with the seal) | Where your key is ("Your key for {email} is locked to this Mac. Have a YubiKey? You can move your key there later, under My Key."). For a key Lacre just made: "Publish your public key on keys.openpgp.org?" | **Not Now** · **Publish…** (the box from §6), or **Start**. Below, unless Lacre is already on in Mail: "Use Apple Mail? Lacre can encrypt, decrypt and sign emails, and check signatures, directly in Mail. In Mail ▸ Settings ▸ Extensions, tick Lacre." **Open Apple Mail** |
| Key not found | **Lacre couldn't find your public key** | "Drop your public key file here, or choose it." · "No key file? **Get Your Public Key from Your YubiKey…**" | **Choose File…** · **Try Again** |
| Offline | **You're offline** | "Lacre needs the internet to find your public key." | **Try Again** · **Choose File…** |
| Lookup service down | **The key lookup service isn't answering** | "Try again in a few minutes." | **Try Again** · **Choose File…** |
| Dropped key doesn't match | **This key doesn't belong to this YubiKey** | "Make sure it's your own key, from the same setup as this YubiKey." | **Choose Another File…** |
| Dropped a private key | **This is a private key.** | Lacre doesn't need it and doesn't keep it. | **Choose Another File…** |
| Not set up for OpenPGP | **This YubiKey isn't set up for encryption yet** | "It doesn't hold private keys for decrypting and signing. Set it up for OpenPGP in another app, then come back." (For a YubiKey: a link, "Set it up by hand with the YubiKey Guide".) | **Erase This YubiKey…** if it isn't yours and has keys |
| Several plugged in | **More than one YubiKey is plugged in** | "Unplug the ones you don't want to use." | |
| Busy, unplugged | (§5) | | |

Your key is looked up on keys.openpgp.org by the YubiKey's fingerprints, and on the email
provider's key directory when the YubiKey stores an email. Details on the Done screen say where it
came from ("Looked up on keys.openpgp.org.", "Found on your email provider's key directory.",
"From the file you chose.", "Made by Lacre on this Mac.", "Read from your YubiKey and signed during
setup.").

**Get your public key from your YubiKey** (when it can't be found; not when the device asks for
the PIN before every signature or its PIN is locked): "Lacre reads your public key from your
YubiKey. Then your YubiKey signs your name and email with your private key, which your PIN
unlocks, so people know the key is yours." · **Name**, **Email**, **PIN** · "Already have your
public key in a file? Choose it instead." · **Cancel** · **Sign**. The key lasts 2 years and isn't
published until you choose Publish.

## 3. Read

### 3.1 Empty
A sealed envelope, **Drop or paste a message**, "Lacre decrypts it and checks who signed it.",
**Choose File…**, and "or press ⌘V". The whole page is the drop area.

### 3.2 What Lacre recognises

| Dropped or pasted | What happens |
|---|---|
| Encrypted message for you | Decrypts at once: the PIN sheet (or Touch ID) is the confirmation. |
| Encrypted message, not for you | At once, no PIN: **This message wasn't encrypted for your key** "It was encrypted for {names or someone else}. Ask the sender to encrypt it to you." **Share My Key** (Copy / Save as File…) |
| Protected with a password | **This message is protected with a password** "Lacre can't open messages protected with a password, only messages encrypted for your key." |
| Signed message | The signature is checked at once (§3.3). |
| A signature on its own | **This is a signature** "Drop the file it belongs to, to check it." The page waits for the file. |
| A file and its signature | Checked together (§3.3). |
| Someone's key, or several | Contacts, with **Add to Contacts** (§7.6). |
| An email (from Mail, a `.eml`) | §3.3a. |
| Text, or an ordinary file | Compose, with the text or the file in the message (§4). |
| An encrypted file | Decrypts to **Save Decrypted File…**; never saved on its own. |
| A contacts backup | **Restore {n} contacts?** (§8). |
| Damaged | **Part of this message is missing or changed** "Make sure you copied all of it, including the first and last lines." |
| Too big (over 256 MB) | **"{file}" is too big.** |
| Anything else | **Lacre doesn't recognise this** "It isn't an encrypted message, a signature or a key. If someone sent it to you, ask them to send it again." |

### 3.3 The result
A banner with the outcome, then the message on a sheet of paper, then a bottom bar: **Clear** on
the left; **Reply** (when a contact signed it) and **Copy Text** (prominent, unless the signature
failed) on the right. For a decrypted file: **Save Decrypted File…** instead of Copy Text.
**Details** ▸ shows the signing key's fingerprint and "Signed {date and time} (the time on the
signer's computer)".

| Situation | Banner |
|---|---|
| Signed by a verified contact | **Decrypted. Signed by {name}** ✅ "Signed on {date}. Verified by you." |
| Signed by a contact not verified | **Decrypted. Signed by {name}** ⚠️ Not verified yet · **Verify {name}…** |
| Signed by you | **Decrypted. Signed by you** |
| Signer not in your contacts | **Decrypted. Lacre can't check the signature yet** "It was made with a key that isn't in your contacts." · **Find Their Key** (§7.5) |
| Changed after signing | **Decrypted, but the signature isn't valid** "The message was changed after it was signed, or the signature is damaged. Don't trust it." |
| A signature that doesn't count | **Decrypted, but the signature isn't valid**, with the reason, then "Don't trust it." (below) |
| Signed with an expired or retired key | **Signed with an expired or retired key** "Ask {name} if they have a new key." · **Refresh {name}'s Key** |
| Not signed | **Decrypted. This message wasn't signed** "Anyone with your public key could have written it." |

Without encryption, "Decrypted." is left out. For a file: **"{file}" is signed by {name}**, or
**The signature for "{file}" isn't valid** "The file was changed after it was signed, or the
signature is damaged. Don't trust it." When a contact's key changed (§7.3), a message they signed
while not verified also says "{name}'s key changed on {date} at {time}."

Reasons a signature doesn't count:
- "It isn't a signature on a message or file. It's another kind of OpenPGP signature, such as one
  that certifies a key."
- "It was made with an algorithm that's no longer safe (MD5, SHA-1 or RIPEMD-160, or RSA under
  2048 bits), so it could be forged."
- "It was made with a key that {name / you} revoked."
- "It's dated after {name's key / your key} expired."
- "The signature itself has expired."
- "Its date can't be right: it's in the future, or before {name's key / your key} was made."
- "More than one key you have contains the key that made it, so Lacre can't tell who signed it."

### 3.3a Emails
Drag an email from Apple Mail, drop a saved `.eml`, or drop Gmail's `encrypted.asc`. PGP/MIME
(encrypted or signed) and inline PGP both work. Below the banner, one sheet of paper:
- the **Subject** as the title ("No subject" in grey), the real one even when the mail app hid it
  inside the encryption;
- **From**, **To**, **Cc** and **Date**, names with the address in grey;
- the text, never as a web page: no pictures, styles or remote content;
- attachments, one row each, with **Save…**; or drag one to a folder. Files encrypted on their own next to an inline-PGP
  text (as Mailvelope sends them) are decrypted with it, with the same PIN or Touch ID.

Only what was signed is shown. When a signature is shown and the headers came from outside it:
"The subject, addresses and date aren't part of the signature." When attachments came outside the
signed text: "This attachment isn't part of the signature." / "These attachments aren't part of
the signature." When the From address isn't on the signer's key, a warning: **The From address
isn't on the signer's key** "This email says it's from {address}, but {name}'s key doesn't list
that address. Don't rely on the From line." Names, subjects and file names show as one plain line.

### 3.4 An archive
A `Message.tar.gpg` from Lacre (or GnuPG's `gpgtar`): the banner, then on one sheet of paper the
message (if there's one) and each file with its icon, size and **Save…**; or drag one to a folder.
Copy Text only when there's text.

## 4. Compose

At the top, **Sign & Encrypt** (the default) · **Encrypt** · **Sign**. Below, a sheet of paper:
- **To:** contacts as tokens with ✅ or ⚠️, completed from names and emails. An unknown email
  offers **Find Key for {email}** → "Finding a key for {email}…" → added as a contact (⚠️) and to
  To:, or "No key found for {email}." "Ask them to send you their key, then drop it here." Your own
  address: "That's you. Your messages are always encrypted to you too." Hidden for Sign.
- The text, *Write your message…*. A file dropped on it is attached, not typed.
- The files, one row each (icon, name, size, ✕), then a dashed area: "📎 Drop files here to send
  them too, or **Choose Files…**" ("Drop more files here, or" once there are some). Several at once
  are fine; the same file isn't added twice.

The footer says what will happen, with **Clear** and the action button (⌘↩):
- Sign & Encrypt: "Encrypted for {names} and you, and signed by you." (No one in To: "you only".)
- Encrypt: "Encrypted for {names} and you. Not signed: they can't be sure it's from you." No key
  needed.
- Sign: "Signed by you, not encrypted: anyone can read it." One file alone: "A separate signature
  file ({file}.sig) that anyone can check."
- Text with files, or several files, add: "Sent as one file, Message.tar.gpg."

**What it makes:** text alone, the message, copied; one file alone, `{file}.gpg` (or `{file}.sig`
for Sign); anything more, one `Message.tar.gpg` with the text as `Message.txt`. Files are saved
through a Save panel straight away.

**Recipients that block sending** (their row says why, with **Refresh**): **{name}'s key has
expired.** "Ask {name} for a new one." · **{name} no longer uses this key.** · "{name}'s key can't
be used to encrypt."

**The result** replaces the page, laid out like Read: the seal and a title in the middle, then
**Clear** on the left (an empty message) and the main action on the right:

| Made | Title | Text | Buttons |
|---|---|---|---|
| Text | **Encrypted and copied** / **Signed and copied** | "Paste it into your email or chat." | **Save as File…** · **Copy Again** |
| A file, saved | **Encrypted file saved** / **Signature saved** | "{file} is ready to send." | **Show in Finder** |
| A file, not saved yet | **"{file}" isn't saved yet** | "Choose where to save it." | **Save…** |

The encrypted text can be dragged into Mail or a chat. Lacre puts only encrypted or signed text on
the clipboard, except when you copy a decrypted message yourself.

## 5. PIN and touch

Sheets over the window. With a key on this Mac there's no sheet: macOS asks for Touch ID or the
Mac's password ("Lacre is trying to decrypt this message.", "sign this message", "sign
"{file}"", "sign this message and its files", "renew your key"…). Cancel cancels quietly.

**PIN:** **Enter your YubiKey PIN**, then what it's for ("To decrypt this message.", "To sign this
message.", "To decrypt "{file}"."), a secure field, **Cancel** · **Continue**.
- Fewer than 3 attempts left: "2 attempts left before your YubiKey's PIN locks." / "Last attempt.
  If this PIN is wrong, your YubiKey's PIN locks."
- Wrong PIN: the field clears and the sheet stays: "That PIN wasn't right. {n} attempts left
  before your YubiKey's PIN locks." / "That PIN wasn't right. 1 attempt left: if it's wrong again,
  your YubiKey's PIN locks." Lacre never tries again on its own.
- Too short or too long, checked before sending: "YubiKey PINs have at least 6 characters." /
  "That PIN is too long. Your YubiKey's PIN has at most {n} characters."
- Locked, instead of the field: **Your YubiKey's PIN is locked** "Too many wrong attempts. Your
  Admin PIN unlocks it, and you choose a new PIN." **Unlock PIN…** (§6). With the Admin PIN locked
  too, or another device: "Too many wrong attempts. You can unlock it with your reset code or
  Admin PIN in {YubiKey Manager / the app you set it up with}."

**Touch:** **Touch your YubiKey** "Its light is blinking." with an animated YubiKey (still, with
Reduce Motion). It disappears on touch. Too late: **Your YubiKey wasn't touched in time.**
**Try Again**. A Ledger: "Check its screen."; too late: "You didn't confirm on your Ledger in
time."

**Working:** a spinner with "Decrypting…" or "Signing…".

**Busy:** **Your YubiKey is being used by another app** "Quit the other app, for example
Thunderbird, then try again." **Try Again**. It continues by itself once the YubiKey is free.

**Unplugged:** before: **Plug in your YubiKey** "Lacre continues when it's plugged in." During:
**Your YubiKey was unplugged.** "Plug it back in and try again." **Try Again**.

**Not yours:** **This isn't your YubiKey** "It doesn't hold your private key. Plug in the YubiKey
ending in {1234}, or a spare with the same key." **Use This YubiKey Instead…** (sets Lacre up
again).

**Problems:** **Something went wrong** "Nothing was changed. Try again." and the detail on its
own line.

## 6. My Key

**At the top:** your name, where your keys live, and a status pill:
- "Your OpenPGP keys live on this Mac, locked by its Secure Enclave."
- "Your OpenPGP keys live on this YubiKey 5 ending in {1234}." (plugged in)
- Not plugged in: **Plug in your YubiKey** "Your OpenPGP keys live on your {YubiKey 5 / Ledger}
  ending in {1234}. Plug it in to see its status, change its PIN or update your OpenPGP
  certificate." (the device last seen with your keys, a spare included)

**When your key expires within 60 days, or has expired**, a warning above everything else, and the
sidebar's dot is orange:
- **Your key expires on {date}** "After that, people can't send you encrypted messages until you
  renew it."
- **Your key expired on {date}** "People can't send you encrypted messages until you renew it. You
  can still read the ones you have."

With **Renew…** (the same box as below), or the reason it can't be renewed here ("Plug in your
YubiKey to update your OpenPGP certificate.").

**The device** (when plugged in): **Decrypting** ✓ Ready · **Signing** ✓ Ready · **PIN** "{n}
attempts left" **Change PIN…** (or **Unlock PIN…** when locked) · **Admin PIN** (YubiKeys) "{n}
attempts left" **Change Admin PIN…** (or **Locked** **Use Recovery Phrase…**, below) · **Touch**
"Needed for each use" (only when it is) · a footnote with the serial and firmware.

**On this Mac** instead: **Unlock** "Touch ID or your Mac's password, each time you read or sign"
· **Recovery phrase** "The 24 words that bring your key back. Lacre asks for Touch ID first."
**Show…** · **YubiKey** "Move your key to an empty YubiKey 5. Then it never enters this Mac's
memory when you read or sign. Your recovery phrase still works." **Put on a YubiKey…** (§6a).

**Your key:** each email with its status on keys.openpgp.org (Published / Confirm by email / Not
published) · **Fingerprint** · **Expires** · **Public key** **Copy** · **Save as File…** ·
**keys.openpgp.org** "Your key isn't on keys.openpgp.org yet." / "Checked {when}. It has an older
version of your key." / "Checked {when}. It has your latest key." **Publish…** (only when it
lacks something) · **Refresh**. Below: "People need your public key to write to you. Publish it so
they can find it by your email, or copy it and send it. Your private key can't be copied off your
YubiKey." Copy and Save leave out emails you stopped using.

**Publish…** asks first: **Publish your public key on keys.openpgp.org?** "Your name and email are listed only after you click the link keys.openpgp.org emails you. Your
private key is never sent." **Publish now** · **Maybe later** (default).

**Update your OpenPGP certificate:** "Each change is signed by your YubiKey with your private key,
which your PIN unlocks. Publish your key afterwards so people see it." (Once published: "…then
published to keys.openpgp.org, where anyone can see it.")
- **Add an email** **Add Email…**: a sheet with your name and the new address, then the PIN.
- **Stop using an email**, each address with **Stop Using…** (not the last one): "Your key will
  say this address is no longer yours, signed with your private key, which your PIN unlocks.
  People see this once they get your updated key; older copies still show the address. You can add
  it again later."
- **Renew** "Move the expiry date to {today + 2 years}." **Renew…**: **Renew your key until
  {date}?** "{Your YubiKey / Lacre} signs the new date with your private key, which {your PIN /
  Touch ID} unlocks. Your fingerprint stays the same, so people who verified you stay verified.
  People see the new date once they get your updated key."
- Not possible, with the reason: "Plug in your YubiKey to update your OpenPGP certificate." · "The
  private part of your main key isn't on this YubiKey, so Lacre can't update your OpenPGP
  certificate with it." · "This YubiKey asks for the PIN before every signature, so Lacre can't
  update your OpenPGP certificate with it."

**Spare YubiKey** (a key from a recovery phrase, on a YubiKey): "Put your key on an empty YubiKey
too, with your recovery phrase. If you lose this one, the spare still works." **Put on Another
YubiKey…** (§6a).

**Danger zone** (only when the one YubiKey plugged in isn't yours and can't be set up as it is):
"This YubiKey isn't yours. Erase its OpenPGP keys for good so Lacre can put your key on it."
**Erase This YubiKey…** (red text; §6a).

**Change PIN** / **Change Admin PIN:** Current · New · Repeat → **Change PIN** / **Change Admin
PIN**. Checked before sending: 6 (Admin: 8) to 127 characters, and the new ones match. Keeping
123456 or 12345678 is allowed. The Admin PIN: "You need the Admin PIN to set up this YubiKey again
or to unlock its PIN after too many wrong attempts. Choose one and keep it in your password
manager." Done: **PIN changed.** / **Admin PIN changed.**

**Unlock PIN…:** **Unlock your PIN** "Your PIN locked after too many wrong attempts. Your Admin PIN
unlocks it, and you choose a new PIN." Admin PIN · New PIN · Repeat new PIN · **Unlock PIN**.
Done: **PIN unlocked.**

**Admin PIN locked, key from a recovery phrase:** **Your YubiKey's Admin PIN is locked** "Only
erasing the YubiKey unlocks it. With your recovery phrase, Lacre erases it and puts the same key
back." **Use Recovery Phrase…** → **Put your key back on your YubiKey** (the 24 words, checked
against your key) → **Erase your YubiKey and put your key back?** "Lacre erases the OpenPGP keys
on the YubiKey ending in {1234} and puts the same key back from your recovery phrase. Your
fingerprint stays the same, so nothing changes for the people who write to you. Its other uses,
like passkeys, aren't touched." **Cancel** · **Erase and Put Back** → Choose your PIN → Choose your
Admin PIN → **Your YubiKey works again.** Without a recovery phrase: "You can still use your key on
it, but only erasing the YubiKey unlocks the Admin PIN, and that removes its keys for good."

## 6a. Putting your key on a YubiKey

YubiKey 5 only (firmware 5.2.3 or later), empty, with neither PIN locked. A YubiKey that already
has OpenPGP keys needs no setup: plug it in.

**Ways in, one sheet** (its purpose in small grey text, then the step; **Cancel** until the key is
on it):
- First launch with an empty YubiKey 5: **Create My Key…** or **Use Recovery Phrase…** (§6b, worded
  "If your YubiKey is lost or broken, these 24 words…"), then the steps below, then **You're
  ready**.
- **Put on a YubiKey…** for a key on this Mac: Touch ID, then **Plug in an empty YubiKey** "Lacre
  puts your key on a YubiKey 5 that has no keys yet. It continues by itself when one is plugged
  in." At the end: **Your key is on your YubiKey now.** "It's no longer on this Mac. From now on,
  plug in your YubiKey to read and sign. Your recovery phrase still brings your key back, so keep
  it safe."
- **Put on Another YubiKey…**: **Put your key on another YubiKey** "Type or paste the 24 words you
  saved when you set up your key. Lacre puts your key on a spare YubiKey, so you can still read
  your messages if you lose this one." Then **Plug in the spare YubiKey** "An empty YubiKey 5. You
  can leave your YubiKey plugged in." At the end: **Your spare YubiKey is ready.** "It has the same
  key and works the same way. Keep it somewhere safe, away from your other YubiKey." A YubiKey
  that isn't empty: "This YubiKey already has keys. Lacre only sets up empty YubiKeys." with
  **Erase This YubiKey…**.

**The steps:**
1. **Choose your PIN** "You type your PIN to read and sign messages. A new YubiKey's PIN is
   123456." Current PIN · New PIN · Repeat new PIN · **Set PIN**. It changes right away (one
   attempt, the §5 warnings).
2. **Choose your Admin PIN** "A new YubiKey's Admin PIN is 12345678." Current · New · Repeat ·
   **Put Key on YubiKey** → **Put your key on this YubiKey?** "Lacre puts your key on it and
   changes its Admin PIN." (moving from this Mac: "…Then your key is no longer on this Mac.")
   **Put on YubiKey** / **Move to YubiKey** → **Putting your key on your YubiKey…**. A wrong Admin PIN
   changes nothing: "That Admin PIN wasn't right. {n} attempts left before the Admin PIN locks."
   Locked: "Too many wrong attempts. Erase this YubiKey to unlock it, then start again with the
   same key." **Erase This YubiKey…**.

The key lasts 2 years (Renew in My Key) and isn't published until you choose Publish.

**Setup didn't finish:** "Your YubiKey may now hold part of your key. Try again: Lacre puts the
same key on it. If it still doesn't work, erase the YubiKey and start over. Your recovery phrase
still has your key, so nothing is lost." **Erase This YubiKey…** (left) · **Cancel** · **Try
Again**.

**Erase this YubiKey** (a sheet, title in red): "This erases the OpenPGP keys on the YubiKey
ending in {1234}. Its other uses, like TOTP and passkeys, aren't touched. If there's no other copy
of these keys (another YubiKey, a backup or a recovery phrase), they're gone for good, and
messages encrypted to them can't be read again. Its PIN goes back to 123456 and its Admin PIN to
12345678." · "Type its Admin PIN. If it was never changed, it's 12345678." **Admin PIN** (one
attempt). With the Admin PIN locked, no field: "Its Admin PIN is locked after too many wrong tries,
so its keys can't be changed any more. Erasing it doesn't need the Admin PIN and makes it usable
again." **Cancel** · **Erase YubiKey** (red) → **Erase this YubiKey for good?** "This can't be
undone." **Cancel** · **Erase**. Done: **This YubiKey is erased.** "Its PIN is 123456 and its Admin
PIN is 12345678 again. Lacre can set it up now." Your own YubiKey is never erased: "This YubiKey
holds your key, so Lacre doesn't erase it."

## 6b. A key on this Mac

For people without a YubiKey. Lacre makes the key and locks it to this Mac with its Secure Enclave;
Touch ID or the Mac's password unlocks it for each message. Its only copy is a 24-word recovery
phrase, for your password manager.

**Create My Key…** (a sheet):
1. **Your name and email** "People see these with your key. They're public only if you publish
   your key." Name · Email · **Cancel** · **Continue**.
2. **Save your recovery phrase** "If this Mac is lost, wiped or repaired, these 24 words are the
   only way back to your key and your messages. Anyone who has them can read your messages and sign
   as you, so keep them in your password manager, not in a note or an email." The 24 words,
   numbered · **Copy** ("Copied to this Mac only. Lacre clears it in 2 minutes.") · ☐ "I saved it in
   my password manager" · **Cancel** · **Continue** (once ticked). Nothing is stored before.
3. **You're ready, {first name}.** "Your key for {email} is on this Mac, locked by its Secure
   Enclave. Have a YubiKey? You can put your key on it later, in My Key."

**Use Recovery Phrase…:** **Use your recovery phrase** "Type or paste the 24 words you saved when
you set up your key. Lacre then locks your key to this Mac." Problems: "A recovery phrase has 24
words. This has {n}." · "Word {n}, “{word}”, isn't a recovery phrase word. Check its spelling." ·
"These words don't fit together. Check that each word is right and in the right order." Then
**Finding your public key…**; if it isn't found (or offline, or the service is down): **Your name
and email** "Lacre couldn't find your public key online. Lacre can make your public key again: type
the name and email you used. Your fingerprint stays the same."

**Show…** (My Key, after Touch ID): **Your recovery phrase** "These 24 words bring your key back on
another Mac or a YubiKey. Anyone who has them can read your messages and sign as you, so keep them
in your password manager." **Copy** · **Done**. The window asks macOS to keep it out of screen
sharing.

Moving a key from a YubiKey back to the Mac isn't offered: unplug the YubiKey, **Delete All Data…**
(§8), then **Use Recovery Phrase…**.

## 7. Contacts

### 7.1 The list
You at the top, with "My Key" under your name and a person-with-key badge. Everyone else sorted by
name, with their email and ✅ or ⚠️ ("Key changed on {date}" in orange after a key change, until
you verify them again). A search field in the toolbar (⌘F). At the bottom, **+ Add Contact** and a
**…** menu with **Back Up Contacts…** (§8). Right-click: **Write Message**, **Refresh Key**,
**Remove from Contacts…**; Delete removes the selected contact, after asking. Empty: **No contacts
yet** "Add someone by their email, or drop a key they sent you." Nothing selected: **Select a
contact**.

**Lacre** (support@lacre.cc) is in everyone's list from the start, once (new and existing users;
deleted, it doesn't come back; Delete All Data adds it again), marked ✅: its key comes inside the
signed app. Its page says **Verified** (not "by you") and "This key came with Lacre, so you don't
need to compare it."; source "Came with Lacre".

### 7.2 Add Contact (a sheet)
An email address and **Find Key**: "Lacre looks the address up on keys.openpgp.org and on the
person's email provider, which can see which address you looked up." Found: their name and email,
**Add** (added as ⚠️). Several: "Several keys use this address. Pick the one {email} told you
about." Not found: "No key found for {email}." "Ask them to send you their key, then drop it here."
Your own: "That's you. Your own key is already set up." Also: "Or drop a key file here."

### 7.3 A person's page
- Their name and emails, and **Verified by you** ✅ or **Not verified yet** ⚠️.
- **Verification:** their fingerprint (two rows of five groups) and "Compare this fingerprint with
  the one {name} gives you, in person or through a channel you trust, before you mark them as
  verified." **Mark as Verified** ↔ **Mark as Not Verified** ("You compared this fingerprint with
  {name}.").
- **Key:** created, expires, signing and encryption algorithms, source ("Found on keys.openpgp.org",
  "Found on their email provider's key directory", "Added from a message they signed", "Added from a
  key file", "Came with Lacre"), and after a key change "Key changed {date}" and "Previous key {fingerprint}".
- **Validity:** "{name}'s key expires on {date}. Lacre will look for a new one." · expired: "You
  can't send {name} encrypted messages until there's a new one. Try Refresh." · retired: **This key
  can't be used any more**.
- A key without a name or email: **Unknown person** "Their key doesn't say who it belongs to." **Add
  Name and Email…** → **Who is this?** "Their key doesn't include a name or email. Add them so you
  recognise this person. Only you see them: they aren't added to their key." Afterwards the name
  shows everywhere, with **Added by you** and **Edit…**.
- After a key change, until verified again: **{name}'s key changed on {date} at {time}** "Their
  old key could no longer be used, so Lacre replaced it with a new one for the same address. Compare
  the new fingerprint with {name} before you mark them as verified."
- Toolbar: **Remove**, **Refresh**, **Write Message**. Refresh: "{name}'s key is up to date." /
  "Updated {name}'s key." / "Couldn't find a newer key for {name}." / "{name} has a new key. Compare
  its fingerprint with {name} before you mark them as verified." On your own page: "Fetched your key
  from keys.openpgp.org just now."
- **Remove {name}?** "You won't be able to write to {name} until you add them again, and you'll
  need to verify them again." **Cancel** · **Remove**.

### 7.5 From a signed message
**Find Their Key** (§3.3) looks the signer up by fingerprint ("Finding their key…"), adds them as
⚠️ and checks the signature again. Nothing found: "Couldn't find the key that signed this. Ask the
sender for their key."

### 7.6 Keys dropped on the window
**This is {name}'s key** · **Add to Contacts**; several: **{n} keys** "Add them to your contacts?"
**Add {n} Contacts**; already there: **{name} is already in your contacts** or **This is a newer
version of {name}'s key** **Update**; yours: **This is your own key**; unusable: **These keys can't
be used** "They're damaged or incomplete. Ask the person to send their key again." After adding:
**Added {name} to your contacts** "Verify {name} when you can." (or **Added {n} contacts**, with
"{n} were already there.", "{n} couldn't be used (expired or damaged).", "Your own key isn't
added.").

## 8. Menus and other apps

- **Lacre ▸ About Lacre:** "OpenPGP for your Mac. Works with YubiKey and Apple Mail." in wax, a short
  description ("Lacre decrypts and checks OpenPGP messages, files and emails, also in Apple Mail, and signs
  and encrypts the ones you write. Your private key stays on your YubiKey or other security key, or on this Mac, locked by
  its Secure Enclave. To find keys, Lacre asks keys.openpgp.org and your contacts' email
  providers, which can see which keys you look up. Lacre hasn't been independently
  audited."), the licence and the libraries' licences.
- **Lacre ▸ Delete All Data…** (under About): **Delete all of Lacre's data?** · key on this Mac:
  "This deletes your private key from this Mac, and your contacts, including who you verified. It
  can't be undone. Only your recovery phrase brings your key back: without it, you can't read
  messages sent to you any more." · YubiKey: "Lacre forgets your YubiKey and your contacts,
  including who you verified. It can't be undone. Your keys stay on your YubiKey: plug it in to set
  Lacre up again." · before setup: "Lacre forgets your contacts, including who you verified. It
  can't be undone." **Delete All Data** · **Cancel**. Then the first launch (§2).
- **File:** **New Message** (⌘N; keeps a draft in progress), **Open…** (⌘O), **Back Up
  Contacts…** (disabled with no contacts): a Save panel, "Lacre Contacts {date}.json", "Your
  contacts and who you verified, in a file that isn't encrypted."
- **Restoring a backup:** open or drop the file anywhere but Compose (there it's attached like any
  file): **Restore {n} contacts?** "From “{file}”. Only restore a backup you made yourself: the
  people it marks as verified are marked verified in Lacre too. Contacts already in Lacre stay as
  they are." **Restore Contacts** · **Cancel**.
- **View:** Read, Compose, Contacts, My Key (⌘1–⌘4).
- **Other apps:** Services ▸ **Open in Lacre** (selected text), Finder's **Open With ▸ Lacre**,
  and files dropped on the Dock icon. What another app sends is never decrypted without a click:
  Read shows the message with **Decrypt** and "Another app sent it to Lacre. Decrypt it only if you
  expected it." While you're writing: **Add this text to your message?** / **Attach "{file}" to
  your message?** / **Attach {n} files to your message?** "Another app sent this to Lacre while you
  were writing a message." **Cancel** · **Add to Message**.

## 8a. Apple Mail

**In Lacre:** the bottom of the sidebar says **Apple Mail** · **On**/**Off** (no state in builds
without the app group, D27). Clicking it: **Lacre in Apple Mail** · on: "The last time you opened
Apple Mail, Lacre was on: encrypted and signed emails show a Lacre banner. To turn it off, untick
Lacre in Mail ▸ Settings ▸ Extensions." · off: "The last time you opened Apple Mail, Lacre was off.
To turn it on, choose Mail ▸ Settings ▸ Extensions in Apple Mail, then tick Lacre." **Open Apple
Mail** · **Cancel**.

**In Mail:** Mail's banner takes plain text in one style and shows a puzzle piece, not Lacre's
icon; each banner starts with an emoji, and Lacre's panel uses the same ones.
- **Encrypted:** the email as it came, under "🔐 Encrypted with OpenPGP · Opened in its own
  window? Mail won't refresh it: reopen after Decrypt." **Decrypt** (Mail redraws only its main
  window). Lacre comes forward with the PIN sheet, "To decrypt “{subject}”." (Touch ID: "Lacre is
  trying to decrypt “{subject}”."; subjects cut at 40 characters, as macOS's Touch ID window is
  narrow), then steps back, and Mail shows the email decrypted as §3.3a describes it, with
  **Security: Signed ({name}), Encrypted**, until Mail quits. Builds without the app group offer
  **Open in Lacre** instead, and the banner ends at "OpenPGP.".
- **Decrypt failed:** the banner says why, with **Decrypt** to try again: "🚫 This email isn't for
  your key. It's for {names}." · "⚠️ Lacre can't read this email. It may be damaged." (or "…, or
  use something Lacre doesn't support.") · "🛠️ Set up Lacre first: open Lacre and follow the
  steps." (Lacre stays in front) · "⏳ Lacre is busy. Finish what it's doing, then click Decrypt
  again."
- **Signed:** checked as it opens; Mail shows only what was signed, with **Security: Signed
  ({name})**.
- **How it turned out:** every email Lacre handled has a banner, with **Open in Lacre**: "🔓
  Decrypted by Lacre · signed by {name} (verified)" (or "(not verified yet)", "signed by you",
  "not signed") · "✅ Signed by {name} · key verified" · "⚠️ Signed by {name} · key not verified
  yet" · "✅ Signed by you" · "❓ Lacre can't check the signature yet: the signer's key isn't in
  your contacts." · "⛔️ Key mismatch: key associated with {key's address}, not the sender {From
  address}." (also Mail's own signature warning, with the same sentence) · a bad or rejected
  signature: "⛔️ {the sentence from §3.3}" (also Mail's signature problem) · not checked (Lacre
  not set up): "✍️ This email is signed with OpenPGP.". Verified or not is as of when Mail shows
  the email.
- **Lacre's panel** (Mail's window, titled Lacre; Mail decides how it shows): each item an emoji,
  a bold line and short lines under it, fitted to its text.
  - Clicking **Signed ({name})**, as of when you click (verifying in Lacre shows at once):
    ✅ **Signed by you** ("With your own key.") · ✅ **Signed by {name}** "Verified: {address}"
    in green · ⚠️ **Signed by {name}** "Not verified: {address}" in orange and "Verify the key in
    Lacre's contacts." · ⛔️ **Key mismatch** in red, "Key associated with {key's address}," and
    "not the sender {From address}". {address} is the sender's. No fingerprint: it's compared in
    Lacre's contacts (§7.3).
  - Lacre's icon in an email's header: 🔐 **Encrypted with OpenPGP** ("Click Decrypt in the
    banner to read it.") · 🔓 **Decrypted by Lacre** ("Readable here until you quit Mail.") ·
    a signed email as it turned out: ✅ **Checked by Lacre** ("The signature is valid."), ❓ **Not
    checked yet** ("The signer's key isn't in your contacts."), ⛔️ **Signature problem** (with
    the warning itself), ✍️ **Signed with OpenPGP** ("Set up Lacre to check it.") · otherwise
    **Lacre decrypts and checks OpenPGP emails.** Mail shows the icon for every email Lacre
    handles.
- **Open in Lacre** opens the email in Read; an encrypted one goes straight to the PIN sheet, "To
  decrypt “{subject}”."
- **Writing:** Mail's lock (encrypt) and seal (sign) in the compose window. The lock is there
  when every recipient has a key in Lacre's contacts; Mail marks the others. The seal is there
  once Lacre is set up. At Send: the lock alone encrypts at once (no PIN); with the seal, Lacre
  comes forward with the PIN sheet, "To sign “{subject}”." (Touch ID: "Lacre is trying to sign
  “{subject}”."), then steps back and Mail sends. If it can't, Mail doesn't send and shows why:
  "Not sent: signing was cancelled in Lacre." · "Lacre is busy. Finish what it's doing, then
  send again." · "Set up Lacre first: open Lacre and follow the steps." · "Lacre has no key it can
  use for {addresses}." (none, or several and not exactly one verified) · "Lacre doesn't encrypt
  emails with Bcc: everyone would see who got it. Send it to them separately." · "Lacre didn't
  answer. Open Lacre, then send again." With Bcc recipients the lock isn't offered.

## 9. Other errors

| When | Text | Button |
|---|---|---|
| Offline | **You're offline.** | Try Again |
| Lookup service down | **The key lookup service isn't answering.** "Try again in a few minutes." | Try Again |
| Your key expired | **Your key has expired** "Renew it in My Key." | |
| A file can't be saved | **Couldn't save the file.** "Try saving it somewhere else, like your Desktop." | |
| Anything else | **Something went wrong** "Nothing was changed. Try again." and, on its own line, "If it keeps happening, this detail helps: {detail}" | Try Again |

## 10. Keyboard and accessibility
- ⌘1–⌘4 for the sections (holding ⌘ shows them in the sidebar), ⌘N new message, ⌘O open a file,
  ⌘V paste anywhere, ⌘↩ the Compose button, ⌘F search Contacts, Esc cancels a sheet.
- The arrow keys move between sections. Choosing Compose there leaves the cursor in the sidebar;
  Compose takes it only when an action opens it (Reply, Write Message, a paste or a drop).
- Drag out the encrypted result, decrypted text as text, and an email's or an archive's files to a
  folder.
- VoiceOver labels on every status icon; hardware sheets announce themselves ("Touch your
  YubiKey"). Dynamic Type, full dark mode, Reduce Motion respected.

## 11. Look
Paper, ink and wax, from the app icon:
- **Accent:** ink blue (#284A7E; #86A8DE in dark mode). macOS still uses the person's own accent
  colour if they chose one.
- **Page:** warm cream (#F7F3EC; #1A1816 dark) behind Read, Compose and the first launch; messages
  sit on **paper** (#FFFDF9; #2A2724 dark). Forms (My Key, Contacts) keep the system's look.
- **The wax seal** (drawn: red wax, scalloped, a keyhole) only where something is sealed or
  welcomed: the first launch and the empty Read (a sealed envelope), **You're ready**, and every
  Compose result (pressed into place, unless Reduce Motion is on). Red otherwise means danger;
  green, orange and red keep meaning trust.
- **Serif titles** (New York) on those screens and on result cards.
- Contacts have initials badges; results are coloured banners (green verified, blue neutral, orange
  attention, red problem).
