# FocusGuard 5.3 · Galaxy A33 · No computer

**Already signed into Google or WhatsApp? Don't reset again.** A phone with accounts may refuse Android's Device Owner command. Installing WhatsApp is not by itself the same as having an account listed.

**Updating an existing Device Owner installation instead?** When the current commitment ends, open the same-signer APK and choose **Update**, not Uninstall. Verify Device Owner and your settings before renewing. Skip pairing and provisioning.

## 1. Protect your data first

1. On Wi-Fi, let any restore finish. In WhatsApp → Settings → Chats → Chat backup, verify a recent successful backup, its Google account and access to any encrypted backup key. Don't overwrite a good backup with an empty restore. Never use **Delete my account**.
2. Check Google sync, contacts, photos, documents and your ability to sign in again, including two-factor verification without relying on this phone's signed-in session. Save these instructions offline.
3. In Settings → Accounts and backup → Manage accounts, check what is listed. If empty, continue. Otherwise **pause before removing anything**. If only personal Google accounts are listed and the checks above pass, you can temporarily remove them **from this device** via each entry → Remove account. This removes local synced data, not the Google account itself. If WhatsApp, a work profile or another account is listed, or you cannot sign back in, stop and get account-specific guidance. Don't clear app data or delete profiles.

## 2. Install and pair

1. Install the signed FocusGuard APK and [Termux from F-Droid](https://f-droid.org/en/packages/com.termux/). Use the direct APK link; the F-Droid app isn't required. If prompted, allow installs only for the source you use, then revoke that permission. Don't start test mode or commit.
2. In Termux, run this and accept installation prompts:

```sh
pkg update && pkg install android-tools
```

3. Settings → About phone → Software information → tap Build number seven times. Confirm your PIN privately. In Settings → Developer options, enable **Wireless debugging** on trusted Wi-Fi. Tap the label to open its page.
4. Use Recents → tap the Settings icon → Open in split screen view → choose Termux. In Wireless debugging, choose **Pair device with pairing code**. Keep the pop-up visible. Replace `IP:PAIR_PORT` below with the full address from that pop-up. Type the code only when prompted in Termux.

```sh
adb pair IP:PAIR_PORT
```

5. After pairing succeeds, use **IP address & port on the main Wireless debugging page**, not the pop-up port. Replace `IP:CONNECT_PORT` with that address:

```sh
adb connect IP:CONNECT_PORT
adb devices
```

If already connected, that's fine. Look for one entry marked `device`. If offline or missing, check Wi-Fi and the current connection port. If multiple entries appear, stop and identify the phone before continuing.

## 3. Activate Device Owner

Only continue on your own personal phone with no accounts or managed profiles. This gives FocusGuard control over app suspension, VPN, uninstall and reset restrictions. In Termux:

```sh
adb shell getprop ro.frp.pst
adb shell dpm set-device-owner com.focusguard/.policy.GuardAdminReceiver
```

The first command checks for a reset-protection partition. An empty result means you should not rely on reset protection; a path alone does not prove it works. The second should say **Success: Device owner set**. Reopen FocusGuard and check **Device owner: active**. If either check fails, stop and report the error without personal details. Don't reset or use test mode as a substitute.

## 4. Before you commit

1. Forget the Termux pairing under Wireless debugging, turn Wireless debugging off and uninstall Termux if used only for setup. Restore any installation security settings.
2. Add your accounts back. Verify WhatsApp, calls, messages, authentication, banking and study apps. Install needed apps now. Restore your schedule and check the phone's automatic date and time.
3. **Check recovery access.** A factory reset erases the old local escrow copy. Synced rules may still specify the previous Google reset-protection account. If you cannot independently recover that account, **do not commit**. In Setup, tap **Escrow: seal the reset-protection password** and save that account and its password privately. Verify the saved copy with **Escrow (reset password)**. Keep a separate secure backup including access to two-factor verification. Do not send passwords, recovery codes or pairing codes in chat.
4. In FocusGuard review bedtime, wake time, planning time and the app list. Allow notifications and the local VPN. Use Settings → Apps → FocusGuard → Battery → Unrestricted if available. When ready, choose **Commit**, review the end date and confirm. Check Menu → Blocking for Device Owner, VPN, synced rules and reset-protection status. Verify essential services still work.

## 5. Requests and release

- **App:** Menu → Blocking → Request app access → tap an eligible app → Request. Check the listed deadline; tap the pending entry to cancel. A grant includes work and sleep but doesn't open blocked websites. Permanent blocks aren't eligible.
- **Website:** Blocking → + → enter `allow example.org` with the intended domain. A bare domain **blocks** it. Both queues use the next configured window start at least eight hours away.
- **Full release:** Menu → Emergency release (24 hours) → Start 24-hour wait. Blocking stays on; cancel from Home before the deadline. Otherwise FocusGuard asks Android to clear its reset policy, removes restrictions and the VPN, then drops Device Owner without wiping the phone. If powered off or Android delays execution, release runs on the next refresh. Re-enabling Device Owner requires provisioning again.
- **After a completed 5.3 release:** open FocusGuard → Setup → **Escrow (reset password)** to view the saved password offline. Verify sign-in on another device before any reset or uninstall. The notification never contains the password. During a commitment, a separate password-only request takes 72 hours and can be cancelled independently.

[Android Device Owner prerequisites](https://developer.android.com/work/dpc/dedicated-devices/cookbook) · [Google account removal](https://support.google.com/android/answer/7664951) · [WhatsApp backups](https://faq.whatsapp.com/481135090640375/) · [Android wireless pairing](https://developer.android.com/tools/adb#connect-to-a-device-over-wi-fi)
