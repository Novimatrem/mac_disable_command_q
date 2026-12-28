#!/bin/bash
# Disable plain Command+Q on macOS using a native Swift/CoreGraphics event tap.
# Uses a persistent, locally generated code-signing identity so Accessibility
# permission remains associated with the app across rebuilds.
# No Karabiner-Elements, Homebrew, or third-party runtime is used.
#
# Install/update: bash disable-command-q-native-v8.sh
# Status:         bash disable-command-q-native-v8.sh --status
# Restart:        bash disable-command-q-native-v8.sh --restart
# Uninstall:      bash disable-command-q-native-v8.sh --remove

set -euo pipefail

LABEL="uk.zoeyglobe.disable-command-q"
APP_NAME="DisableCommandQ.app"
APP_DIR="$HOME/Applications/$APP_NAME"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/Library/Logs"
LOG_FILE="$LOG_DIR/DisableCommandQ.log"
SUPPORT_DIR="$HOME/Library/Application Support/DisableCommandQ"
CERT_FILE="$SUPPORT_DIR/DisableCommandQ-v6-Signing-Certificate.pem"
ROOT_CERT_FILE="$SUPPORT_DIR/DisableCommandQ-v6-CodeSigning-Root.pem"
SIGNING_IDENTITY="DisableCommandQ Local Code Signing v6"
ROOT_IDENTITY="DisableCommandQ Local Code Signing Root v6"
DOMAIN="gui/$(id -u)"
CHECK_FILE="$SUPPORT_DIR/status.txt"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }
require_macos() { [[ "$(uname -s)" == "Darwin" ]] || die "This script only runs on macOS."; }

xml_escape() {
  local value="$1"
  value=${value//&/\&amp;}
  value=${value//</\&lt;}
  value=${value//>/\&gt;}
  value=${value//\"/\&quot;}
  value=${value//\'/\&apos;}
  printf '%s' "$value"
}

get_login_keychain() {
  local keychain candidate raw

  # Prefer the conventional login keychain path. The output of
  # `security default-keychain` is indented on some macOS releases, so do not
  # rely on trimming quotes alone when parsing it.
  for candidate in \
    "$HOME/Library/Keychains/login.keychain-db" \
    "$HOME/Library/Keychains/login.keychain"; do
    if [[ -f "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done

  raw="$(security default-keychain -d user 2>/dev/null || true)"
  keychain="$(printf '%s\n' "$raw" | sed -E 's/^[[:space:]]*//; s/[[:space:]]*$//; s/^"//; s/"$//')"
  if [[ -n "$keychain" && -f "$keychain" ]]; then
    printf '%s\n' "$keychain"
    return 0
  fi

  die "Could not locate an existing login keychain. I checked ~/Library/Keychains/login.keychain-db, ~/Library/Keychains/login.keychain, and the configured default keychain. No keychain was modified."
}

identity_exists() {
  local keychain="$1"
  security find-identity -v -p codesigning "$keychain" 2>/dev/null | grep -Fq "\"$SIGNING_IDENTITY\""
}

create_signing_identity() {
  local keychain="$1" temp_dir p12_password cert_sha1
  mkdir -p "$SUPPORT_DIR"
  chmod 700 "$SUPPORT_DIR"

  if identity_exists "$keychain" && [[ -s "$CERT_FILE" && -s "$ROOT_CERT_FILE" ]]; then
    say "Reusing verified, trusted signing identity: $SIGNING_IDENTITY"
    return 0
  fi

  command -v openssl >/dev/null 2>&1 || die "OpenSSL is unavailable. It is normally included with macOS; install Apple's Command Line Tools if necessary."
  say "Creating a local code-signing CA and application identity..."

  temp_dir="$(mktemp -d "${TMPDIR:-/tmp}/disable-command-q-signing-v6.XXXXXX")"
  trap 'rm -rf "${temp_dir:-}"' EXIT
  p12_password="$(openssl rand -hex 24)"

  # Create a dedicated local root CA. It is trusted only for Apple's
  # code-signing policy in this user's login keychain, not for TLS or email.
  openssl req -new -newkey rsa:3072 -nodes -x509 -sha256 -days 3650 \
    -keyout "$temp_dir/root-key.pem" \
    -out "$temp_dir/root-certificate.pem" \
    -subj "/CN=$ROOT_IDENTITY/O=Local macOS Utility" \
    -addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" \
    -addext "authorityKeyIdentifier=keyid:always"

  # Create a separate leaf key/certificate for signing DisableCommandQ.app.
  openssl req -new -newkey rsa:3072 -nodes -sha256 \
    -keyout "$temp_dir/signing-key.pem" \
    -out "$temp_dir/signing-request.pem" \
    -subj "/CN=$SIGNING_IDENTITY/O=Local macOS Utility"

  cat > "$temp_dir/signing-extensions.cnf" <<'EXTENSIONS'
[ codesign_leaf ]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EXTENSIONS

  openssl x509 -req \
    -in "$temp_dir/signing-request.pem" \
    -CA "$temp_dir/root-certificate.pem" \
    -CAkey "$temp_dir/root-key.pem" \
    -CAcreateserial \
    -out "$temp_dir/signing-certificate.pem" \
    -days 3650 -sha256 \
    -extfile "$temp_dir/signing-extensions.cnf" \
    -extensions codesign_leaf

  # Build a macOS-compatible PKCS#12 containing the signing key, leaf
  # certificate and root chain.
  openssl pkcs12 -export \
    -inkey "$temp_dir/signing-key.pem" \
    -in "$temp_dir/signing-certificate.pem" \
    -certfile "$temp_dir/root-certificate.pem" \
    -name "$SIGNING_IDENTITY" \
    -out "$temp_dir/identity.p12" \
    -passout "pass:$p12_password" \
    -keypbe PBE-SHA1-3DES \
    -certpbe PBE-SHA1-3DES \
    -macalg SHA1

  openssl pkcs12 -in "$temp_dir/identity.p12" \
    -passin "pass:$p12_password" -noout >/dev/null 2>&1 || \
    die "Could not verify the temporary signing identity container."

  # Trust the local root for code signing only, in the current user's trust
  # domain and login keychain. No system-wide/admin trust change is made.
  say "Adding the local root certificate to your login keychain's code-signing trust settings..."
  security add-trusted-cert -r trustRoot -p codeSign \
    -k "$keychain" "$temp_dir/root-certificate.pem"

  if ! security import "$temp_dir/identity.p12" \
    -f pkcs12 -k "$keychain" -P "$p12_password" \
    -T /usr/bin/codesign >/dev/null; then
    die "macOS could not import the application signing identity. The temporary private keys will be deleted."
  fi

  cp "$temp_dir/signing-certificate.pem" "$CERT_FILE"
  cp "$temp_dir/root-certificate.pem" "$ROOT_CERT_FILE"
  chmod 644 "$CERT_FILE" "$ROOT_CERT_FILE"

  if ! identity_exists "$keychain"; then
    say "macOS still does not list the new identity as valid. Here is its diagnostic output:"
    security find-identity -p codesigning "$keychain" >&2 || true
    die "The code-signing identity is not valid yet. The helper has not been signed or installed."
  fi

  rm -rf "$temp_dir"
  trap - EXIT
  say "Created and verified a trusted code-signing identity."
  say "The root private key and temporary signing-key files have been deleted; the app's signing key is stored in your login keychain."
}

stop_agent() {
  launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
  /usr/bin/pkill -x DisableCommandQ >/dev/null 2>&1 || true
}

write_swift_helper() {
  cat > "$APP_DIR/Contents/Resources/DisableCommandQ.swift" <<'SWIFT'
import ApplicationServices
import CoreGraphics
import Foundation
import Darwin

private var commandQTap: CFMachPort?
private var commandQSource: CFRunLoopSource?

private func logLine(_ message: String) {
    let line = "DisableCommandQ: \(message)\n"
    guard let data = line.data(using: .utf8) else { return }
    let logURL = FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/DisableCommandQ.log")
    try? FileManager.default.createDirectory(
        at: logURL.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )
    if let handle = try? FileHandle(forWritingTo: logURL) {
        _ = try? handle.seekToEnd()
        try? handle.write(contentsOf: data)
        try? handle.close()
    } else {
        try? data.write(to: logURL, options: .atomic)
    }
}

private func eventText(_ event: CGEvent) -> String {
    var units = [UniChar](repeating: 0, count: 16)
    var actualLength = 0
    units.withUnsafeMutableBufferPointer { buffer in
        event.keyboardGetUnicodeString(
            maxStringLength: buffer.count,
            actualStringLength: &actualLength,
            unicodeString: buffer.baseAddress
        )
    }
    guard actualLength > 0, actualLength <= units.count else { return "" }
    return units.withUnsafeBufferPointer { buffer in
        guard let baseAddress = buffer.baseAddress else { return "" }
        return String(utf16CodeUnits: baseAddress, count: actualLength)
    }
}

private func isPlainCommandQ(_ event: CGEvent) -> Bool {
    let flags = event.flags
    guard flags.contains(.maskCommand) else { return false }

    let otherModifiers: CGEventFlags = [
        .maskShift, .maskAlternate, .maskControl, .maskSecondaryFn
    ]
    guard flags.intersection(otherModifiers).isEmpty else { return false }

    let text = eventText(event)
    if text.lowercased() == "q" { return true }

    // Fallback for keyboard events without a Unicode payload: ANSI Q key.
    if text.isEmpty {
        return event.getIntegerValueField(.keyboardEventKeycode) == 12
    }
    return false
}

private func eventCallback(
    proxy: CGEventTapProxy,
    type: CGEventType,
    event: CGEvent,
    userInfo: UnsafeMutableRawPointer?
) -> Unmanaged<CGEvent>? {
    if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
        logLine("macOS disabled the event tap; attempting to re-enable it.")
        if let tap = commandQTap {
            CGEvent.tapEnable(tap: tap, enable: true)
        }
        return Unmanaged.passUnretained(event)
    }

    guard type == .keyDown else {
        return Unmanaged.passUnretained(event)
    }

    if isPlainCommandQ(event) {
        logLine("BLOCKED plain Command+Q.")
        return nil
    }
    return Unmanaged.passUnretained(event)
}

private func writeDiagnostic(_ text: String, to path: String) {
    let url = URL(fileURLWithPath: path)
    try? FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(),
        withIntermediateDirectories: true
    )
    try? text.write(to: url, atomically: true, encoding: .utf8)
    print(text, terminator: "")
}

private func runDiagnostic(statusPath: String) -> Never {
    let trusted = AXIsProcessTrusted()
    if !trusted {
        writeDiagnostic(
            "Accessibility permission: NOT GRANTED\nThis app process is not trusted by macOS. Enable DisableCommandQ.app in Privacy & Security > Accessibility, then restart it.\n",
            to: statusPath
        )
        exit(2)
    }

    guard let tap = CGEvent.tapCreate(
        tap: .cgSessionEventTap,
        place: .headInsertEventTap,
        options: .defaultTap,
        eventsOfInterest: CGEventMask(1) << CGEventType.keyDown.rawValue,
        callback: eventCallback,
        userInfo: nil
    ) else {
        writeDiagnostic(
            "Accessibility permission: GRANTED\nEvent tap: FAILED (macOS refused CGEvent.tapCreate).\n",
            to: statusPath
        )
        exit(3)
    }
    CFMachPortInvalidate(tap)
    writeDiagnostic("Accessibility permission: GRANTED\nEvent tap: AVAILABLE\n", to: statusPath)
    exit(0)
}

private func runHelper() -> Never {
    let promptKey = kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String
    let promptOptions = [promptKey: true] as CFDictionary
    _ = AXIsProcessTrustedWithOptions(promptOptions)

    while !AXIsProcessTrusted() {
        logLine("waiting for Accessibility permission. Enable DisableCommandQ.app in Privacy & Security > Accessibility.")
        Thread.sleep(forTimeInterval: 3.0)
    }

    while true {
        let mask = CGEventMask(1) << CGEventType.keyDown.rawValue
        guard let tap = CGEvent.tapCreate(
            tap: .cgSessionEventTap,
            place: .headInsertEventTap,
            options: .defaultTap,
            eventsOfInterest: mask,
            callback: eventCallback,
            userInfo: nil
        ) else {
            logLine("Accessibility is granted, but event-tap creation failed. Retrying in 5 seconds.")
            Thread.sleep(forTimeInterval: 5.0)
            continue
        }

        guard let source = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0) else {
            logLine("Could not create event run-loop source. Retrying in 5 seconds.")
            CFMachPortInvalidate(tap)
            Thread.sleep(forTimeInterval: 5.0)
            continue
        }

        commandQTap = tap
        commandQSource = source
        CFRunLoopAddSource(CFRunLoopGetCurrent(), source, .commonModes)
        CGEvent.tapEnable(tap: tap, enable: true)
        logLine("ACTIVE: plain Command+Q is being filtered.")
        CFRunLoopRun()

        commandQTap = nil
        commandQSource = nil
        CFMachPortInvalidate(tap)
        Thread.sleep(forTimeInterval: 1.0)
    }
}

if CommandLine.arguments.count >= 3 && CommandLine.arguments[1] == "--check" {
    runDiagnostic(statusPath: CommandLine.arguments[2])
} else {
    runHelper()
}
SWIFT
}

write_agent_plist() {
  mkdir -p "$(dirname "$PLIST")" "$LOG_DIR"
  cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/open</string>
    <string>-W</string>
    <string>-a</string>
    <string>$(xml_escape "$APP_DIR")</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Background</string>
  <key>StandardOutPath</key><string>$(xml_escape "$LOG_FILE")</string>
  <key>StandardErrorPath</key><string>$(xml_escape "$LOG_FILE")</string>
</dict>
</plist>
PLIST
  plutil -lint "$PLIST" >/dev/null
}

install() {
  require_macos
  for tool in swiftc codesign plutil security openssl; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is unavailable. Install Apple's Xcode Command Line Tools with: xcode-select --install"
  done

  if [[ -e "$APP_DIR" ]]; then
    local existing_id
    existing_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP_DIR/Contents/Info.plist" 2>/dev/null || true)"
    [[ "$existing_id" == "$LABEL" ]] || die "$APP_DIR already exists and is not this helper. Move it aside before installing."
  fi

  local keychain
  keychain="$(get_login_keychain)"
  say "Installing native Command+Q blocker v8 (no Karabiner or third-party remapper)."
  say "Using login keychain: $keychain"
  stop_agent
  mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources" "$SUPPORT_DIR"
  # Remove the misplaced Swift source left by earlier revisions. Contents/MacOS
  # is a code-only location; arbitrary source files there make codesign fail.
  rm -f "$APP_DIR/Contents/MacOS/DisableCommandQ.swift"

  cat > "$APP_DIR/Contents/Info.plist" <<'INFO'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key><string>en</string>
  <key>CFBundleExecutable</key><string>DisableCommandQ</string>
  <key>CFBundleIdentifier</key><string>uk.zoeyglobe.disable-command-q</string>
  <key>CFBundleName</key><string>Disable Command Q</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>8.0</string>
  <key>CFBundleVersion</key><string>8</string>
  <key>LSUIElement</key><true/>
  <key>LSMinimumSystemVersion</key><string>10.15</string>
</dict>
</plist>
INFO

  write_swift_helper
  swiftc -O -framework Foundation -framework CoreGraphics -framework ApplicationServices \
    -o "$APP_DIR/Contents/MacOS/DisableCommandQ" \
    "$APP_DIR/Contents/Resources/DisableCommandQ.swift"
  chmod 755 "$APP_DIR/Contents/MacOS/DisableCommandQ"

  create_signing_identity "$keychain"

  # Pin the app identity to the persistent local certificate, not this build's
  # CDHash. That is the key fix for the stale Accessibility grant.
  local cert_sha1 requirement
  cert_sha1="$(openssl x509 -in "$CERT_FILE" -noout -fingerprint -sha1 | sed 's/.*=//;s/://g' | tr '[:upper:]' '[:lower:]')"
  [[ "$cert_sha1" =~ ^[0-9a-f]{40}$ ]] || die "Could not read the local signing certificate fingerprint."
  requirement="designated => identifier \"$LABEL\" and certificate leaf = H\"$cert_sha1\""
  # A plain requirements argument is treated as a file path. The leading =
  # tells codesign to compile the supplied requirement source text inline.
  codesign --force --sign "$SIGNING_IDENTITY" --keychain "$keychain" \
    --identifier "$LABEL" --requirements "=$requirement" "$APP_DIR"
  codesign --verify --strict --verbose=2 "$APP_DIR"

  write_agent_plist

  # Remove only this helper's old Accessibility grant, which referred to its
  # previous ad-hoc signature. The next launch will register the new identity.
  tccutil reset Accessibility "$LABEL" >/dev/null 2>&1 || true

  launchctl enable "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
  launchctl bootstrap "$DOMAIN" "$PLIST"
  launchctl kickstart -k "$DOMAIN/$LABEL"

  say ""
  say "Installed and signed with a persistent local code-signing identity."
  say "The local root is trusted for code signing only in your user trust settings."
  say "Now enable DisableCommandQ.app under System Settings > Privacy & Security > Accessibility."
  say "After enabling it, run: bash \"$0\" --restart"
  say "Then verify with: bash \"$0\" --status"
  say ""
  say "The private signing key is stored in your login keychain; temporary key files were deleted."
  say "The public signing certificate is at: $CERT_FILE"
  say "The public code-signing root certificate is at: $ROOT_CERT_FILE"
  say "Log: $LOG_FILE"
  open "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility" >/dev/null 2>&1 || true
}

restart_agent() {
  require_macos
  [[ -x "$APP_DIR/Contents/MacOS/DisableCommandQ" && -f "$PLIST" ]] || die "The helper is not installed. Run this script without arguments first."
  stop_agent
  launchctl bootstrap "$DOMAIN" "$PLIST"
  launchctl kickstart -k "$DOMAIN/$LABEL"
  say "Restart requested. Run --status to verify the app's own Accessibility state."
}

show_status() {
  require_macos
  [[ -d "$APP_DIR" && -f "$PLIST" ]] || { say "Installed: no"; exit 1; }
  say "Installed: yes"
  if launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; then
    say "LaunchAgent: loaded"
  else
    say "LaunchAgent: NOT loaded"
  fi

  say ""
  say "Code signature:"
  codesign -dv --verbose=2 "$APP_DIR" 2>&1 | grep -E '^(Identifier|Authority|Signature|TeamIdentifier)=' || true
  say "Designated requirement:"
  codesign -dr - "$APP_DIR" 2>&1 | sed -n '/designated/p' || true

  say ""
  say "Checking Accessibility from a fresh app-bundle launch (not from Terminal)..."
  rm -f "$CHECK_FILE"
  /usr/bin/open -n -W -a "$APP_DIR" --args --check "$CHECK_FILE" >/dev/null 2>&1 || true
  if [[ -s "$CHECK_FILE" ]]; then
    cat "$CHECK_FILE"
  else
    say "The app did not produce a diagnostic result. Check the LaunchAgent and application log."
  fi

  say ""
  say "Recent helper log:"
  if [[ -f "$LOG_FILE" ]]; then tail -n 12 "$LOG_FILE"; else say "No helper log yet."; fi
  say ""
  say "Application: $APP_DIR"
  say "Log: $LOG_FILE"
  say "Signing identity: $SIGNING_IDENTITY"
}

remove_installation() {
  require_macos
  stop_agent
  rm -f "$PLIST"
  if [[ -e "$APP_DIR" ]]; then
    local existing_id
    existing_id="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP_DIR/Contents/Info.plist" 2>/dev/null || true)"
    [[ "$existing_id" == "$LABEL" ]] || die "Refusing to remove $APP_DIR: bundle identifier does not match."
    rm -rf "$APP_DIR"
  fi
  say "Removed the DisableCommandQ app and its LaunchAgent."
  say "The local signing identity was left in your login keychain so it is not deleted unexpectedly."
  say "You may remove DisableCommandQ from Privacy & Security > Accessibility."
}

case "${1:-}" in
  "") install ;;
  --status) show_status ;;
  --restart) restart_agent ;;
  --remove|--uninstall) remove_installation ;;
  *) say "Usage: bash $0 [--status|--restart|--remove]"; exit 2 ;;
esac
