#!/bin/sh
set -eu

root="$(git rev-parse --show-toplevel)"
swift_file="$root/ungoogled-chromium-macos/build/src/chrome/browser/ui/mori/PasskeyAuthenticator.swift"

if ! perl -0ne 'exit 0 if /isUserVerifyingPlatformAuthenticatorAvailable\(\) -> Bool \s*\{.*?return false.*?\n    \}/s; exit 1' "$swift_file"; then
  echo "FAIL: MoriPasskeys availability must fail closed with return false" >&2
  exit 1
fi

if ! perl -0ne 'exit 0 if /@objc static func handle\(_ requestJSON: String,.*?disabledResponse\(for: requestJSON\).*?completion\(response\).*?\n    \}/s; exit 1' "$swift_file"; then
  echo "FAIL: MoriPasskeys.handle must return disabledResponse without calling the authenticator" >&2
  exit 1
fi

if awk '
  /@objc static func handle\(_ requestJSON: String,/ { in_handle = 1 }
  in_handle && /PasskeyAuthenticator\.shared|register\(|assert\(|KeyManager\.createKey|KeyManager\.sign|store\.add/ { bad = 1 }
  in_handle && /^    \}/ { in_handle = 0 }
  END { exit bad ? 0 : 1 }
' "$swift_file"; then
  echo "FAIL: MoriPasskeys.handle still reaches credential creation or signing code" >&2
  exit 1
fi

if ! grep -q 'name: "NotSupportedError"' "$swift_file"; then
  echo "FAIL: disabled passkey requests must use a WebAuthn-compatible NotSupportedError" >&2
  exit 1
fi

echo "PASS: Mori custom passkey entry points fail closed"
