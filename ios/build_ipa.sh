#!/usr/bin/env bash
# Generate NestSecureResurrection.xcodeproj (via XcodeGen) and optionally build an unsigned .ipa.
set -euo pipefail

cd "$(dirname "$0")"

if ! command -v xcodegen >/dev/null 2>&1; then
  echo "Installing xcodegen via Homebrew..."
  brew install xcodegen
fi

xcodegen generate
echo "Generated ios/NestSecureResurrection.xcodeproj"

if [[ "${1:-}" == "--ipa" ]]; then
  xcodebuild \
    -project NestSecureResurrection.xcodeproj \
    -scheme NestSecureResurrection \
    -configuration Release \
    -sdk iphoneos \
    -destination 'generic/platform=iOS' \
    -derivedDataPath build/DerivedData \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    build
  APP_PATH="$(find build/DerivedData/Build/Products/Release-iphoneos -maxdepth 2 -name '*.app' | head -n 1)"
  rm -rf build/Payload build/NestSecureResurrection.ipa
  mkdir -p build/Payload
  cp -R "$APP_PATH" build/Payload/
  (cd build && zip -r -y NestSecureResurrection.ipa Payload)
  echo "Built ios/build/NestSecureResurrection.ipa"
fi
