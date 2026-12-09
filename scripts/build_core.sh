#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
GO_CORE_DIR="$ROOT_DIR/go_core"
ANDROID_LIBS="$ROOT_DIR/flutter_app/android/app/libs"
IOS_FRAMEWORKS="$ROOT_DIR/flutter_app/ios/Frameworks"

mkdir -p "$ANDROID_LIBS" "$IOS_FRAMEWORKS"
cd "$GO_CORE_DIR"

echo "==> 运行 Go 单元测试..."
go test -v ./core/...

echo "==> 编译 Android AAR..."
gomobile bind -v \
  -target=android/arm64,android/arm,android/amd64 \
  -androidapi=24 \
  -ldflags="-s -w" \
  -o "$ANDROID_LIBS/vpn_core.aar" \
  ./mobile

if [[ "$(uname)" == "Darwin" ]]; then
  echo "==> 编译 iOS XCFramework..."
  gomobile bind -v \
    -target=ios,iossimulator \
    -iosversion=15.0 \
    -ldflags="-s -w" \
    -o "$IOS_FRAMEWORKS/VpnCore.xcframework" \
    ./mobile
fi
