#!/usr/bin/env bash
set -euo pipefail

# 需先配置 OHOS_NDK_HOME 指向 HarmonyOS SDK 的 native/llvm 目录
# 例如: export OHOS_NDK_HOME="$HOME/Library/OpenHarmony/Sdk/12/native"
if [[ -z "${OHOS_NDK_HOME:-}" ]]; then
  echo "请先设置 OHOS_NDK_HOME，例如: export OHOS_NDK_HOME=/path/to/ohos-sdk/native"
  exit 1
fi

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
OUT_DIR="$ROOT_DIR/ohos_app/entry/libs/arm64-v8a"
mkdir -p "$OUT_DIR"

cd "$ROOT_DIR/go_core"
export CGO_ENABLED=1
export GOOS=linux
export GOARCH=arm64
export CC="$OHOS_NDK_HOME/llvm/bin/aarch64-unknown-linux-ohos-clang"

echo "==> 交叉编译 HarmonyOS NEXT arm64 动态库 libvpncore.so ..."
go build -buildmode=c-shared -ldflags="-s -w" -o "$OUT_DIR/libvpncore.so" ./ohos
echo "已生成: $OUT_DIR/libvpncore.so"
