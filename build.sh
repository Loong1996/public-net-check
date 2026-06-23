#!/usr/bin/env bash
# 交叉编译 public-net-check 到常见目标平台，产物输出到 dist/。
# 用法：
#   ./build.sh            # 编译所有预设平台
#   ./build.sh linux/arm64 windows/amd64   # 只编译指定平台
set -euo pipefail

APP=public-net-check
OUT=dist
VERSION="${VERSION:-dev}"   # 可用 VERSION=v1.0.0 ./build.sh 注入版本
mkdir -p "$OUT"

# 预设的目标平台（GOOS/GOARCH）
PRESETS=(
  linux/amd64
  linux/arm64
  linux/arm        # 树莓派等 32 位 ARM
  darwin/amd64     # Intel Mac
  darwin/arm64     # Apple Silicon
  windows/amd64
  windows/arm64
  freebsd/amd64
)

targets=("${@:-}")
if [ -z "${targets[*]}" ]; then
  targets=("${PRESETS[@]}")
fi

need_mac=0
for t in "${targets[@]}"; do
  os="${t%/*}"
  arch="${t#*/}"
  ext=""
  [ "$os" = "windows" ] && ext=".exe"
  [ "$os" = "darwin" ] && need_mac=1
  out="$OUT/${APP}_${os}_${arch}${ext}"
  echo "→ $t  =>  $out"
  # CGO_ENABLED=0 生成纯静态二进制，无 libc 依赖，便于跨发行版分发。
  CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" -o "$out" .
done

# macOS 双击启动器：Finder 不会直接运行裸二进制，需用 .command 脚本。
# 它自动挑选当前架构的二进制、去除下载隔离属性（绕过 Gatekeeper 拦截）后启动。
if [ "$need_mac" = "1" ]; then
  launcher="$OUT/启动检测-macOS.command"
  cat > "$launcher" <<'EOF'
#!/bin/bash
cd "$(dirname "$0")"
arch="$(uname -m | sed 's/x86_64/amd64/')"
bin="./public-net-check_darwin_${arch}"
chmod +x "$bin" 2>/dev/null
# 去除下载隔离属性，避免 Gatekeeper 拦截未签名程序
xattr -dr com.apple.quarantine "$bin" "$0" 2>/dev/null
"$bin"
EOF
  chmod +x "$launcher"
  echo "→ macOS 启动器  =>  $launcher"
fi

# 在 dist/ 生成「哪个平台用哪个文件」的说明
desc_for() {
  case "$1" in
    windows_amd64) echo "Windows（64位，绝大多数 Intel/AMD 电脑）" ;;
    windows_arm64) echo "Windows（ARM 设备，如 Surface Pro X）" ;;
    darwin_amd64)  echo "macOS（Intel 芯片）— 用启动器，无需直接运行" ;;
    darwin_arm64)  echo "macOS（Apple Silicon: M1/M2/M3/M4）— 用启动器，无需直接运行" ;;
    linux_amd64)   echo "Linux（64位 x86）" ;;
    linux_arm64)   echo "Linux（64位 ARM，如树莓派4/5 的64位系统）" ;;
    linux_arm)     echo "Linux（32位 ARM，老树莓派等）" ;;
    freebsd_amd64) echo "FreeBSD（64位 x86）" ;;
    *)             echo "$1" ;;
  esac
}

guide="$OUT/使用说明.txt"
{
  echo "================  公网环境检测工具 · 使用说明  ================"
  echo
  echo "功能：检测是否公网IP/NAT、端口外网可达性(含香港/中国大陆)、"
  echo "      上级路由器是否可控、到公网几跳、UPnP 自动映射。"
  echo "      运行后会自动打开浏览器展示结果，窗口不会闪退。"
  echo
  echo "【请按你的系统选择对应文件】"
  echo
  for f in "$OUT"/${APP}_*; do
    [ -e "$f" ] || continue
    base="$(basename "$f")"
    key="${base#${APP}_}"; key="${key%.exe}"
    printf "  %-36s %s\n" "$base" "$(desc_for "$key")"
  done
  echo
  echo "----------------------------------------------------------------"
  echo "■ Windows"
  echo "    双击  ${APP}_windows_amd64.exe   （ARM 设备用 _windows_arm64.exe）"
  echo "    会弹出终端窗口并自动打开浏览器；关闭窗口即结束程序。"
  echo
  echo "■ macOS"
  echo "    双击  启动检测-macOS.command"
  echo "    首次会被系统拦截：请「右键 →『打开』→ 再点『打开』」一次。"
  echo "    它会自动识别你的芯片(Intel/Apple Silicon)并启动，无需手动选文件。"
  echo
  echo "■ Linux"
  echo "    终端运行：  ./${APP}_linux_amd64"
  echo "    （ARM 设备换成 _linux_arm64 或 _linux_arm）"
  echo
  echo "----------------------------------------------------------------"
  echo "提示：若结果顶部出现「检测到 VPN/代理 TUN 环境」警告，"
  echo "      请关闭 TUN 或切换为「系统代理」模式后重测，"
  echo "      否则路由跟踪 / UPnP 结果不准。"
  echo "================================================================"
} > "$guide"
echo "→ 使用说明      =>  $guide"

echo "完成，产物在 $OUT/"
