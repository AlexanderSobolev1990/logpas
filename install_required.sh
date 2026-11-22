#!/usr/bin/env bash
set -euo pipefail

sudo apt-get install -y \
    build-essential \
    cmake \
    pkg-config \
    libsodium-dev \
    libssl-dev \
    libboost-program-options-dev

if ! command -v xclip >/dev/null 2>&1 &&
   ! command -v xsel >/dev/null 2>&1; then
    sudo apt-get install -y xclip ||
    sudo apt-get install -y xsel ||
    echo "warning: install xclip or xsel manually for X11/XWayland --cp/--cl"
fi

if [[ -n "${WAYLAND_DISPLAY:-}" ]]; then
    sudo apt-get install -y libwayland-client0 ||
    echo "warning: install libwayland-client0 manually for native Wayland --cp/--cl"
fi
