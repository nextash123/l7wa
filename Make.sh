#!/bin/bash
set -e
export THEOS="${THEOS:-$HOME/theos}"
make clean package -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
