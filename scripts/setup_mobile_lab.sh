#!/bin/bash
# Emmu Mobile Dynamic Lab tooling installer
# Installs host-side ADB + Frida tooling for direct-device mobile pentesting.
# NOTE: this does not launch any emulator; attach a real device via `adb connect`
# or USB before using the mobile lab.

set -e

echo "[Emmu] Mobile lab tooling setup starting..."

########################################
# 1 Install dependencies
########################################

echo "Installing dependencies..."

apt-get update -qq
apt-get install -y \
adb \
python3-pip \
curl \
xz-utils \
jq \
wget \
--fix-missing

pip install --break-system-packages frida frida-tools

########################################
# 2 Verify ADB
########################################

echo "Checking ADB..."
adb kill-server
adb start-server
adb devices -l

########################################
# 3 Install Frida Server on the attached device
########################################

echo "Installing Frida server on the attached device..."

FRIDA_VERSION=$(curl -s https://api.github.com/repos/frida/frida/releases/latest | jq -r .tag_name)
FRIDA_VERSION=${FRIDA_VERSION#v}

echo "   -> Frida version: $FRIDA_VERSION"

wget -q --show-progress \
https://github.com/frida/frida/releases/download/$FRIDA_VERSION/frida-server-$FRIDA_VERSION-android-x86_64.xz \
-O frida-server.xz

unxz -f frida-server.xz

adb push frida-server /data/local/tmp/

adb shell chmod 755 /data/local/tmp/frida-server

########################################
# 4 Start Frida
########################################

echo "Starting Frida..."

adb shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"

########################################
# 5 Done
########################################

echo
echo "Mobile lab tooling READY"
echo "--------------------------------"
echo "Frida: running on the attached device"
echo
echo "Test commands:"
echo "adb devices"
echo "frida-ps -U"
echo "adb install target.apk"
