#!/bin/bash
# Emmu Mobile Dynamic Lab (WSL Compatible)
# Android Emulator + Frida

set -e

echo "🚀 [Emmu] Mobile Lab Setup Starting..."

########################################
# 1 Install dependencies
########################################

echo "📦 Installing dependencies..."

apt-get update -qq
apt-get install -y \
docker.io \
adb \
python3-pip \
curl \
xz-utils \
jq \
wget \
--fix-missing

pip install --break-system-packages frida frida-tools

########################################
# 2 Start Docker
########################################

echo "🐳 Starting Docker..."

service docker start || true

########################################
# 3 Remove previous emulator
########################################

echo "🧹 Cleaning previous environment..."

docker rm -f android_emulator 2>/dev/null || true

########################################
# 4 Launch Android Emulator Container
########################################

echo "🤖 Launching Android Emulator..."

docker run -d \
--name android_emulator \
--privileged \
-p 5555:5555 \
-p 8554:8554 \
us-docker.pkg.dev/android-emulator-268719/images/30-google-x64:latest

echo "⏳ Waiting for emulator to boot..."

sleep 25

########################################
# 5 Connect ADB
########################################

echo "🔌 Connecting ADB..."

adb kill-server
adb start-server
adb connect 127.0.0.1:5555

echo "⏳ Waiting for Android boot..."

BOOT_STATUS=""

for i in {1..40}
do
BOOT_STATUS=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')

if [ "$BOOT_STATUS" = "1" ]; then
echo "✅ Android booted"
break
fi

echo "   -> Booting... ($i)"
sleep 5
done

adb devices

########################################
# 6 Install Frida Server
########################################

echo "🧠 Installing Frida server..."

FRIDA_VERSION=$(curl -s https://api.github.com/repos/frida/frida/releases/latest | jq -r .tag_name)
FRIDA_VERSION=${FRIDA_VERSION#v}

echo "   -> Frida version: $FRIDA_VERSION"

wget -q --show-progress \
https://github.com/frida/frida/releases/download/$FRIDA_VERSION/frida-server-$FRIDA_VERSION-android-x86_64.xz \
-O frida-server.xz

unxz frida-server.xz

adb push frida-server /data/local/tmp/

adb shell chmod 755 /data/local/tmp/frida-server

########################################
# 7 Start Frida
########################################

echo "🔥 Starting Frida..."

adb shell "nohup /data/local/tmp/frida-server >/dev/null 2>&1 &"

########################################
# 8 Done
########################################

echo
echo "✅ Mobile Lab READY"
echo "--------------------------------"
echo "Device: 127.0.0.1:5555"
echo "Frida: running"
echo
echo "Test commands:"
echo "adb devices"
echo "frida-ps -U"
echo "adb install target.apk"
