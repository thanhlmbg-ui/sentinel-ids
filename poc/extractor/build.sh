#!/usr/bin/env bash
# Biên dịch bộ trích xuất bằng JDK 8 portable trong poc/tools (không dùng Gradle/Maven, không quyền admin).
set -euo pipefail; cd "$(dirname "$0")"
JB=$(ls -d ../tools/jdk8/*/bin | head -1); CP=../tools/commons-math3-3.5.jar
rm -rf build; mkdir -p build/classes
find src upstream_a26aae2 -name '*.java' > build/sources.txt
"$JB/javac.exe" -nowarn -encoding UTF-8 -source 1.8 -target 1.8 -cp "$CP" -d build/classes @build/sources.txt
"$JB/jar.exe" cf build/flow-extractor.jar -C build/classes .
echo "OK $(wc -c < build/flow-extractor.jar) bytes"
