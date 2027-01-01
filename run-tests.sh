#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

bash test/publicity_gate.sh

if [ ! -d node_modules ]; then
  npm ci
fi

if [ -z "${JAVA_HOME:-}" ]; then
  if [ -d /opt/homebrew/opt/openjdk@21 ]; then
    export JAVA_HOME=/opt/homebrew/opt/openjdk@21
  elif [ -d /opt/homebrew/opt/openjdk ]; then
    export JAVA_HOME=/opt/homebrew/opt/openjdk
  fi
fi

npx shadow-cljs compile node-test --config-merge '{:autorun false}'
exec node --enable-source-maps target/node-test.js
