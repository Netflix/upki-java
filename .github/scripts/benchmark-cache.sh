#!/usr/bin/env bash
# Copyright 2026 Netflix, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
# in compliance with the License. You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software distributed under the License
# is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
# or implied. See the License for the specific language governing permissions and limitations under
# the License.

set -euo pipefail

if (( $# < 9 )); then
  printf 'Usage: bash %s artifact.jar cache-directory chain.pem outcome phase threads warmup-ms measurement-ms label [JVM options...]\n' "$0" >&2
  exit 2
fi

artifact=$1
arguments=("${@:2:8}")
shift 9
mkdir -p build/cache-profile
classes=$(mktemp -d "$PWD/build/cache-profile/classes.XXXXXX")
trap 'rm -rf "$classes"' EXIT
javac --release 8 -Xlint:-options -cp "$artifact" -d "$classes" \
  src/com.netflix.security.upki.test/com/netflix/security/upki/test/CachePerformanceProbe.java
java -Xms512m -Xmx512m "$@" -cp "$artifact:$classes" com.netflix.security.upki.test.CachePerformanceProbe "${arguments[@]}"
