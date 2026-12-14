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

if [[ $# != 2 ]]; then
  printf 'Usage: UPKI_TEST_JAVA_HOME=/path/to/jdk bash %s artifact.jar java-major-version\n' "$0" >&2
  exit 2
fi

artifact=$1
major=$2
runtime=${UPKI_TEST_JAVA_HOME:?Set UPKI_TEST_JAVA_HOME to the compatibility JDK}
sources=src/com.netflix.security.upki.test/com/netflix/security/upki/test
package=com.netflix.security.upki.test
mkdir -p build
work=$(mktemp -d "$PWD/build/artifact-probes.XXXXXX")
mkdir "$work/classes" "$work/empty"

# Compile against the delivered JAR, not Ja's development module or test-patched classes.
javac --release 8 -cp "$artifact" -d "$work/classes" \
  "$sources/CertificateFixture.java" \
  "$sources/CacheFixture.java" \
  "$sources/ProviderTlsFixture.java" \
  "$sources/UpkiProviderProbe.java" \
  "$sources/ProviderConfigurationProbe.java" \
  "$sources/InstalledResumptionProbe.java" \
  "$sources/CacheMemoryProbe.java"
classpath="$artifact:$work/classes"

for scenario in install https https-closed https-missing-ignore https-missing-warn https-missing-fail https-disabled delegation late layering transport-errors; do
  timeout 60s "$runtime/bin/java" -cp "$classpath" "$package.UpkiProviderProbe" "$scenario"
done
for transport in socket engine; do
  for state in normal missing-state; do
    timeout 60s "$runtime/bin/java" -cp "$classpath" "$package.InstalledResumptionProbe" "$transport" "$state"
  done
done
for scenario in defaults properties static static-invalid; do
  cache="$work/cache-$scenario"
  mkdir "$cache"
  timeout 60s "$runtime/bin/java" -cp "$classpath" "$package.ProviderConfigurationProbe" "$scenario" "$cache"
done

# The earlier fixture agent supplies security properties; the production JAR must install itself.
printf 'Manifest-Version: 1.0\nPremain-Class: %s.ProviderConfigurationProbe$SettingsAgent\n\n' "$package" > "$work/settings.mf"
jar --create --file "$work/settings.jar" --manifest "$work/settings.mf" -C "$work/empty" .
for scenario in agent agent-static; do
  cache="$work/cache-$scenario"
  mkdir "$cache"
  settings=valid
  if [[ "$scenario" == agent-static ]]; then
    settings=static
  fi
  timeout 60s "$runtime/bin/java" -cp "$classpath" \
    "-Dtest.upki.cache=$cache" "-javaagent:$work/settings.jar=$settings" "-javaagent:$artifact" \
    "$package.ProviderConfigurationProbe" "$scenario" "$cache"
done

for scenario in valid corrupt metadata wide exceptions matching-exceptions issuers; do
  timeout 60s "$runtime/bin/java" -Xmx32m -cp "$classpath" "$package.CacheMemoryProbe" "$scenario"
done

if (( major >= 11 )); then
  javac --release 11 -cp "$classpath" -d "$work/classes" "$sources/HttpClientProbe.java"
  for transport in sync async; do
    for scenario in open closed missing-ignore missing-fail disabled late; do
      timeout 60s "$runtime/bin/java" -cp "$classpath" "$package.HttpClientProbe" "$transport" "$scenario"
    done
  done
fi
