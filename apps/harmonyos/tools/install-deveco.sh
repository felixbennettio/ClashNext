#!/usr/bin/env bash
set -euo pipefail

# Official Huawei Cloud mirror, DevEco CLI 5.0.3.906 with HarmonyOS SDK API 12.
url=https://repo.huaweicloud.com/harmonyos/ohpm/5.0.3/commandline-tools-linux-x64-5.0.3.906.zip
sha256=c6fe61299e1b05e4023e643a319ee74c3eb369af7edecd5c3f1795b16f9db6af
root="${RUNNER_TEMP:?}/deveco"
archive="$root.zip"
trap 'rm -f -- "$archive"' EXIT
curl --fail --silent --show-error --location --retry 3 --proto '=https' --proto-redir '=https' -o "$archive" "$url"
printf '%s  %s\n' "$sha256" "$archive" | sha256sum --check

kit="$root/command-line-tools"
sign_tool="$kit/sdk/default/openharmony/toolchains/lib/hap-sign-tool.jar"
if [[ ${1:-} == --sign-only ]]; then
  unzip -q "$archive" 'command-line-tools/sdk/default/openharmony/toolchains/lib/*' -d "$root"
else
  unzip -q "$archive" -d "$root"
  test -x "$kit/bin/ohpm"
  test -x "$kit/bin/hvigorw"
  test -x "$kit/tool/node/bin/node"
  jq -e '.data.apiVersion == "12" and .data.version == "5.0.0.71"' "$kit/sdk/default/sdk-pkg.json" >/dev/null
  printf '%s\n' "DEVECO_SDK_HOME=$kit/sdk" "DEVECO_NODE_HOME=$kit/tool/node" \
    "DEVECO_OHPM=$kit/bin/ohpm" "DEVECO_HVIGOR=$kit/bin/hvigorw" >> "$GITHUB_ENV"
  printf '%s\n' "$kit/bin" "$kit/tool/node/bin" >> "$GITHUB_PATH"
fi
test -s "$sign_tool"
printf '%s\n' "HAP_SIGN_TOOL=$sign_tool" >> "$GITHUB_ENV"
