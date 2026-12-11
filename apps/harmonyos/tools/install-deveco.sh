#!/usr/bin/env bash
set -euo pipefail

# Official Huawei Cloud mirror, DevEco CLI 5.1.0.840. Keep the app's compatibility floor separate.
url=https://repo.huaweicloud.com/harmonyos/ohpm/5.1.0/commandline-tools-linux-x64-5.1.0.840.zip
sha256=1dcefa4741dc289277560b2802040e0c45b433898d8db453d711d5376e0478f1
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
  compile_sdk=$(jq -er '.data | select(.releaseType == "Release")
    | (.platformVersion | tostring) as $version | (.apiVersion | tonumber) as $api
    | select(($version | test("^5\\.1\\.[0-9]+$")) and $api >= 12)
    | "\($version)(\($api))"' "$kit/sdk/default/sdk-pkg.json")
  printf '%s\n' "DEVECO_SDK_HOME=$kit/sdk" "DEVECO_NODE_HOME=$kit/tool/node" \
    "DEVECO_OHPM=$kit/bin/ohpm" "DEVECO_HVIGOR=$kit/bin/hvigorw" "HARMONY_COMPILE_SDK=$compile_sdk" >> "$GITHUB_ENV"
  printf 'DevEco compilation SDK: %s\n' "$compile_sdk"
  printf '%s\n' "$kit/bin" "$kit/tool/node/bin" >> "$GITHUB_PATH"
fi
test -s "$sign_tool"
printf '%s\n' "HAP_SIGN_TOOL=$sign_tool" >> "$GITHUB_ENV"
