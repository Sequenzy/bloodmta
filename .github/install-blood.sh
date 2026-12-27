#!/bin/sh
# Linux only. Install in a fresh directory under the ignored build tree.
set -eu
case "$(uname -sm)" in
  'Linux aarch64') arch=arm64
    digest=d91624e00ac7560d213b17b6e0e44bd147710971a15a4fbd6985bf6efb506d7e ;;
  'Linux x86_64') arch=x86_64
    digest=22bc7b4896607dfc0d69dab91db54416b94367b81646e77d12054f682866ec9a ;;
  *) echo 'Expected Linux on arm64 or x86-64' >&2; exit 1 ;;
esac
mkdir -p .blood
dir=$(mktemp -d .blood/install.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
curl -fsSL "https://github.com/anomalyco/blood/releases/download/v0.0.23/blood-0.0.23-linux-$arch.tar.gz" -o "$dir/blood.tar.gz"
echo "$digest  $dir/blood.tar.gz" | sha256sum -c -
mkdir "$dir/bin"
tar -xzf "$dir/blood.tar.gz" -C "$dir/bin"
mv -T "$dir/bin" .blood/toolchain
