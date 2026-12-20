#!/bin/sh
# Offline only. Creates a new output directory, never pushes images.
set -eu
cd "$(dirname "$0")"
base=$(cd .. && pwd)
platform=${1:-linux-amd64}
case "$platform" in
  linux-amd64) target=x86_64-unknown-linux-musl ;;
  macos-amd64) target=x86_64-apple-darwin ;;
  macos-arm64) target=aarch64-apple-darwin ;;
  *) echo 'Expected linux-amd64, macos-amd64 or macos-arm64' >&2; exit 2 ;;
esac
libdir=$(rustc --print target-libdir --target "$target")
if ! ls "$libdir"/libstd-*.rlib >/dev/null 2>&1; then
  echo "Missing local Rust standard library for $target" >&2
  exit 3
fi
out=$(mktemp -d)
echo "Output directory: $out"
export RUSTFLAGS="--remap-path-prefix=$HOME=/build/home --remap-path-prefix=$base=/build/project --remap-path-prefix=$out=/build/output"
export CARGO_TARGET_DIR="$out/target" CARGO_NET_OFFLINE=true
if [ "$platform" = linux-amd64 ]; then
  host=$(rustc -vV | awk '/^host:/ {print $2}')
  linker="$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld"
  test -x "$linker" || { echo 'Missing rust-lld' >&2; exit 4; }
  export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$linker"
  export RUSTFLAGS="$RUSTFLAGS -C target-feature=+crt-static"
  rustc --edition=2021 --target "$target" -C linker="$linker" -C target-feature=+crt-static -C strip=symbols -O once.rs -o "$out/agent-once"
else
  rustc --edition=2021 --target "$target" -C strip=symbols -O once.rs -o "$out/agent-once"
fi
cargo build --manifest-path "$base/Cargo.toml" \
  --release --locked --offline --target "$target" --bin agent-demo
cp "$CARGO_TARGET_DIR/$target/release/agent-demo" "$out/agent-demo"
file "$out/agent-demo" "$out/agent-once"
if [ "$platform" = linux-amd64 ]; then
  for exe in "$out/agent-demo" "$out/agent-once"; do
    file "$exe" | grep -Eq 'ELF 64-bit.*x86-64.*(statically linked|static-pie linked)' || exit 5
  done
  mkdir "$out/context"
  mkdir "$out/context/profiles"
  cp -R "$base/examples/triage" "$base/examples/observer" "$out/context/profiles/"
  cp -R Dockerfile "$base/examples/fixtures" "$out/agent-demo" "$out/agent-once" "$out/context/"
  echo "Local Docker build context: $out/context"
  if [ "${BUILD_LOCAL_IMAGE:-0}" = 1 ]; then
    ctx=${LOCAL_DOCKER_CONTEXT:?Specify an existing local Docker context}
    case "$(docker context inspect "$ctx" --format '{{.Endpoints.docker.Host}}')" in
      unix://*) ;;
      *) echo "Expected a local Docker socket" >&2; exit 6 ;;
    esac
    docker --context "$ctx" build --pull=false --network=none --platform linux/amd64 \
      -t agent-once:local-amd64 "$out/context"
    docker --context "$ctx" image save -o "$out/agent-once-linux-amd64.tar" agent-once:local-amd64
  fi
fi
