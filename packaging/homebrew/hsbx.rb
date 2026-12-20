# Homebrew (Linux) formula template for hsbx, the Home Sandbox CLI. scripts/build-release.sh's tarball carries hsbx
# as a static x86_64 binary; fill @VERSION@, @URL@ (the release's home-sandbox-@VERSION@-linux-x86_64.tar.gz) and
# @SHA256@ (its line in the release's SHA256SUMS) when publishing a tap.
class Hsbx < Formula
  desc "CLI for Home Sandbox: Firecracker microVM sandboxes on your own Linux host"
  homepage "@HOMEPAGE@"
  url "@URL@"
  version "@VERSION@"
  sha256 "@SHA256@"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on arch: :x86_64
  depends_on :linux

  def install
    bin.install "bin/hsbx"
  end

  test do
    assert_match "hsbx", shell_output("#{bin}/hsbx --version")
  end
end
