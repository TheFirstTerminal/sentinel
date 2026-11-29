# Homebrew formula for Sentinel, updated by the release workflow.
#   brew tap thefirstterminal/sentinel https://github.com/TheFirstTerminal/sentinel
#   brew install sentinel
class Sentinel < Formula
  desc "Security gateway for web apps, APIs and AI endpoints that explains every decision"
  homepage "https://github.com/TheFirstTerminal/sentinel"
  version "0.20.0"
  license :cannot_represent # PolyForm Shield 1.0.0

  on_macos do
    on_arm do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.0/sentinel-0.20.0-darwin-arm64"
      sha256 "19dc6352d05a3ca118c562b47746b12da3fa7d0da11c91a11f6be8c812eb2def"
    end
    on_intel do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.0/sentinel-0.20.0-darwin-amd64"
      sha256 "d37d425540785bbe3dd3bfc12bf49ba76fae1498e705843f5b67742ab6cc71ff"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.0/sentinel-0.20.0-linux-arm64"
      sha256 "abdfff01e0aee5e6e6bd7cb001206bddf8950aaa8b6c3bb2ad8a0b86f37e08e1"
    end
    on_intel do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.0/sentinel-0.20.0-linux-amd64"
      sha256 "9a7cca01799dd713732713991378396820f4dfc01832a519af6512d328b28c27"
    end
  end

  def install
    bin.install Dir["sentinel-*"].first => "sentinel"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sentinel version")
  end
end
