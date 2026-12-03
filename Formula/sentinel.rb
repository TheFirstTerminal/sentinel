# Homebrew formula for Sentinel, updated by the release workflow.
#   brew tap thefirstterminal/sentinel https://github.com/TheFirstTerminal/sentinel
#   brew install sentinel
class Sentinel < Formula
  desc "Security gateway for web apps, APIs and AI endpoints that explains every decision"
  homepage "https://github.com/TheFirstTerminal/sentinel"
  version "0.20.1"
  license :cannot_represent # PolyForm Shield 1.0.0

  on_macos do
    on_arm do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.1/sentinel-0.20.1-darwin-arm64"
      sha256 "1ee644e9344756c9b43442e9f0b7d002ad72cf38296b716e2cd21185d6c07016"
    end
    on_intel do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.1/sentinel-0.20.1-darwin-amd64"
      sha256 "51292e41b7ec61774bb27247c90008e181b3f222186e21e0c1a1b24542af99af"
    end
  end
  on_linux do
    on_arm do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.1/sentinel-0.20.1-linux-arm64"
      sha256 "fbfdd31529c8603fe4899007c8d55e5a36ed2545fb573a284ba706d1f0ba5aeb"
    end
    on_intel do
      url "https://github.com/TheFirstTerminal/sentinel/releases/download/v0.20.1/sentinel-0.20.1-linux-amd64"
      sha256 "8b3fe0e0d47fbaadcfd2b998c19959a067bc3bb621c2dd19518e73909aeded8b"
    end
  end

  def install
    bin.install Dir["sentinel-*"].first => "sentinel"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/sentinel version")
  end
end
