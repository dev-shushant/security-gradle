Pod::Spec.new do |s|
  s.name                = "AppArmorX"
  s.version             = "2.0.0"
  s.summary             = "AppArmorX Zero-Trust Mobile Security SDK for Apple platforms"
  s.homepage            = "https://apparmorx.com"
  s.license             = { :type => "Apache-2.0", :file => "../../LICENSE" }
  s.author              = { "Shushant Tiwari" => "shushant@apparmorx.com" }
  s.platforms           = { :ios => "15.0" }
  s.swift_version       = "5.9"
  s.source              = { :git => "https://github.com/dev-shushant/security-gradle.git", :tag => "v2.0.0" }
  s.source_files        = "Sources/AppArmorX/**/*.swift"
  s.vendored_frameworks = "build/XCFrameworks/release/AppArmorXCore.xcframework"
  s.frameworks          = "Security", "LocalAuthentication", "DeviceCheck", "UIKit", "Foundation"
  s.requires_arc        = true
end
