Pod::Spec.new do |s|
  s.name         = "AppArmorXReactNative"
  s.version      = "2.0.0"
  s.summary      = "AppArmorX Zero-Trust Mobile Security SDK for React Native iOS"
  s.homepage     = "https://apparmorx.com"
  s.license      = "Apache-2.0"
  s.author       = { "Shushant Tiwari" => "shushant@apparmorx.com" }
  s.platforms    = { :ios => "15.0" }
  s.swift_version = "5.9"
  s.source       = { :git => "https://github.com/dev-shushant/security-gradle.git", :tag => "v2.0.0" }
  s.source_files = "**/*.{h,m,mm,swift}"
  s.requires_arc = true

  s.dependency "React-Core"
  s.dependency "AppArmorX", "~> 2.0"
end
