#import <React/RCTBridgeModule.h>

@interface RCT_EXTERN_REMAP_MODULE(NativeAppArmorX, AppArmorXReactNative, NSObject)

RCT_EXTERN_METHOD(initialize:(NSDictionary *)config
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(scanPosture:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(applySignedPinManifest:(NSString *)envelopeBase64
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(applySignedPolicy:(NSString *)envelopeBase64
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(refreshPins:(BOOL)force
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(installPinnedNetworking:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(ensureKeyPair:(NSString *)alias
                  protection:(NSString *)protection
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(signWithVault:(NSString *)alias
                  payloadBase64:(NSString *)payloadBase64
                  promptTitle:(NSString * _Nullable)promptTitle
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(encryptWithVault:(NSString *)alias
                  plaintextBase64:(NSString *)plaintextBase64
                  associatedDataBase64:(NSString * _Nullable)associatedDataBase64
                  protection:(NSString *)protection
                  promptTitle:(NSString * _Nullable)promptTitle
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(decryptWithVault:(NSString *)alias
                  ciphertextBase64:(NSString *)ciphertextBase64
                  associatedDataBase64:(NSString * _Nullable)associatedDataBase64
                  promptTitle:(NSString * _Nullable)promptTitle
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(attestRequest:(NSString *)method
                  canonicalPathWithQuery:(NSString *)canonicalPathWithQuery
                  bodyBase64:(NSString *)bodyBase64
                  epochSeconds:(nonnull NSNumber *)epochSeconds
                  nonceUuid:(NSString *)nonceUuid
                  resolver:(RCTPromiseResolveBlock)resolve
                  rejecter:(RCTPromiseRejectBlock)reject)

+ (BOOL)requiresMainQueueSetup
{
  return NO;
}

@end
