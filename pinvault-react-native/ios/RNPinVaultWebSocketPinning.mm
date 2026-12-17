// RNPinVaultWebSocketPinning — React Native's WebSocket through PinVault's
// pins on iOS.
//
// RCTWebSocketModule opens every socket with SocketRocket (SRWebSocket on
// CFStream), outside URLSession, so the URLRequestHandler never sees it. Every
// SRWebSocket initializer ends in -initWithURLRequest:protocols:securityPolicy:
// (SocketRocket 0.7.x, SRWebSocket.m). This file replaces that method at load:
// a socket to a wss / https URL (SocketRocket's SRURLRequiresSSL) always gets a
// policy that asks PinVault, whatever policy its creator passed.
//
// RCTSetCustomSRWebSocketProvider is not used: its block gets only the
// request, so the subprotocols RN hands the initializer (graphql-ws, MQTT,
// STOMP) would be lost, and a provider set later by another library would
// replace ours without a trace.
//
// SocketRocket checks the server trust in -stream:handleEvent: before it
// writes the upgrade request: a refused chain sends no header and no cookie.
//
// The policy is a runtime subclass of SRSecurityPolicy, so the plugin needs
// neither SocketRocket's headers nor a link to it: no chain validation in the
// stream (pins replace CA trust, as in every PinVault session), the TLS 1.2
// floor of SocketRocket's default, and -evaluateServerTrust:forDomain: →
// PinVault for the host and port of the socket's own URL.
//
// A release build refuses every socket SocketRocket would open without TLS
// (ws, http) before it connects — Android's rule, "CLEARTEXT communication
// not enabled for client" (the decision and the error: Swift,
// RNPinVaultReactNetworking webSocketRefusal:). The initializer marks such a
// socket and -open, replaced as well, fails it through SocketRocket's own
// -_failWithError: (the path its -open takes for an empty URL): RN's
// delegate hears webSocket:didFailWithError: → JS `onerror` / `onclose`, and
// no TCP connection is made. Without -_failWithError: the socket never opens.
//
// A TLS socket whose request sets Host, PinVault-Token or PinVault-Proof is
// refused the same way, in every build (RNPinVaultReactNetworking
// webSocketHeaderRefusal:): SocketRocket's SRHTTPConnectMessageCreate writes
// Host from the URL and THEN every header field of the request over it, so a
// Host from JS went out on the connection pinned for the URL's host, with
// that host's cookies and attestation token (review 2026-12-17, F1).
#import "RNPinVaultWebSocketPinning.h"

#import <Security/Security.h>
#import <objc/runtime.h>
#import <os/lock.h>

#if __has_include(<RNPinVault/RNPinVault-Swift.h>)
#import <RNPinVault/RNPinVault-Swift.h>
#else
#import "RNPinVault-Swift.h"
#endif

typedef id (*RNPVSocketInit)(id, SEL, NSURLRequest *, NSArray *, id);
typedef void (*RNPVSocketOpen)(id, SEL);
typedef void (*RNPVSocketFail)(id, SEL, NSError *);

static os_unfair_lock gLock = OS_UNFAIR_LOCK_INIT;
static RNPVSocketInit gOriginalInit = NULL;
static RNPVSocketOpen gOriginalOpen = NULL;
static Class gPolicyClass = Nil;
static char kHostKey;
static char kPortKey;
static char kRefusalKey;

static NSString *const kSocketClass = @"SRWebSocket";
static NSString *const kPolicyClass = @"SRSecurityPolicy";
static NSString *const kInitSelector = @"initWithURLRequest:protocols:securityPolicy:";
static NSString *const kOpenSelector = @"open";
static NSString *const kFailSelector = @"_failWithError:";
static NSString *const kUpdateSelector = @"updateSecurityOptionsInStream:";
static NSString *const kEvaluateSelector = @"evaluateServerTrust:forDomain:";

// SocketRocket's SRURLRequiresSSL.
static BOOL RequiresTLS(NSURL *url)
{
  NSString *scheme = url.scheme.lowercaseString;
  return [scheme isEqualToString:@"wss"] || [scheme isEqualToString:@"https"];
}

static void PinnedUpdateSecurityOptions(id self, SEL _cmd, NSStream *stream)
{
  [stream setProperty:(__bridge id)CFSTR("kCFStreamSocketSecurityLevelTLSv1_2")
               forKey:(__bridge NSString *)kCFStreamPropertySocketSecurityLevel];
  [stream setProperty:@{(__bridge NSString *)kCFStreamSSLValidatesCertificateChain : @NO}
               forKey:(__bridge NSString *)kCFStreamPropertySSLSettings];
}

static BOOL PinnedEvaluateServerTrust(id self, SEL _cmd, SecTrustRef trust, NSString *domain)
{
  NSString *host = objc_getAssociatedObject(self, &kHostKey);
  NSNumber *port = objc_getAssociatedObject(self, &kPortKey);
  if (trust == NULL || host.length == 0 || port == nil) {
    return NO;
  }
  return [RNPinVaultReactNetworking acceptsWebSocketTrust:trust host:host port:port.integerValue];
}

// The policy class, made once; Nil when SocketRocket's is missing or has another shape.
static Class PolicyClass(void)
{
  static dispatch_once_t once;
  dispatch_once(&once, ^{
    Class base = NSClassFromString(kPolicyClass);
    SEL update = NSSelectorFromString(kUpdateSelector);
    SEL evaluate = NSSelectorFromString(kEvaluateSelector);
    Method baseUpdate = base ? class_getInstanceMethod(base, update) : NULL;
    Method baseEvaluate = base ? class_getInstanceMethod(base, evaluate) : NULL;
    if (baseUpdate == NULL || baseEvaluate == NULL) {
      return;
    }
    Class sub = objc_allocateClassPair(base, "RNPinVaultSRSecurityPolicy", 0);
    if (sub == Nil) {
      return;
    }
    class_addMethod(sub, update, (IMP)PinnedUpdateSecurityOptions, method_getTypeEncoding(baseUpdate));
    class_addMethod(sub, evaluate, (IMP)PinnedEvaluateServerTrust, method_getTypeEncoding(baseEvaluate));
    objc_registerClassPair(sub);
    gPolicyClass = sub;
  });
  return gPolicyClass;
}

// A policy for one socket: the host and port SocketRocket connects to (port 0 → 443, as SRProxyConnect).
static id PolicyFor(NSURL *url)
{
  Class cls = PolicyClass();
  if (cls == Nil) {
    return nil; // SocketRocket asks nil, which answers NO: refused.
  }
  id policy = [[cls alloc] init];
  NSUInteger port = url.port.unsignedIntValue;
  objc_setAssociatedObject(policy, &kHostKey, url.host, OBJC_ASSOCIATION_COPY_NONATOMIC);
  objc_setAssociatedObject(policy, &kPortKey, @(port == 0 ? 443 : port), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
  return policy;
}

// The upgrade request with the attestation headers of a wss socket to a token
// host (SocketRocket sends the request's header fields in the upgrade). Only
// the library sets them. A request that sets them itself, or Host, never gets
// here (PinnedInit refuses it); they are dropped all the same, so that a
// request that got past that check could still not put them on the wire.
static NSURLRequest *WithAttestationHeaders(NSURLRequest *request)
{
  BOOL callerSet = [request valueForHTTPHeaderField:@"PinVault-Token"] != nil ||
                   [request valueForHTTPHeaderField:@"PinVault-Proof"] != nil ||
                   [request valueForHTTPHeaderField:@"Host"] != nil;
  NSDictionary<NSString *, NSString *> *headers = [request.URL.scheme.lowercaseString isEqualToString:@"wss"]
      ? [RNPinVaultReactNetworking webSocketUpgradeHeaders:request.URL]
      : @{};
  if (headers.count == 0 && !callerSet) {
    return request;
  }
  NSMutableURLRequest *copy = [request mutableCopy];
  [copy setValue:nil forHTTPHeaderField:@"PinVault-Token"];
  [copy setValue:nil forHTTPHeaderField:@"PinVault-Proof"];
  [copy setValue:nil forHTTPHeaderField:@"Host"];
  [headers enumerateKeysAndObjectsUsingBlock:^(NSString *name, NSString *value, BOOL *stop) {
    [copy setValue:value forHTTPHeaderField:name];
  }];
  return copy;
}

static id PinnedInit(id self, SEL _cmd, NSURLRequest *request, NSArray *protocols, id securityPolicy)
{
  NSError *refusal = nil;
  if (RequiresTLS(request.URL)) {
    securityPolicy = PolicyFor(request.URL);
    // Before the library's own headers are added: they would read as the caller's.
    refusal = [RNPinVaultReactNetworking webSocketHeaderRefusal:request];
    if (refusal == nil) {
      request = WithAttestationHeaders(request);
    }
  } else {
    refusal = [RNPinVaultReactNetworking webSocketRefusal:request.URL];
  }
  id socket = gOriginalInit(self, _cmd, request, protocols, securityPolicy);
  if (refusal != nil && socket != nil) {
    objc_setAssociatedObject(socket, &kRefusalKey, refusal, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
  }
  return socket;
}

// A refused socket (cleartext in a release build, or a header JS may not set) fails instead of connecting.
static void PinnedOpen(id self, SEL _cmd)
{
  NSError *refusal = objc_getAssociatedObject(self, &kRefusalKey);
  if (refusal == nil) {
    gOriginalOpen(self, _cmd);
    return;
  }
  NSLog(@"PinVault: WebSocket refused (%@)", refusal.localizedDescription);
  SEL fail = NSSelectorFromString(kFailSelector);
  if ([self respondsToSelector:fail]) {
    ((RNPVSocketFail)[self methodForSelector:fail])(self, fail, refusal);
  }
}

static Method SocketMethod(NSString *selector)
{
  Class socket = NSClassFromString(kSocketClass);
  return socket ? class_getInstanceMethod(socket, NSSelectorFromString(selector)) : NULL;
}

// Info.plist PinVaultPinReactNativeNetworking = NO: the native opt-out of the https handler covers this too.
static BOOL Enabled(void)
{
  id value = [NSBundle.mainBundle objectForInfoDictionaryKey:@"PinVaultPinReactNativeNetworking"];
  return ![value respondsToSelector:@selector(boolValue)] || [value boolValue];
}

@implementation RNPinVaultWebSocketPinning

+ (void)load
{
  [self install];
}

+ (BOOL)install
{
  if (!Enabled()) {
    return NO;
  }
  os_unfair_lock_lock(&gLock);
  BOOL installed = NO;
  Method method = SocketMethod(kInitSelector);
  Method open = SocketMethod(kOpenSelector);
  if (method != NULL && open != NULL && gOriginalInit != NULL) {
    installed = method_getImplementation(method) == (IMP)PinnedInit &&
                method_getImplementation(open) == (IMP)PinnedOpen;
  } else if (method != NULL && open != NULL && PolicyClass() != Nil &&
             strcmp(method_getTypeEncoding(method) ?: "", "@40@0:8@16@24@32") == 0 &&
             strcmp(method_getTypeEncoding(open) ?: "", "v16@0:8") == 0) {
    // -open first: a socket the initializer marks must never meet the original -open.
    gOriginalOpen = (RNPVSocketOpen)method_getImplementation(open);
    method_setImplementation(open, (IMP)PinnedOpen);
    gOriginalInit = (RNPVSocketInit)method_getImplementation(method);
    method_setImplementation(method, (IMP)PinnedInit);
    installed = YES;
  }
  os_unfair_lock_unlock(&gLock);
  return installed;
}

+ (BOOL)isPinned
{
  if (NSClassFromString(kSocketClass) == Nil) {
    return YES; // No SocketRocket: React Native has no WebSocket to pin.
  }
  return [self install];
}

@end
