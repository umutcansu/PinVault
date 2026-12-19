import React
import React_RCTAppDelegate
import UIKit

/// iOS 27 SDK ile derlenen uygulamalar UIScene yaşam döngüsünü kullanmak zorunda:
/// sahne bildirmeyen uygulamayı UIKit açılışta durdurur. Pencere ve React Native
/// kök görünümü burada, sahne bağlanınca kurulur (RN 0.88 şablonunun
/// SceneDelegate'i gibi; 0.87'de `connectionOptions` alan giriş yok, bu yüzden
/// AppDelegate'in fabrikası `in: window` ile çağrılır).
///
/// Örnek uygulama URL şeması bildirmiyor; bu yüzden RCTLinkingManager'a sahne
/// URL'si iletilmiyor (bağlantılar uygulamaya yapıştırılarak veriliyor).
class SceneDelegate: UIResponder, UIWindowSceneDelegate {
  var window: UIWindow?

  /// Uygulama arka plana geçerken ekranın üstüne konan bulanık katman: iOS'un
  /// uygulama değiştiricide gösterdiği anlık görüntüde kimlik ve vault içeriği
  /// görünmez (Android'deki FLAG_SECURE'un karşılığı).
  private var privacyCover: UIView?

  func scene(
    _ scene: UIScene,
    willConnectTo session: UISceneSession,
    options connectionOptions: UIScene.ConnectionOptions
  ) {
    guard let windowScene = scene as? UIWindowScene,
          let appDelegate = UIApplication.shared.delegate as? AppDelegate else { return }

    let window = UIWindow(windowScene: windowScene)
    self.window = window
    appDelegate.reactNativeFactory?.startReactNative(
      withModuleName: "SampleClientRN",
      in: window,
      launchOptions: nil
    )
  }

  func sceneWillResignActive(_ scene: UIScene) {
    guard privacyCover == nil, let window else { return }
    let cover = UIVisualEffectView(effect: UIBlurEffect(style: .systemMaterial))
    cover.frame = window.bounds
    cover.autoresizingMask = [.flexibleWidth, .flexibleHeight]
    window.addSubview(cover)
    privacyCover = cover
  }

  func sceneDidBecomeActive(_ scene: UIScene) {
    privacyCover?.removeFromSuperview()
    privacyCover = nil
  }
}
