// Host app for the tests of this folder: they need an app (signed ad hoc) for
// the simulator's Keychain, where PinVault keeps its store.
import SwiftUI

@main
struct NetworkLibrariesDemoApp: App {
    var body: some Scene {
        WindowGroup { Text("PinVault network libraries") }
    }
}
