import SwiftUI

/// Setup until it's done (UX §2), then the drop area (UX §3).
struct RootView: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Group {
            if let flow = model.setupFlow {
                SetupView(flow: flow)
            } else {
                MainView()
            }
        }
        .deleteAllDataAlert(model)
    }
}
