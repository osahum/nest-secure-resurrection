import NestGuardCore
import SwiftUI

enum GuardTab: Hashable {
    case home, activity, people, settings
}

@main
struct NestSecureApp: App {
    @State private var store = GuardAppStore()
    @State private var selectedTab: GuardTab = .home
    @State private var activityFilterDeviceId: String?
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootTabView(
                store: store,
                selectedTab: $selectedTab,
                activityFilterDeviceId: $activityFilterDeviceId
            )
            .onAppear {
                AlarmAlertManager.requestAuthorization()
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase == .active {
                    store.onForeground()
                } else if newPhase == .background {
                    store.onBackground()
                }
            }
        }
    }
}

struct RootTabView: View {
    @Bindable var store: GuardAppStore
    @Binding var selectedTab: GuardTab
    @Binding var activityFilterDeviceId: String?

    var body: some View {
        TabView(selection: $selectedTab) {
            HomeView(
                store: store,
                onOpenActivityForDevice: { deviceId in
                    activityFilterDeviceId = deviceId
                    selectedTab = .activity
                },
                onOpenSettings: {
                    selectedTab = .settings
                }
            )
            .tabItem {
                Label("Home", systemImage: "shield.fill")
            }
            .tag(GuardTab.home)

            ActivityView(store: store, deviceFilter: $activityFilterDeviceId)
                .tabItem {
                    Label("Activity", systemImage: "clock.arrow.circlepath")
                }
                .tag(GuardTab.activity)

            PeopleView(store: store)
                .tabItem {
                    Label("People", systemImage: "person.2.fill")
                }
                .tag(GuardTab.people)

            SettingsView(store: store)
                .tabItem {
                    Label("Settings", systemImage: "gearshape.fill")
                }
                .tag(GuardTab.settings)
        }
        .sheet(isPresented: Binding(
            get: { store.isPinSheetPresented },
            set: { if !$0 { store.dismissPinSheet() } }
        )) {
            PinPadSheet(
                title: pinSheetTitle,
                subtitle: pinSheetSubtitle,
                busy: store.commandBusy,
                errorMessage: store.pinSheetError,
                onSubmit: { pin in
                    Task { await store.submitPin(pin) }
                },
                onCancel: {
                    store.dismissPinSheet()
                }
            )
            .presentationDetents(UIScreen.main.bounds.height <= 700 ? [.large] : [.medium, .large])
            .presentationDragIndicator(.visible)
        }
        .fullScreenCover(item: Binding(
            get: { store.activeAlarmBanner.map(IdentifiableAlarm.init) },
            set: { if $0 == nil { store.activeAlarmBanner = nil } }
        )) { item in
            AlarmOverlayView(
                payload: item.payload,
                status: store.status,
                nowMs: store.nowMs,
                onDisarm: {
                    store.activeAlarmBanner = nil
                    if store.status.panicState == .alarming {
                        store.requestEndPanic()
                    } else {
                        store.requestArm(.disarmed)
                    }
                },
                onDismiss: {
                    store.activeAlarmBanner = nil
                }
            )
        }
    }

    private var pinSheetTitle: String {
        if store.pinSheetEndPanic { return "End Panic Alarm" }
        switch store.pinSheetMode {
        case .disarmed: return "Disarm Nest Guard"
        case .homeAndGuarding: return "Arm Home & Guarding"
        case .awayAndGuarding: return "Arm Away & Guarding"
        case nil: return "Enter Passcode"
        }
    }

    private var pinSheetSubtitle: String {
        if store.pinSheetEndPanic { return "Enter a valid keypad passcode to silence the panic alarm." }
        if store.pinSheetMode == .disarmed { return "Enter your keypad passcode to turn off the alarm." }
        return "Passcode required before arming."
    }
}

private struct IdentifiableAlarm: Identifiable {
    let id = UUID()
    let payload: AlarmPayload
}

struct AlarmOverlayView: View {
    let payload: AlarmPayload
    let status: GuardStatus
    let nowMs: Int64
    let onDisarm: () -> Void
    let onDismiss: () -> Void

    private var isPreAlarm: Bool {
        payload.level.uppercased() == "PREALARMING"
    }

    var body: some View {
        ZStack {
            (isPreAlarm ? Color.orange : Color.red)
                .ignoresSafeArea()

            VStack(spacing: 18) {
                Spacer()
                Image(systemName: isPreAlarm ? "timer" : "exclamationmark.triangle.fill")
                    .font(.system(size: 64, weight: .bold))
                    .foregroundStyle(.white)
                    .symbolEffect(.pulse)

                Text(isPreAlarm ? "ENTRY COUNTDOWN" : "ALARM SOUNDING")
                    .font(.title2.bold())
                    .foregroundStyle(.white)
                    .minimumScaleFactor(0.8)
                    .lineLimit(1)

                if isPreAlarm {
                    let rem = CountdownHelper.remainingSeconds(
                        targetEpochOrSeconds: status.prealarmEndTimeMs,
                        nowMs: nowMs,
                        fallbackTotalSec: payload.prealarmDurationSec
                    )
                    Text(CountdownHelper.formatMmSs(rem))
                        .font(.system(size: 52, weight: .bold, design: .rounded))
                        .monospacedDigit()
                        .foregroundStyle(.white)
                }

                Text(payload.source)
                    .font(.headline)
                    .foregroundStyle(.white.opacity(0.92))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 24)

                Spacer()

                VStack(spacing: 12) {
                    Button(action: onDisarm) {
                        Label("Enter Passcode to Disarm", systemImage: "lock.open.fill")
                            .font(.headline)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 15)
                            .background(.white)
                            .foregroundStyle(isPreAlarm ? Color.orange : Color.red)
                            .clipShape(RoundedRectangle(cornerRadius: 16))
                    }

                    Button("Dismiss Alert Screen", action: onDismiss)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.85))
                        .padding(.top, 4)
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 24)
            }
        }
    }
}
