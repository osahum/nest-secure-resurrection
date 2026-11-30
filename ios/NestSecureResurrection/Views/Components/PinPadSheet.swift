import SwiftUI

struct PinPadSheet: View {
    let title: String
    let subtitle: String
    let busy: Bool
    let errorMessage: String?
    let onSubmit: (String) -> Void
    let onCancel: () -> Void

    @State private var digits: String = ""

    private let rows: [[String]] = [
        ["1", "2", "3"],
        ["4", "5", "6"],
        ["7", "8", "9"],
        ["Clear", "0", "⌫"],
    ]

    var body: some View {
        NavigationStack {
            VStack(spacing: 20) {
                VStack(spacing: 6) {
                    Text(subtitle)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)

                    // Passcode dots
                    HStack(spacing: 14) {
                        ForEach(0..<max(4, digits.count), id: \.self) { idx in
                            Circle()
                                .fill(idx < digits.count ? Color.accentColor : Color(.systemGray4))
                                .frame(width: 14, height: 14)
                                .scaleEffect(idx < digits.count ? 1.1 : 1.0)
                                .animation(.spring(duration: 0.18), value: digits.count)
                        }
                    }
                    .padding(.top, 10)

                    if let errorMessage, !errorMessage.isEmpty {
                        Text(errorMessage)
                            .font(.footnote.weight(.medium))
                            .foregroundStyle(.red)
                            .multilineTextAlignment(.center)
                            .padding(.horizontal)
                            .padding(.top, 4)
                    }
                }

                // Numeric keypad
                VStack(spacing: 12) {
                    ForEach(rows, id: \.self) { row in
                        HStack(spacing: 20) {
                            ForEach(row, id: \.self) { key in
                                Button {
                                    handleKey(key)
                                } label: {
                                    Text(key)
                                        .font(key.count > 1 ? .subheadline.weight(.medium) : .title2.weight(.semibold))
                                        .frame(width: 74, height: 56)
                                        .background(Color(.secondarySystemGroupedBackground))
                                        .foregroundStyle(.primary)
                                        .clipShape(RoundedRectangle(cornerRadius: 14))
                                }
                                .disabled(busy)
                            }
                        }
                    }
                }

                Button {
                    guard digits.count >= 4 else { return }
                    Haptics.medium()
                    onSubmit(digits)
                } label: {
                    Group {
                        if busy {
                            ProgressView().tint(.white)
                        } else {
                            Text("Confirm")
                                .font(.headline)
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
                    .background(digits.count >= 4 ? Color.accentColor : Color(.systemGray4))
                    .foregroundStyle(.white)
                    .clipShape(RoundedRectangle(cornerRadius: 14))
                }
                .disabled(digits.count < 4 || busy)
                .padding(.horizontal, 24)

                Spacer(minLength: 4)
            }
            .padding(.top, 8)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
    }

    private func handleKey(_ key: String) {
        Haptics.tap()
        switch key {
        case "Clear":
            digits = ""
        case "⌫":
            if !digits.isEmpty { digits.removeLast() }
        default:
            if digits.count < 8 {
                digits.append(key)
            }
        }
    }
}
