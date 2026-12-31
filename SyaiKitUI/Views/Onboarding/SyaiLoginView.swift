//
//  SyaiLoginView.swift  ——  欧态版登录页
//  SyaiKitUI
//
//  手机号 + 短信验证码，两段式。
//

import LoopKitUI
import SwiftUI
import SyaiKit

struct SyaiLoginView: View {
    @Environment(\.dismissAction) private var dismiss
    @ObservedObject var viewModel: SyaiLoginViewModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                header

                VStack(spacing: 0) {
                    fieldRow(icon: "phone.fill") {
                        TextField(
                            "手机号",
                            text: $viewModel.phone
                        )
                        .keyboardType(.numberPad)
                        .textContentType(.telephoneNumber)
                        .disableAutocorrection(true)
                    }
                    Divider().padding(.leading, 54)
                    fieldRow(icon: "message.fill") {
                        TextField(
                            "短信验证码",
                            text: $viewModel.smsCode
                        )
                        .keyboardType(.numberPad)
                        .textContentType(.oneTimeCode)
                        .onSubmit(viewModel.submit)
                        Button(action: viewModel.sendCode) {
                            Text(viewModel.codeSent ? "重新获取" : "获取验证码")
                                .font(.footnote)
                        }
                        .disabled(!viewModel.canSendCode)
                    }
                }
                .cardBackground()

                VStack(alignment: .leading, spacing: 8) {
                    Text(viewModel.codeSent ? "验证码已发送，请查收短信。" : "输入注册欧态的手机号，点右侧获取验证码。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                    Text("登录后本机会直连欧态 M8 采集血糖，数据只在本机与你的账户间传输。")
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                .padding(16)
                .cardBackground()

                if let error = viewModel.errorMessage {
                    Label {
                        Text("登录失败：\(error)")
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill")
                    }
                    .font(.footnote)
                    .foregroundColor(.red)
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            }
            .padding()
        }
        .background(Color(UIColor.systemGroupedBackground).ignoresSafeArea())
        .safeAreaInset(edge: .bottom) {
            Button(action: viewModel.submit) {
                HStack {
                    if viewModel.isBusy {
                        ActivityIndicator(isAnimating: .constant(true), style: .medium)
                    }
                    Text("登录")
                }
            }
            .buttonStyle(ActionButtonStyle())
            .disabled(!viewModel.canSubmit)
            .padding(.horizontal)
            .padding(.vertical, 12)
            .background(Color(UIColor.systemGroupedBackground).ignoresSafeArea())
        }
        .toolbar {
            ToolbarItem(placement: .navigationBarTrailing) {
                Button(action: dismiss) { Text("取消") }
            }
        }
    }

    private var header: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(Color.accentColor.opacity(0.15))
                    .frame(width: 76, height: 76)
                Image(systemName: "waveform.path.ecg")
                    .font(.system(size: 34))
                    .foregroundColor(.accentColor)
            }
            Text("登录欧态")
                .font(.title2).bold()
        }
        .frame(maxWidth: .infinity)
        .padding(.top, 8)
    }

    private func fieldRow<Content: View>(
        icon: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        HStack(spacing: 14) {
            Image(systemName: icon)
                .foregroundColor(.accentColor)
                .frame(width: 24)
            content()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
    }
}

private extension View {
    func cardBackground() -> some View {
        frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(UIColor.secondarySystemGroupedBackground))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
    }
}
