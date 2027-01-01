//
//  SyaiLoginViewModel.swift  ——  欧态版：手机号 + 短信验证码
//  SyaiKitUI
//
//  改造点：去掉邮箱/密码，改两段式登录
//    ① 发验证码 user/smsCode → 返回 apiToken + requestId
//    ② 提交验证码 user/smsLogin（body: phoneCode/phone/validCode/requestId/signature）
//       → JWT + glucoseSecretKey
//

import Combine
import SwiftUI
import SyaiKit

@MainActor final class SyaiLoginViewModel: ObservableObject {
    @Published var phone: String
    @Published var smsCode: String = ""
    @Published var isBusy = false
    @Published var codeSent = false
    @Published var errorMessage: String?

    private let cgmManager: SyaiCGMManager
    private let onLoggedIn: () -> Void
    private let logger = SyaiLogger(category: "LoginViewModel")
    private var task: Task<Void, Never>?
    /// 第一段返回的 apiToken + requestId，第二段签名要用
    private var ticket: OttaiSmsTicket?

    init(cgmManager: SyaiCGMManager, allowDebugFeatures _: Bool = false, onLoggedIn: @escaping () -> Void) {
        self.cgmManager = cgmManager
        self.onLoggedIn = onLoggedIn
        phone = cgmManager.account?.email ?? ""
    }

    private var normalizedPhone: String {
        phone.filter(\.isNumber)
    }

    var canSendCode: Bool {
        #if targetEnvironment(simulator)
            return !isBusy
        #else
            return !isBusy && normalizedPhone.count == 11
        #endif
    }

    var canSubmit: Bool {
        #if targetEnvironment(simulator)
            return !isBusy
        #else
            return !isBusy && normalizedPhone.count == 11 && smsCode.count >= 4
        #endif
    }

    /// 第一段：发短信
    func sendCode() {
        guard canSendCode else { return }
        errorMessage = nil
        isBusy = true
        let phone = normalizedPhone
        task?.cancel()
        task = Task { [weak self] in
            guard let self else { return }
            do {
                let ticket = try await self.cgmManager.sendOttaiSmsCode(phone: phone)
                self.ticket = ticket
                self.codeSent = true
                self.isBusy = false
            } catch {
                self.isBusy = false
                self.logger.error("send code failed: \(error)")
                self.errorMessage = String(describing: error)
            }
        }
    }

    /// 第二段：提交验证码
    func submit() {
        #if targetEnvironment(simulator)
            // 模拟器：空字段 = 跳过登录
            if normalizedPhone.isEmpty, smsCode.isEmpty {
                logger.info("simulator skip-login")
            } else {
                cgmManager.startSimulatedAccount()
            }
            onLoggedIn()
        #else
            guard canSubmit, let ticket = ticket else { return }
            errorMessage = nil
            isBusy = true
            let phone = normalizedPhone
            let code = smsCode.trimmingCharacters(in: .whitespacesAndNewlines)
            task?.cancel()
            task = Task { [weak self] in
                guard let self else { return }
                do {
                    try await self.cgmManager.loginOttai(phone: phone, smsCode: code, ticket: ticket)
                    self.isBusy = false
                    self.onLoggedIn()
                } catch {
                    self.isBusy = false
                    self.logger.error("login failed: \(error)")
                    self.errorMessage = String(describing: error)
                }
            }
        #endif
    }
}
