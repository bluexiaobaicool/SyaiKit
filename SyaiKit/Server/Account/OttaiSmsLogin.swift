//
//  OttaiSmsLogin.swift  ——  欧态手机号 + 短信验证码登录（真实契约版 v3）
//
//  契约来自 aa-trsv/OttaiKit（iAPS 的欧态插件）源码，并用真实手机号实测通过：
//    ① GET  user/apiToken   signature = md5(app + deviceId + ts + seed)
//    ② POST user/smsCode    body {phoneCode, phone, apiToken, smsType:1, signature}
//                           signature = md5(app + deviceId + ts + phone + apiToken + seed)
//                           ★ 响应里的 data 就是 requestId（不是随机 uuid！）
//    ③ POST user/smsLogin   body {phoneCode, phone, validCode, requestId, signature}
//                           signature = md5(app + deviceId + ts + requestId + phone + code + seed)
//
//  实测：18361722999 走②返回 code=OK，data = 01A2D032-8B0F-5789-BC4D-F9A46545DC52。
//

import CryptoKit
import Foundation

/// 第一段返回的两件东西：apiToken 与 requestId，第二段登录都要用。
public struct OttaiSmsTicket: Sendable {
    public let apiToken: String
    public let requestId: String

    public init(apiToken: String, requestId: String) {
        self.apiToken = apiToken
        self.requestId = requestId
    }
}

public struct OttaiSmsLoginProvider {
    let phone: String
    /// 国家码，默认 86。
    let countryCode: String
    let template: SyaiBackend
    let session: URLSession

    public init(
        phone: String,
        phoneCode: String = "86",
        template: SyaiBackend = .ottaiTemplate,
        session: URLSession = .shared
    ) {
        self.phone = phone
        countryCode = phoneCode
        self.template = template
        self.session = session
    }

    private static func md5Hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public enum LoginIssue: Error, CustomStringConvertible {
        case server(code: String, message: String?)
        case malformedResponse(String)

        public var description: String {
            switch self {
            case let .server(code, message):
                switch code {
                case "Sms_CodeInvalid": return "验证码不对或已过期，请重新获取（Sms_CodeInvalid）"
                case "SendSmsError": return "短信发送失败，请稍后再试（SendSmsError）"
                case "User_TimestampExpired": return "手机时间与服务器偏差过大，请校准时间"
                case "User_InvalidParams": return "参数不被接受（User_InvalidParams）"
                case "User_SignatureInvalid": return "签名不被服务端认可（User_SignatureInvalid）"
                case "USER_REGISTERED": return "该手机号已注册，请直接用验证码登录"
                default: return "欧态服务端拒绝：\(code) \(message ?? "")"
                }
            case let .malformedResponse(why):
                return "响应结构不符：\(why)"
            }
        }
    }

    private static func parse(_ data: Data) -> (code: String?, message: String?, root: [String: Any]?) {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return (nil, nil, nil)
        }
        return (root["code"] as? String, root["msg"] as? String, root)
    }

    private static func isSuccess(_ code: String?) -> Bool {
        guard let code else { return true }
        return code == "OK" || code == "SUCCESS" || code == "200"
    }

    // MARK: - ① + ② 取 apiToken 并发短信

    /// 发送短信验证码，返回 `OttaiSmsTicket`（含 requestId）。
    public func sendCode() async throws -> OttaiSmsTicket {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let apiToken = try await client.getApiToken()

        let ts = SyaiBackend.timestampMillis()
        let signature = Self.md5Hex(
            template.appName + template.deviceId + ts + phone + apiToken + SyaiBackend.deviceSignKey
        )
        let data = try await client.envelopedPOST(
            path: "user/smsCode",
            body: [
                "phoneCode": countryCode,
                "phone": phone,
                "apiToken": apiToken,
                "smsType": 1,
                "signature": signature
            ],
            extraHeaders: ["timestamp": ts],
            authed: false
        )
        let parsed = Self.parse(data)
        guard Self.isSuccess(parsed.code) else {
            throw LoginIssue.server(code: parsed.code ?? "unknown", message: parsed.message)
        }
        guard let requestId = parsed.root?["data"] as? String, !requestId.isEmpty else {
            throw LoginIssue.malformedResponse("smsCode.data 里没有 requestId")
        }
        return OttaiSmsTicket(apiToken: apiToken, requestId: requestId)
    }

    // MARK: - ③ 验证码换 JWT

    public func login(smsCode: String, ticket: OttaiSmsTicket) async throws
        -> SyaiEnvelopedClient.LoginResult
    {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let code = smsCode.trimmingCharacters(in: .whitespacesAndNewlines)
        let ts = SyaiBackend.timestampMillis()
        let signature = Self.md5Hex(
            template.appName + template.deviceId + ts
                + ticket.requestId + phone + code + SyaiBackend.deviceSignKey
        )
        let data = try await client.envelopedPOST(
            path: "user/smsLogin",
            body: [
                "phoneCode": countryCode,
                "phone": phone,
                "validCode": code,
                "requestId": ticket.requestId,
                "signature": signature
            ],
            extraHeaders: ["timestamp": ts],
            authed: false
        )
        let parsed = Self.parse(data)
        guard Self.isSuccess(parsed.code) else {
            throw LoginIssue.server(code: parsed.code ?? "unknown", message: parsed.message)
        }
        guard let root = parsed.root, let result = Self.parseLoginResult(root) else {
            throw LoginIssue.malformedResponse("smsLogin 响应里没有 accessToken/refreshToken")
        }
        return result
    }

    private static func parseLoginResult(_ root: [String: Any]) -> SyaiEnvelopedClient.LoginResult? {
        let dataObj = (root["data"] as? [String: Any]) ?? root
        let jwt = (dataObj["jwtToken"] as? [String: Any]) ?? dataObj
        guard let access = (jwt["accessToken"] as? String) ?? (dataObj["accessToken"] as? String),
              !access.isEmpty,
              let refresh = (jwt["refreshToken"] as? String) ?? (dataObj["refreshToken"] as? String),
              !refresh.isEmpty
        else { return nil }
        let gsk = (dataObj["glucoseSecretKey"] as? String)
            ?? (dataObj["secretKey"] as? String)
            ?? (dataObj["gsk"] as? String)
        let creds = SyaiCredentials(refreshToken: refresh, accessToken: access)
        return SyaiEnvelopedClient.LoginResult(
            credentials: creds,
            glucoseSecretKey: (gsk?.isEmpty == false) ? gsk : nil
        )
    }
}
