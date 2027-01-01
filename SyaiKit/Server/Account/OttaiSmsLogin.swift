//
//  OttaiSmsLogin.swift  ——  欧态手机号 + 短信验证码登录（端点已按官方 APK 校正）
//
//  从官方 APK（com.ottai.tag 1.69.0，Flutter）的 libapp.so 里提取到的真实端点：
//    GET  user/apiToken           取 apiToken
//    POST user/smsCode            发短信
//    POST user/smsLogin           ★ 短信登录（之前误用了 user/checkSmsCode —— 那是
//                                 换绑手机号时校验旧号码的登录态接口，必须带 JWT，
//                                 所以我们一直被回 401 AuthFailed_TokenNull）
//  服务端错误码实测存在于 APK：Sms_CodeInvalid / User_TimestampExpired / User_InvalidParams /
//  USER_REGISTERED / AuthFailed_TokenNull / AuthFailed_TokenInvalid
//
//  签名模板仍未在 APK 里解密出来（AOT 混淆），因此 login 仍按候选顺序自动试探；
//  签名不对 → 不会消耗验证码；只有 Sms_CodeInvalid 才说明签名已过、验证码本身有问题。
//

import CryptoKit
import Foundation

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
        self.countryCode = phoneCode
        self.template = template
        self.session = session
    }

    private static func md5Hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    public enum LoginIssue: Error, CustomStringConvertible {
        case server(code: String, message: String?)
        case malformedResponse(String)
        case allCandidatesFailed([String])

        public var description: String {
            switch self {
            case let .server(code, message):
                switch code {
                case "Sms_CodeInvalid": return "验证码不对或已过期（Sms_CodeInvalid）"
                case "SendSmsError": return "短信发送失败，请稍后再试（SendSmsError）"
                case "User_TimestampExpired": return "请求时间与服务器偏差过大，检查手机时间"
                case "User_InvalidParams": return "参数不被接受（User_InvalidParams）"
                case "USER_REGISTERED": return "该手机号已注册，请用验证码登录"
                default: return "欧态服务端拒绝：\(code) \(message ?? "")"
                }
            case let .malformedResponse(why):
                return "响应结构不符：\(why)"
            case let .allCandidatesFailed(list):
                return "登录接口全部候选失败：\n" + list.joined(separator: "\n")
            }
        }
    }

    /// 业务码判定：只有 OK/SUCCESS 才算成功。
    private static func businessCode(_ data: Data) -> (code: String?, message: String?, root: [String: Any]?) {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
            return (nil, nil, nil)
        }
        return (root["code"] as? String, root["msg"] as? String, root)
    }

    private static func isSuccess(_ code: String?) -> Bool {
        guard let code else { return true }
        return code == "OK" || code == "SUCCESS" || code == "200"
    }

    // MARK: - 发短信

    /// ① 取 apiToken，② 发短信。失败会把服务端业务码抛出来，不再假装“已发送”。
    public func sendCode() async throws -> String {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let apiToken = try await client.getApiToken()
        let ts = SyaiBackend.timestampMillis()
        let signature = Self.md5Hex(
            template.appName + template.deviceId + ts + apiToken + phone + countryCode
                + SyaiBackend.deviceSignKey
        )
        let data = try await client.envelopedPOST(
            path: "user/smsCode",
            body: [
                "phone": phone,
                "phoneCode": countryCode,
                "apiToken": apiToken,
                "signature": signature
            ],
            extraHeaders: ["timestamp": ts, "productModel": template.productModel],
            authed: false
        )
        let parsed = Self.businessCode(data)
        guard Self.isSuccess(parsed.code) else {
            throw LoginIssue.server(code: parsed.code ?? "unknown", message: parsed.message)
        }
        return apiToken
    }

    // MARK: - 短信登录

    public func login(smsCode: String, apiToken: String? = nil) async throws -> SyaiEnvelopedClient.LoginResult {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let token = (apiToken?.isEmpty == false) ? apiToken! : (try await client.getApiToken())

        let app = template.appName
        let dev = template.deviceId
        let key = SyaiBackend.deviceSignKey
        let sms = smsCode
        let country = countryCode
        let phoneNumber = phone
        let productModel = template.productModel

        typealias SigFn = (_ ts: String, _ apiToken: String) -> String
        typealias BodyFn = (_ apiToken: String) -> [String: String]

        // (标签, body 组装, 额外请求头, 签名)
        let candidates: [(String, BodyFn, [String: String], SigFn)] = [
            ("S1 标准体+tok+phone+sms", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + sms + key }),
            ("S2 tok+phone+国家码+sms", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + country + sms + key }),
            ("S3 无 tok 签名", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, _ in app + dev + ts + phoneNumber + sms + key }),
            ("S4 apiToken 走请求头", { _ in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms]
             }, ["apiToken": token], { ts, tok in app + dev + ts + tok + phoneNumber + sms + key }),
            ("S5 phoneCode=验证码", { tok in
                ["phone": phoneNumber, "phoneCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + sms + key }),
            ("S6 前置KEY", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in key + app + dev + ts + tok + phoneNumber + sms + key }),
            ("S7 tok+phone 无验证码段", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + key }),
            ("S8 timestamp 前置", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + country + sms + key + ts }),
            ("S9 空签名", { tok in
                ["phone": phoneNumber, "phoneCode": country, "smsCode": sms, "apiToken": tok]
             }, [:], { _, _ in "" }),
            ("S10 只手机号+验证码", { tok in
                ["phone": phoneNumber, "smsCode": sms, "apiToken": tok]
             }, [:], { ts, tok in app + dev + ts + tok + phoneNumber + sms + key })
        ]

        var failures: [String] = []
        for (label, bodyFn, extra, sigFn) in candidates {
            let ts = SyaiBackend.timestampMillis()
            var payload: [String: Any] = bodyFn(token)
            let sig = sigFn(ts, token)
            if !sig.isEmpty { payload["signature"] = sig }
            var headers = ["timestamp": ts, "productModel": productModel]
            for (k, v) in extra { headers[k] = v }

            do {
                let data = try await client.envelopedPOST(
                    path: "user/smsLogin",
                    body: payload,
                    extraHeaders: headers,
                    authed: false
                )
                let parsed = Self.businessCode(data)
                if Self.isSuccess(parsed.code), let root = parsed.root,
                   let result = Self.parseLoginResult(root)
                {
                    return result
                }
                let code = parsed.code
                failures.append("\(label) → \(code ?? "no-code") \(parsed.message ?? "")")
                // 验证码本身有问题 / 手机号未注册等问题：签名已经通过，停止试探
                if let code, !Self.isRetryable(code: code) {
                    throw LoginIssue.server(code: code, message: parsed.message)
                }
                continue
            } catch let issue as LoginIssue {
                throw issue
            } catch {
                let text = String(describing: error)
                failures.append("\(label) → \(text.prefix(140))")
                if Self.isRetryable(text: text) { continue }
                throw error
            }
        }
        throw LoginIssue.allCandidatesFailed(failures)
    }

    // MARK: - 判定与解析

    /// 只有“签名 / token / 参数形态”类的失败才值得换候选继续试；
    /// Sms_CodeInvalid 之类说明服务端已经认可了请求，必须停。
    private static func isRetryable(code: String) -> Bool {
        let c = code.lowercased()
        if c.contains("signature") || c.contains("token") { return true }
        if c == "user_invalidparams" || c == "user_timestampexpired" { return true }
        if c == "authfailed_tokeninvalid" || c == "authfailed_tokennull" { return true }
        return false
    }

    private static func isRetryable(text: String) -> Bool {
        let t = text.lowercased()
        return t.contains("signature") || t.contains("tokeninvalid") || t.contains("tokennull")
            || t.contains("token is null") || t.contains("http 401") || t.contains("http 500")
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
        return SyaiEnvelopedClient.LoginResult(credentials: creds, glucoseSecretKey: gsk)
    }
}
