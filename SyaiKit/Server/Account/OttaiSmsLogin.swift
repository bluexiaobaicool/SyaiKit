//
//  OttaiSmsLogin.swift  ——  欧态手机号 + 短信验证码登录
//
//  加进 SyaiKit 源码树（SyaiKit/Server/Account/）。
//  SyaiKit 原本只有邮箱+密码（user/mail/login），欧态是手机号+短信，
//  流程：GET user/apiToken → POST user/smsCode → POST user/checkSmsCode
//
//  ⚠️ signature 的拼接模板尚未最终确认（本地 16 种候选都被 User_SignatureInvalid 拒）。
//  下面把候选模板做成可切换的 style，联调时改一行重编译即可当 oracle 用：
//  签名错 → 服务端只回 User_SignatureInvalid，不会消耗验证码。
//

import CryptoKit
import Foundation

public struct OttaiSmsLoginProvider {
    public enum SignatureStyle: String, CaseIterable, Sendable {
        /// app + deviceId + ts + apiToken + phone + phoneCode + key（与 Syai signLogin 同形）
        case apiThenPhoneCode
        /// app + deviceId + ts + phone + phoneCode + key
        case phoneCodeOnly
        /// app + deviceId + ts + apiToken + phone + key
        case apiThenPhone
        /// apiToken=…&phone=…&phoneCode=…&timestamp=…&key=…（排序后拼 key）
        case kvSorted
    }

    /// 联调时改这里；默认按 Syai signLogin 的形状猜。
    public static var style: SignatureStyle = .apiThenPhoneCode

    let phone: String
    let phoneCode: String
    let template: SyaiBackend
    let session: URLSession

    public init(
        phone: String,
        phoneCode: String = "86",
        template: SyaiBackend = .ottaiTemplate,
        session: URLSession = .shared
    ) {
        self.phone = phone
        self.phoneCode = phoneCode
        self.template = template
        self.session = session
    }

    private static func md5Hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// 唯一定义签名的地方：改模板只改这一个函数。
    func signature(timestamp ts: String, apiToken: String) -> String {
        let key = SyaiBackend.deviceSignKey
        let app = template.appName
        let dev = template.deviceId
        let pre: String
        switch Self.style {
        case .apiThenPhoneCode:
            pre = app + dev + ts + apiToken + phone + phoneCode + key
        case .phoneCodeOnly:
            pre = app + dev + ts + phone + phoneCode + key
        case .apiThenPhone:
            pre = app + dev + ts + apiToken + phone + key
        case .kvSorted:
            let kv = ["apiToken=\(apiToken)", "phone=\(phone)",
                      "phoneCode=\(phoneCode)", "timestamp=\(ts)"]
                .sorted().joined(separator: "&")
            pre = kv + "&key=" + key
        }
        return Self.md5Hex(pre)
    }

    /// ① 取 apiToken（未登录可用），② 发短信
    public func sendCode() async throws -> String {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let apiToken = try await client.getApiToken()
        let ts = SyaiBackend.timestampMillis()
        _ = try await client.envelopedPOST(
            path: "user/smsCode",
            body: [
                "phone": phone,
                "phoneCode": phoneCode,
                "apiToken": apiToken,
                "signature": signature(timestamp: ts, apiToken: apiToken)
            ],
            extraHeaders: ["timestamp": ts, "productModel": template.productModel],
            authed: false
        )
        return apiToken
    }

    /// ③ 提交验证码，拿 JWT + glucoseSecretKey
    public func login(smsCode: String, apiToken: String? = nil) async throws -> SyaiEnvelopedClient.LoginResult {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let token: String
        if let apiToken, !apiToken.isEmpty {
            token = apiToken
        } else {
            token = try await client.getApiToken()
        }
        let ts = SyaiBackend.timestampMillis()
        let data = try await client.envelopedPOST(
            path: "user/checkSmsCode",
            body: [
                "phone": phone,
                "phoneCode": phoneCode,
                "smsCode": smsCode,
                "apiToken": token,
                "signature": signature(timestamp: ts, apiToken: token)
            ],
            extraHeaders: ["timestamp": ts, "productModel": template.productModel],
            authed: false
        )

        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw LoginIssue.malformedResponse("response not JSON")
        }
        if let code = root["code"] as? String, code != "OK", code != "SUCCESS" {
            throw LoginIssue.server(code: code, message: root["msg"] as? String)
        }
        let dataObj = (root["data"] as? [String: Any]) ?? root
        let jwt = (dataObj["jwtToken"] as? [String: Any]) ?? dataObj
        guard let access = (jwt["accessToken"] as? String) ?? (dataObj["accessToken"] as? String),
              !access.isEmpty
        else { throw LoginIssue.malformedResponse("no accessToken") }
        guard let refresh = (jwt["refreshToken"] as? String) ?? (dataObj["refreshToken"] as? String),
              !refresh.isEmpty
        else { throw LoginIssue.malformedResponse("no refreshToken") }

        // ★ 关键：欧态在这里下发 glucoseSecretKey，解 keyA / 校准系数全靠它
        let gsk = (dataObj["glucoseSecretKey"] as? String)
            ?? (dataObj["secretKey"] as? String)
            ?? (dataObj["gsk"] as? String)

        let creds = SyaiCredentials(refreshToken: refresh, accessToken: access)
        var b = template.withCredentials(creds)
        if let gsk, !gsk.isEmpty { b.glucoseSecretKey = gsk }
        return SyaiEnvelopedClient.LoginResult(credentials: creds, glucoseSecretKey: gsk)
    }

    public enum LoginIssue: Error, CustomStringConvertible {
        case server(code: String, message: String?)
        case malformedResponse(String)

        public var description: String {
            switch self {
            case let .server(code, message): return "服务端拒绝：\(code) \(message ?? "")"
            case let .malformedResponse(why): return "响应结构不符：\(why)"
            }
        }
    }
}
