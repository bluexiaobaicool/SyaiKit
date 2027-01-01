//
//  OttaiSmsLogin.swift  ——  欧态手机号 + 短信验证码登录（真实契约版 v4）
//
//  v3 实测：smsCode 返回 OK + requestId，smsLogin 服务端已认可签名
//  （用错验证码验证过，回的是 Sms_CodeInvalid 而不是签名错）。
//  v4 只修一件事：smsLogin 的响应里 accessToken 的位置不固定、且不一定有
//  refreshToken，所以改成“全深度搜索 + 无 refresh 时回退到 accessToken”，
//  并在失败时把响应的字段名打出来，便于一次定位。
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
        if let rid = parsed.root?["data"] as? String, !rid.isEmpty {
            return OttaiSmsTicket(apiToken: apiToken, requestId: rid)
        }
        if let rid = Self.deepFindString(parsed.root as Any, keys: ["requestid"]), !rid.isEmpty {
            return OttaiSmsTicket(apiToken: apiToken, requestId: rid)
        }
        throw LoginIssue.malformedResponse(
            "smsCode.data 里没有 requestId；响应字段：\(Self.keyList(parsed.root))"
        )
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
            throw LoginIssue.malformedResponse(
                "smsLogin 没找到 accessToken；响应字段：\(Self.keyList(parsed.root))"
            )
        }
        return result
    }

    // MARK: - 解析工具

    /// `data` 可能是对象，也可能被再包一层 JSON 字符串；统一摊平成对象。
    private static func dataObject(_ root: [String: Any]) -> [String: Any] {
        if let d = root["data"] as? [String: Any] { return d }
        if let s = root["data"] as? String, let o = jsonObject(s) { return o }
        if let d = root["result"] as? [String: Any] { return d }
        return root
    }

    private static func jsonObject(_ s: String) -> [String: Any]? {
        guard let d = s.data(using: .utf8) else { return nil }
        return (try? JSONSerialization.jsonObject(with: d)) as? [String: Any]
    }

    private static func parseLoginResult(_ root: [String: Any]) -> SyaiEnvelopedClient.LoginResult? {
        let dataObj = dataObject(root)
        let access = deepFindString(dataObj, keys: ["accesstoken", "access_token", "mobilesecretkey"])
            ?? jwtLookingString(dataObj)
        guard let access, !access.isEmpty else { return nil }
        let refresh = deepFindString(dataObj, keys: ["refreshtoken", "refresh_token"]) ?? access
        let gsk = deepFindString(dataObj, keys: ["glucosesecretkey", "secretkey", "gsk", "glucosekey"])
        let creds = SyaiCredentials(refreshToken: refresh, accessToken: access)
        return SyaiEnvelopedClient.LoginResult(
            credentials: creds,
            glucoseSecretKey: (gsk?.isEmpty == false) ? gsk : nil
        )
    }

    /// 在任意深度按字段名（小写比较）找非空字符串。
    private static func deepFindString(_ any: Any, keys: Set<String>, depth: Int = 0) -> String? {
        if depth > 8 { return nil }
        if let d = any as? [String: Any] {
            for (k, v) in d where keys.contains(k.lowercased()) {
                if let s = v as? String, !s.isEmpty, s != "null" { return s }
            }
            for (_, v) in d {
                if let s = deepFindString(v, keys: keys, depth: depth + 1) { return s }
            }
        } else if let a = any as? [Any] {
            for v in a {
                if let s = deepFindString(v, keys: keys, depth: depth + 1) { return s }
            }
        } else if let s = any as? String, s.hasPrefix("{"), let o = jsonObject(s) {
            return deepFindString(o, keys: keys, depth: depth + 1)
        }
        return nil
    }

    /// 兜底：任何一个长得像 JWT 的字符串（eyJ...x.y.z）当成 accessToken。
    private static func jwtLookingString(_ any: Any, depth: Int = 0) -> String? {
        if depth > 8 { return nil }
        if let d = any as? [String: Any] {
            for (_, v) in d {
                if let s = jwtLookingString(v, depth: depth + 1) { return s }
            }
        } else if let a = any as? [Any] {
            for v in a {
                if let s = jwtLookingString(v, depth: depth + 1) { return s }
            }
        } else if let s = any as? String, s.hasPrefix("eyJ"), s.filter({ $0 == "." }).count == 2 {
            return s
        }
        return nil
    }

    /// 只把字段名（不含值）拼出来，方便一次性定位响应结构，不泄露令牌。
    private static func keyList(_ root: [String: Any]?, depth: Int = 0) -> String {
        guard let root, depth < 3 else { return "…" }
        var out: [String] = []
        for k in root.keys.sorted() {
            let v = root[k]
            if let d = v as? [String: Any] {
                out.append("\(k){\(keyList(d, depth: depth + 1))}")
            } else if let a = v as? [Any] {
                out.append("\(k)[\(a.count)]")
            } else if v is NSNull {
                out.append("\(k)=null")
            } else {
                out.append(k)
            }
        }
        return out.joined(separator: ",")
    }
}
