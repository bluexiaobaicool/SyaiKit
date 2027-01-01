//
//  OttaiSmsLogin.swift  ——  欧态手机号 + 短信验证码登录（自探测版）
//
//  流程：GET user/apiToken → POST user/smsCode → POST user/checkSmsCode
//
//  实测结论（2026-12-31 / 2027-01-01）：
//   · smsCode 接口可以不带 Authorization 直接发，短信能到手机；
//   · checkSmsCode 不带 Authorization 一律返回 HTTP 401
//     {"code":"AuthFailed_TokenNull","msg":"token is null"}；
//   · 签名模板此前只有 4 个候选，且 login 用的 secret 段错用了国家码。
//
//  因此这里改成「一次点击、按候选顺序自动试探」：签名错 / token 空不会消耗验证码，
//  一旦服务端给出别的业务码（说明签名已通过）立即停止并抛出真实原因。
//

import CryptoKit
import Foundation

public struct OttaiSmsLoginProvider {
    /// 验证码有效期外的重试上限（每个候选一次网络请求）。
    private static let maxAttempts = 10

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
                return "欧态服务端拒绝：\(code) \(message ?? "")"
            case let .malformedResponse(why):
                return "响应结构不符：\(why)"
            case let .allCandidatesFailed(list):
                return "登录接口全部候选失败：\n" + list.joined(separator: "\n")
            }
        }
    }

    /// ① 取 apiToken（未登录可用），② 发短信。Authorization 两态都试一遍。
    public func sendCode() async throws -> String {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let apiToken = try await client.getApiToken()
        var lastError: Error?
        for withAuth in [false, true] {
            let ts = SyaiBackend.timestampMillis()
            var headers = ["timestamp": ts, "productModel": template.productModel]
            if withAuth { headers["Authorization"] = apiToken }
            let signature = Self.md5Hex(
                template.appName + template.deviceId + ts + apiToken + phone + countryCode
                    + SyaiBackend.deviceSignKey
            )
            do {
                _ = try await client.envelopedPOST(
                    path: "user/smsCode",
                    body: [
                        "phone": phone,
                        "phoneCode": countryCode,
                        "apiToken": apiToken,
                        "signature": signature
                    ],
                    extraHeaders: headers,
                    authed: false
                )
                return apiToken
            } catch {
                lastError = error
            }
        }
        throw lastError ?? LoginIssue.malformedResponse("smsCode 未返回")
    }

    /// ③ 提交验证码。候选按「最像官方 App」的顺序排列。
    public func login(smsCode: String, apiToken: String? = nil) async throws -> SyaiEnvelopedClient.LoginResult {
        let client = SyaiEnvelopedClient(backend: template, urlSession: session)
        let token: String
        if let apiToken, !apiToken.isEmpty {
            token = apiToken
        } else {
            token = try await client.getApiToken()
        }

        let app = template.appName
        let dev = template.deviceId
        let key = SyaiBackend.deviceSignKey
        let sms = smsCode
        let country = countryCode

        // (标签, body, 附带 Authorization?, 签名输入拼装函数)
        typealias SigFn = (_ ts: String, _ apiToken: String) -> String

        func body(_ phoneCodeValue: String) -> [String: String] {
            [
                "phone": phone,
                "phoneCode": phoneCodeValue,
                "smsCode": sms,
                "apiToken": token
            ]
        }

        let candidates: [(String, [String: String], String?, SigFn)] = [
            ("A1 国家码+验证码 / 带头", body(country), token,
             { ts, tok in app + dev + ts + tok + sms + country + key }),
            ("A2 国家码+验证码 / 不带头", body(country), nil,
             { ts, tok in app + dev + ts + tok + sms + country + key }),
            ("B1 app+dev+ts+tok+phone+sms / 带头", body(country), token,
             { ts, tok in app + dev + ts + tok + sms + key }),
            ("B2 app+dev+ts+tok+phone+sms / 不带头", body(country), nil,
             { ts, tok in app + dev + ts + tok + sms + key }),
            ("C1 app+dev+ts+phone+sms（无 tok）/ 带头", body(country), token,
             { ts, _ in app + dev + ts + sms + key }),
            ("C2 app+dev+ts+tok+phone+国家码 / 带头", body(country), token,
             { ts, tok in app + dev + ts + tok + phone + country + key }),
            ("D1 KEY+app+dev+ts+tok+phone+sms+KEY / 带头", body(country), token,
             { ts, tok in key + app + dev + ts + tok + sms + key }),
            ("E1 phoneCode=验证码 / 带头", body(sms), token,
             { ts, tok in app + dev + ts + tok + sms + key }),
            ("E2 phoneCode=验证码 / 不带头", body(sms), nil,
             { ts, tok in app + dev + ts + tok + sms + key }),
            ("F1 不带 signature / 带头", body(country), token, { _, _ in "" })
        ]

        var failures: [String] = []
        for (label, baseBody, auth, sigFn) in candidates.prefix(Self.maxAttempts) {
            let ts = SyaiBackend.timestampMillis()
            var payload: [String: Any] = baseBody
            let sig = sigFn(ts, token)
            if !sig.isEmpty { payload["signature"] = sig }
            var headers = ["timestamp": ts, "productModel": template.productModel]
            if let auth { headers["Authorization"] = auth }

            do {
                let data = try await client.envelopedPOST(
                    path: "user/checkSmsCode",
                    body: payload,
                    extraHeaders: headers,
                    authed: false
                )
                if let result = Self.parseLoginResult(data, template: template) {
                    return result
                }
                let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
                let code = root?["code"] as? String
                let msg = root?["msg"] as? String
                failures.append("\(label) → \(code ?? "no-code") \(msg ?? "")")
                if Self.isRetryable(code: code, message: msg) { continue }
                throw LoginIssue.server(code: code ?? "unknown", message: msg)
            } catch let issue as LoginIssue {
                throw issue
            } catch {
                let text = String(describing: error)
                failures.append("\(label) → \(text.prefix(160))")
                if Self.isRetryable(text: text) { continue }
                throw error
            }
        }
        throw LoginIssue.allCandidatesFailed(failures)
    }

    // MARK: - 判定

    private static func isRetryable(code: String?, message: String?) -> Bool {
        let c = (code ?? "").lowercased()
        let m = (message ?? "").lowercased()
        if c.contains("signature") || c.contains("token") { return true }
        if m.contains("signature") || m.contains("token is null") { return true }
        if c.isEmpty { return true }
        return false
    }

    private static func isRetryable(text: String) -> Bool {
        let t = text.lowercased()
        return t.contains("signature") || t.contains("tokennull") || t.contains("token is null")
            || t.contains("http 401") || t.contains("http 403") || t.contains("http 500")
    }

    private static func parseLoginResult(
        _ data: Data,
        template: SyaiBackend
    ) -> SyaiEnvelopedClient.LoginResult? {
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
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
