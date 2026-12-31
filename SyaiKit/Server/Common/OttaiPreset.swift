//
//  OttaiPreset.swift  ——  欧态（Ottai M8）后端预设
//
//  加进 SyaiKit 源码树即可（SyaiKit/Server/Common/）。
//  欧态与 Syai 同协议、同一个 deviceSignKey，差异只有身份常量与域名。
//

import Foundation

public extension SyaiBackend {
    /// 欧态后端预设。实测值，勿改：
    /// appName = "ottai"（不是 "Ottai Tag"）、packageName = com.ottai.tag、
    /// versionName 1.68.0 / versionCode 265121、productModel X1。
    static let ottaiTemplate = SyaiBackend(
        baseURL: URL(string: "https://api.ottai.com")!,
        pathPrefix: "cgm/security/app/server",
        productModel: "X1",
        credentials: .placeholder,
        appName: "ottai",
        deviceId: SyaiKeychain.loadOrCreateOttaiDeviceId()
    )

    var isOttai: Bool { baseURL.host?.contains("ottai") == true }
}

public extension SyaiKeychain {
    /// 欧态的 deviceId 形如 `ottai:i:n:<uuid>`（iOS 用 `:i:`，安卓用 `:a:`）。
    /// uuid 自选并持久化：服务端只要求签名与请求头里用的是同一个值。
    static func loadOrCreateOttaiDeviceId() -> String {
        let key = "ottai.install.deviceId"
        if let existing = UserDefaults.standard.string(forKey: key), !existing.isEmpty {
            return existing
        }
        var bytes = (0 ..< 16).map { _ in UInt8.random(in: 0 ... 255) }
        bytes[6] = (bytes[6] & 0x0F) | 0x30 // version 3，与官方 App 同形
        bytes[8] = (bytes[8] & 0x3F) | 0x80 // variant 10xx
        let h = bytes.map { String(format: "%02x", $0) }.joined()
        let uuid = "\(h.prefix(8))-\(h.dropFirst(8).prefix(4))-\(h.dropFirst(12).prefix(4))-"
            + "\(h.dropFirst(16).prefix(4))-\(h.dropFirst(20).prefix(12))"
        let value = "ottai:i:n:\(uuid)"
        UserDefaults.standard.set(value, forKey: key)
        return value
    }
}
