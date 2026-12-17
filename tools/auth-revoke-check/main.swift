// AUTH_REVOKE (0x35) 真机检测，固件 1.9.7+，仅 macOS。用法见同目录 run.sh。
//
// 直接走 CoreBluetooth，和 immurok App 共用系统已经建立的连接，不需要 TEST_HOOKS
// 构建。只发读取类命令和 AUTH_REQUEST / AUTH_REVOKE / GATE_CANCEL，不改指纹、密钥、配对。
import CoreBluetooth
import Foundation

setvbuf(stdout, nil, _IONBF, 0)

// MARK: - 链路

struct Failure: Error { let msg: String; init(_ m: String) { msg = m } }

final class Link: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    static let service = CBUUID(string: "45529919-7668-48f9-b9fe-e4eabe6595d9")
    static let cmdUUID = CBUUID(string: "8a537e1f-3992-4b2c-8b77-8d4e778186e1")
    static let rspUUID = CBUUID(string: "76a1660d-8cf6-44d1-b3fc-70486028e289")

    private let queue = DispatchQueue(label: "link")
    private var central: CBCentralManager!
    private var dev: CBPeripheral?
    private var cmdChar: CBCharacteristic?
    private let cond = NSCondition()
    private var frames: [[UInt8]] = []
    private var ready = false
    private var error: String?
    var verbose = false

    func open() throws {
        central = CBCentralManager(delegate: self, queue: queue)
        let end = Date().addingTimeInterval(30)      // 首次运行要等用户点蓝牙授权
        cond.lock(); defer { cond.unlock() }
        while !ready && error == nil { if !cond.wait(until: end) { break } }
        if let e = error { throw Failure(e) }
        if !ready { throw Failure("30 秒内没连上设备：确认设备已连到这台 Mac，并允许终端使用蓝牙") }
    }

    private func fail(_ m: String) { cond.lock(); if error == nil { error = m }; cond.broadcast(); cond.unlock() }

    func centralManagerDidUpdateState(_ c: CBCentralManager) {
        switch c.state {
        case .poweredOn:
            let found = c.retrieveConnectedPeripherals(withServices: [Link.service])
            guard let p = found.first else { return fail("没找到已连接的 immurok 设备") }
            if found.count > 1 { return fail("同时连着 \(found.count) 台 immurok，请只留一台") }
            dev = p; p.delegate = self; c.connect(p)
        case .unauthorized: fail("终端没有蓝牙权限：系统设置 → 隐私与安全性 → 蓝牙")
        case .poweredOff: fail("蓝牙已关闭")
        case .unsupported: fail("这台电脑不支持蓝牙")
        default: break
        }
    }
    func centralManager(_ c: CBCentralManager, didConnect p: CBPeripheral) { p.discoverServices([Link.service]) }
    func centralManager(_ c: CBCentralManager, didFailToConnect p: CBPeripheral, error e: Error?) {
        fail("连接失败：\(e?.localizedDescription ?? "?")")
    }
    func centralManager(_ c: CBCentralManager, didDisconnectPeripheral p: CBPeripheral, error e: Error?) {
        fail("设备断开：\(e?.localizedDescription ?? "?")")
    }
    func peripheral(_ p: CBPeripheral, didDiscoverServices e: Error?) {
        guard let s = p.services?.first(where: { $0.uuid == Link.service }) else { return fail("设备上没有 immurok 服务") }
        p.discoverCharacteristics([Link.cmdUUID, Link.rspUUID], for: s)
    }
    func peripheral(_ p: CBPeripheral, didDiscoverCharacteristicsFor s: CBService, error e: Error?) {
        cmdChar = s.characteristics?.first { $0.uuid == Link.cmdUUID }
        guard cmdChar != nil, let rsp = s.characteristics?.first(where: { $0.uuid == Link.rspUUID }) else {
            return fail("缺少命令或应答特征")
        }
        p.setNotifyValue(true, for: rsp)
    }
    func peripheral(_ p: CBPeripheral, didUpdateNotificationStateFor c: CBCharacteristic, error e: Error?) {
        if let e { return fail("订阅失败：\(e.localizedDescription)") }
        cond.lock(); ready = c.isNotifying; cond.broadcast(); cond.unlock()
    }
    func peripheral(_ p: CBPeripheral, didWriteValueFor c: CBCharacteristic, error e: Error?) {
        if let e { fail("写命令失败：\(e.localizedDescription)") }
    }
    func peripheral(_ p: CBPeripheral, didUpdateValueFor c: CBCharacteristic, error e: Error?) {
        guard c.uuid == Link.rspUUID, let v = c.value, !v.isEmpty else { return }
        let f = [UInt8](v)
        if f[0] == 0xF0 && f.count == 6 { return }   // 连接参数变化，与测试无关
        // 只打头两字节：App 自己的应答也会到这里，可能带密钥内容。
        if verbose { print("      RX \(hex(Array(f.prefix(2))))\(f.count > 2 ? "… (\(f.count)B)" : "")") }
        cond.lock(); frames.append(f); cond.broadcast(); cond.unlock()
    }

    func drain() { cond.lock(); frames.removeAll(); cond.unlock() }

    /// 取下一帧；超时返回 nil，链路出错抛出。
    func next(until end: Date) throws -> [UInt8]? {
        cond.lock(); defer { cond.unlock() }
        while frames.isEmpty {
            if let e = error { throw Failure(e) }
            if !cond.wait(until: end) && frames.isEmpty { return nil }
        }
        return frames.removeFirst()
    }

    func send(_ cmd: UInt8, _ payload: [UInt8] = []) {
        if verbose { print("      TX \(hex([cmd, UInt8(payload.count)] + payload))") }
        queue.async { [self] in
            guard let d = dev, let c = cmdChar else { return }
            d.writeValue(Data([cmd, UInt8(payload.count)] + payload), for: c, type: .withResponse)
        }
    }

    /// 发命令并等到符合条件的应答；途中的其他帧放进 skipped。
    func ask(_ cmd: UInt8, _ payload: [UInt8] = [], timeout: Double = 5, skipped: inout [[UInt8]],
             accept: ([UInt8]) -> Bool) throws -> [UInt8] {
        send(cmd, payload)
        let end = Date().addingTimeInterval(timeout)
        while let f = try next(until: end) {
            if accept(f) { return f }
            skipped.append(f)
        }
        throw Failure("命令 0x\(hex([cmd])) \(Int(timeout)) 秒没有应答")
    }
}

func hex(_ b: [UInt8]) -> String { b.map { String(format: "%02x", $0) }.joined(separator: " ") }

// MARK: - 设备命令

let link = Link()
let OK: [UInt8] = [0x00], NO_MATCH: [UInt8] = [0x07], TIMEOUT: [UInt8] = [0x06], WAIT_FP: [UInt8] = [0x11]

struct Status { let bitmap: UInt8, paired: UInt8, ver: (Int, Int, Int), build: String }

func status() throws -> Status {
    var s: [[UInt8]] = []
    let r = try link.ask(0x01, skipped: &s) { $0.count >= 9 && $0[0] == 0 }
    return Status(bitmap: r[1], paired: r[2], ver: (Int(r[4]), Int(r[5]), Int(r[6])), build: hex([r[7], r[8]]).replacingOccurrences(of: " ", with: ""))
}

/// 撤销。应答是屏障：它之前到的帧都属于旧请求，直接丢弃。
func revoke() throws {
    var s: [[UInt8]] = []
    let r = try link.ask(0x35, skipped: &s) { $0 == [0x35, 0x00] || $0 == [0xFD] || $0 == [0xFF] }
    if r == [0xFF] { throw Failure("设备不认识 0x35（固件早于 1.9.7）") }
    if r == [0xFD] { throw Failure("设备忙，没有撤销") }
}

/// 发 AUTH_REQUEST。[0x11] 之前就冒出 [0x00] 说明没有新触摸也放行了。
func request() throws {
    var s: [[UInt8]] = []
    _ = try link.ask(0x33, skipped: &s) { $0 == WAIT_FP }
    if s.contains(OK) { throw Failure("请求刚发出就通过了") }
}

func cancel() throws {
    var s: [[UInt8]] = []
    _ = try link.ask(0x37, skipped: &s) { $0 == OK }
}

/// 冷却期是否有效。读一个不存在的 API 条目（idx 255）的保密区：
/// 冷却中放行后因条目不存在回 0xFE，否则先要指纹回 0x11。不挂起请求，也读不到任何密钥。
func cooldownActive() throws -> Bool {
    var s: [[UInt8]] = []
    return try link.ask(0x61, [2, 255, 32], skipped: &s) { $0 == WAIT_FP || $0 == [0xFE] } == [0xFE]
}

func waitMatch(_ seconds: Double = 26) throws {
    let end = Date().addingTimeInterval(seconds)
    while let f = try link.next(until: end) {
        if f == OK { return }
        if f == NO_MATCH { print("      没认出，抬起来再摸一次") }
        if f == TIMEOUT { break }
    }
    throw Failure("没等到指纹通过（超时，或连续 3 次没认出）")
}

/// seconds 内收到的认证结果（通过 / 没认出 / 超时）。
func results(for seconds: Double) throws -> [[UInt8]] {
    let end = Date().addingTimeInterval(seconds)
    var out: [[UInt8]] = []
    while let f = try link.next(until: end) { if [OK, NO_MATCH, TIMEOUT].contains(f) { out.append(f) } }
    return out
}

// MARK: - 操作提示

func say(_ s: String) { print("   \u{1B}[1;33m☞ \(s)\u{1B}[0m") }
func info(_ s: String) { print("      \(s)") }
func enter(_ s: String) throws {
    tcflush(STDIN_FILENO, TCIFLUSH)      // 普通触摸可能让 App 发一个回车
    print("   \(s)，按回车开始 ", terminator: "")
    guard readLine() != nil else { throw Failure("需要在终端里交互运行") }
}
func yes(_ s: String) -> Bool {
    tcflush(STDIN_FILENO, TCIFLUSH)
    print("   \(s) [y/n] ", terminator: "")
    return (readLine() ?? "").lowercased().hasPrefix("y")
}

// MARK: - 用例

struct Invalid: Error { let msg: String }
struct Case { let title: String; let touch: Bool; let run: () throws -> String }

/// 先通过一次认证并让手指留在传感器上，然后撤销、发新请求，确认压着的手指过不了。
func heldFinger(cancelBetween: Bool) throws -> String {
    try enter("准备好用已登记的手指")
    try revoke(); try request()
    say("按住传感器，不要松，直到提示抬手")
    try waitMatch()
    try revoke()                       // 手指还在上面
    if cancelBetween { try request(); try cancel() }
    try request()
    info("已撤销并重新请求，继续按住 4 秒…")
    let held = try results(for: 4)
    say("现在抬手，先别再摸")
    let lifted = try results(for: 3)
    guard yes("刚才是一直按着、抬手后没再碰吗？") else { throw Invalid(msg: "操作不符合要求，请重跑") }
    if held.contains(OK) { throw Failure("手指没抬起，旧触摸通过了新请求") }
    if lifted.contains(OK) { throw Failure("抬手之后没有新触摸，请求却通过了") }
    // 回答问题可能用掉不少时间，重新发一次请求再等新触摸。
    try revoke(); try request()
    say("再摸一次")
    try waitMatch()
    return "压着不通过，抬手后新触摸才通过"
}

let cases: [Case] = [
    Case(title: "命令应答：空闲时连发 5 次都回 [35 00]", touch: false) {
        var ms: [Int] = []
        for _ in 0..<5 { let t = Date(); try revoke(); ms.append(Int(Date().timeIntervalSince(t) * 1000)) }
        return "应答耗时 \(ms.map(String.init).joined(separator: "/")) ms"
    },
    Case(title: "撤销等待中的密钥请求（约 28 秒，别碰传感器）", touch: false) {
        // 用密钥类请求而不是 AUTH_REQUEST：后者超时是静默的，撤没撤掉看不出来。
        // 密钥类请求没撤掉的话，设备 25 秒时会发 [06]。条目 255 不存在，误触也算不出动态码。
        try revoke()
        var s: [[UInt8]] = []
        _ = try link.ask(0x69, [255, 0, 0, 0, 0], skipped: &s) { $0 == WAIT_FP }
        try revoke()
        let end = Date().addingTimeInterval(28)
        while let f = try link.next(until: end) {
            if f == TIMEOUT { throw Failure("请求没撤掉，设备仍等到了超时") }
            if f[0] == 0x21 || f.count == 1 { throw Invalid(msg: "期间有触摸或其他操作（收到 \(hex([f[0]]))），请重跑") }
        }
        return "28 秒内没有超时通知"
    },
    Case(title: "撤销等待中的 AUTH_REQUEST", touch: true) {
        try enter("准备好用已登记的手指")
        try request(); try revoke()
        say("轻点一下传感器就松开（别长按，否则会锁屏）")
        let end = Date().addingTimeInterval(20)
        while let f = try link.next(until: end) {
            if f == OK { throw Failure("请求没撤掉，触摸通过了它") }
            if f[0] == 0x21 {
                Thread.sleep(forTimeInterval: 1)     // 等 App 的确认应答过去
                return "触摸只按普通触摸上报，没有通过认证"
            }
        }
        throw Invalid(msg: "20 秒内没认出手指，请重跑")
    },
    Case(title: "撤销 10 秒冷却期", touch: true) {
        try enter("准备好用已登记的手指")
        try revoke()
        if try cooldownActive() { throw Failure("撤销之后冷却期仍有效") }
        try request()
        say("摸一下传感器")
        try waitMatch()
        guard try cooldownActive() else { throw Invalid(msg: "通过认证后没进入冷却期，没法验证撤销") }
        try revoke()
        if try cooldownActive() { throw Failure("撤销之后冷却期仍有效") }
        return "认证后免验证，撤销后立刻重新要指纹"
    },
    Case(title: "压着的手指不能通过新请求", touch: true) { try heldFinger(cancelBetween: false) },
    Case(title: "撤销后再取消（GATE_CANCEL），压着的手指仍不能通过", touch: true) { try heldFinger(cancelBetween: true) },
    Case(title: "按住时反复撤销和请求，传感器不失灵", touch: true) {
        try enter("准备好用已登记的手指")
        say("按住传感器，不要松，直到提示抬手（约 8 秒）")
        var passed = 0, rounds = 0
        let end = Date().addingTimeInterval(8)
        while Date() < end {
            try revoke(); try request(); rounds += 1
            passed += try results(for: 0.3).filter { $0 == OK }.count
        }
        passed += try results(for: 2).filter { $0 == OK }.count
        say("现在抬手")
        Thread.sleep(forTimeInterval: 2)
        guard yes("刚才是一直按着、只按了一次吗？") else { throw Invalid(msg: "操作不符合要求，请重跑") }
        // 手指刚好落在两次撤销之间时，第一次通过是合理的；同一次按压不能有第二次。
        if passed > 1 { throw Failure("同一次按压通过了 \(passed) 次") }
        try revoke(); try request()
        say("再摸一次，确认传感器还正常")
        try waitMatch()
        return "\(rounds) 轮，按压期间通过 \(passed) 次，之后触摸正常"
    },
]

// MARK: - 入口

let args = Array(CommandLine.arguments.dropFirst())
if args.contains("-h") || args.contains("--help") {
    print("用法: run.sh [--auto] [-v] [用例编号 …]\n  --auto  只跑不用摸传感器的用例\n  -v      显示收发的命令\n")
    for (i, c) in cases.enumerated() { print("  \(i + 1). \(c.title)\(c.touch ? "（需要触摸）" : "")") }
    exit(0)
}
let auto = args.contains("--auto")
link.verbose = args.contains("-v")
let rest = args.filter { $0 != "--auto" && $0 != "-v" }
let only = rest.compactMap(Int.init)
if only.count != rest.count || only.contains(where: { !(1...cases.count).contains($0) }) {
    print("不认识的参数，见 --help"); exit(2)
}

// Ctrl+C 时把还挂着的请求撤掉，别让设备一直闪。
signal(SIGINT, SIG_IGN)
let sig = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
sig.setEventHandler { link.send(0x37); Thread.sleep(forTimeInterval: 0.8); print("\n已中断"); exit(130) }
sig.resume()

do {
    try link.open()
    let before = try status()
    print("设备固件 \(before.ver.0).\(before.ver.1).\(before.ver.2).\(before.build)")
    guard before.ver >= (1, 9, 7) else { throw Failure("AUTH_REVOKE 需要 1.9.7 或更新的固件") }
    guard before.paired == 1, before.bitmap & 0x1F != 0 else { throw Failure("设备没配对，或没有登记认证指纹") }
    print("测试期间别用 sudo、锁屏或 immurok App，它们共用同一台设备。\n")

    var failed = 0, invalid = 0, ran = 0
    for (i, c) in cases.enumerated() where only.isEmpty || only.contains(i + 1) {
        if auto && c.touch { continue }
        print("[\(i + 1)] \(c.title)")
        ran += 1
        link.drain()
        do { print("   \u{1B}[32m通过\u{1B}[0m  \(try c.run())\n") }
        catch let e as Invalid { invalid += 1; print("   \u{1B}[33m无效\u{1B}[0m  \(e.msg)\n") }
        catch let e as Failure { failed += 1; print("   \u{1B}[31m失败\u{1B}[0m  \(e.msg)\n") }
        try? cancel()
    }
    let after = try status()
    if (after.bitmap, after.paired) != (before.bitmap, before.paired) {
        failed += 1; print("\u{1B}[31m失败\u{1B}[0m  测试前后指纹或配对状态变了")
    }
    print("共 \(ran) 项：通过 \(ran - min(failed, ran) - invalid)，失败 \(failed)，无效 \(invalid)")
    exit(failed > 0 ? 1 : invalid > 0 ? 3 : 0)
} catch let e as Failure {
    print("\u{1B}[31m错误\u{1B}[0m  \(e.msg)"); exit(2)
}
