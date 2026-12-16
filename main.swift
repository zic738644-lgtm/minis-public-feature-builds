import Foundation

// Run only with the standalone production policy + original LocalOnlyProviders.
// Synthetic sentinel bytes only. NEVER constructs the Security adapter.
final class MemorySecurity: ProviderCredentialSecurityAdapter {
    var items: [Bool: Data] = [:]
    var updates: [Int32] = []
    var adds: [Int32] = []
    var reads: [Int32] = []
    var deletes: [Int32] = []
    var events: [String] = []
    var mismatchAtRead: Int?
    private var readCount = 0
    func update(_ value: Data, synchronizable: Bool) -> Int32 {
        events.append("update:\(synchronizable)")
        let status = updates.isEmpty ? (items[synchronizable] == nil ? -25300 : 0) : updates.removeFirst()
        if status == 0 { items[synchronizable] = value }
        return status
    }
    func add(_ value: Data, synchronizable: Bool) -> Int32 {
        events.append("add:\(synchronizable)")
        let status = adds.isEmpty ? (items[synchronizable] == nil ? 0 : -25299) : adds.removeFirst()
        if status == 0 { items[synchronizable] = value }
        return status
    }
    func read(synchronizable: Bool) -> (status: Int32, value: Data?) {
        events.append("read:\(synchronizable)"); readCount += 1
        let status: Int32 = reads.isEmpty ? (items[synchronizable] == nil ? -25300 : 0) : reads.removeFirst()
        let value = mismatchAtRead == readCount ? Data("SYNTHETIC-WRONG".utf8) : items[synchronizable]
        return (status, status == 0 ? value : nil)
    }
    func remove(synchronizable: Bool) -> Int32 {
        events.append("remove:\(synchronizable)")
        let status = deletes.isEmpty ? (items[synchronizable] == nil ? -25300 : 0) : deletes.removeFirst()
        if status == 0 { items.removeValue(forKey: synchronizable) }
        return status
    }
}

let old = Data("SYNTHETIC-OLD-NOT-A-KEY".utf8)
let new = Data("SYNTHETIC-NEW-NOT-A-KEY".utf8)
var count = 0
func check(_ name: String, _ body: () -> Bool) {
    precondition(body(), "FAIL \(name)"); count += 1
    print("PASS \(name)")
}
func save(_ m: MemorySecurity, _ sync: Bool = true) -> ProviderCredentialSaveResult {
    ProviderCredentialWriter.save(new, synchronizable: sync, using: m)
}
func isUncertain(_ result: ProviderCredentialSaveResult) -> Bool {
    if case .uncertain = result { return true }; return false
}
check("existing update, no add, cleanup only after read") {
    let m = MemorySecurity(); m.items = [true: old, false: old]
    return save(m) == .verified && m.items == [true: new]
        && m.events == ["update:true", "read:true", "remove:false", "read:true"]
}
check("not found adds") {
    let m = MemorySecurity()
    return save(m) == .verified && m.events.prefix(2) == ["update:true", "add:true"]
}
check("duplicate retries update once") {
    let m = MemorySecurity(); m.updates = [-25300, 0]; m.adds = [-25299]
    return save(m) == .verified && m.events.filter { $0 == "update:true" }.count == 2
}
check("duplicate recovery failure is bounded") {
    let m = MemorySecurity(); m.updates = [-25300, -25299]; m.adds = [-25299]
    return save(m) == .failed(stage: "write", status: -25299) && m.events.count == 3
}
for status in [Int32(-34018), Int32(-25308), Int32(-25291), Int32(-50)] {
    check("update failure \(status) retains old and no delete") {
        let m = MemorySecurity(); m.items = [true: old, false: old]; m.updates = [status]
        return save(m) == .failed(stage: "write", status: status)
            && m.items == [true: old, false: old] && m.events == ["update:true"]
    }
    check("add failure \(status) retains opposite domain") {
        let m = MemorySecurity(); m.items = [false: old]; m.adds = [status]
        return save(m) == .failed(stage: "write", status: status)
            && m.items == [false: old] && !m.events.contains("remove:false")
    }
}
check("readback error uncertain, no cleanup") {
    let m = MemorySecurity(); m.items = [false: old]; m.reads = [-25308]
    return isUncertain(save(m)) && m.items[false] == old && m.events.last == "read:true"
}
check("readback mismatch uncertain, no cleanup") {
    let m = MemorySecurity(); m.items = [false: old]; m.mismatchAtRead = 1
    return isUncertain(save(m)) && m.items[false] == old && !m.events.contains("remove:false")
}
check("cleanup failure uncertain, stale sync-first key reported") {
    let m = MemorySecurity(); m.items = [true: old]; m.deletes = [-34018]
    return isUncertain(save(m, false)) && m.items[true] == old && m.items[false] == new
}
check("final read error uncertain") {
    let m = MemorySecurity(); m.reads = [0, -25308]
    return isUncertain(save(m))
}
check("final read mismatch uncertain") {
    let m = MemorySecurity(); m.mismatchAtRead = 2
    return isUncertain(save(m))
}
check("empty value performs no Security operation") {
    let m = MemorySecurity(); m.items = [true: old]
    return ProviderCredentialWriter.save(Data(), synchronizable: true, using: m) == .emptyInput
        && m.events.isEmpty && m.items[true] == old
}
check("repeat save is update, no pre-delete") {
    let m = MemorySecurity(); guard save(m) == .verified else { return false }; m.events = []
    return save(m) == .verified && m.events == ["update:true", "read:true", "remove:false", "read:true"]
}
check("LocalOnlyProviders actual Rules selects non-sync domain") {
    let rules = LocalOnlyProviders.Rules(ids: ["local"])
    let m = MemorySecurity(); m.items = [true: old]
    let outcome = ProviderCredentialWriter.save(new, synchronizable: rules.keySynchronizable(instanceID: "local"), using: m)
    return outcome == .verified && m.items == [false: new]
        && rules.keySynchronizable(instanceID: "regular")
}
print("\(count) synthetic policy tests passed; NO real Keychain accessed")
