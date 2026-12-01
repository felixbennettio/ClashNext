import CNProfile

func summary(_ bytes: [UInt8], _ nodes: inout UInt32, _ groups: inout UInt32, _ rules: inout UInt32) -> UInt32 {
    bytes.withUnsafeBufferPointer { buffer in
        cn_profile_summary(buffer.baseAddress, buffer.count, &nodes, &groups, &rules)
    }
}

var nodes: UInt32 = 99
var groups: UInt32 = 99
var rules: UInt32 = 99
let valid = Array("proxies: [{type: http, name: edge, server: example.org, port: 443}]\nproxy-groups: [{name: Main, type: select, proxies: [edge]}]\nrules: ['DOMAIN,example.org,Main', 'MATCH,DIRECT']".utf8)
precondition(summary(valid, &nodes, &groups, &rules) == 0)
precondition(nodes == 1 && groups == 1 && rules == 2)
for invalid in [[UInt8](), [0xff], Array("rules: ['MATCH,missing']".utf8)] {
    precondition(summary(invalid, &nodes, &groups, &rules) != 0)
    precondition(nodes == 1 && groups == 1 && rules == 2)
}
