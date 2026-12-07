using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ClashNext.Windows;

public static class Presentation
{
    // Names are profile-controlled and can themselves be URLs or credentials.
    // Keep the original only in memory for controller mutations.
    public static string Alias(string? name, string role) => name switch
    {
        null or "" => "—", "DIRECT" or "GLOBAL" or "REJECT" or "REJECT-DROP" => name,
        _ => role + " " + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(name)))[..8]
    };
    public static string Number(JsonNode? value) => value is JsonValue n && n.TryGetValue<ulong>(out var v) ? v.ToString("N0") : "—";
    public static string Trace(JsonObject trace)
    {
        var dns = (string?)trace["dns_step"]?["status"];
        var rule = (string?)trace["rule_step"]?["status"];
        var action = (string?)trace["final_action"];
        var groups = trace["group_hops"]!.AsArray().Select(h => Alias((string?)h?["group"], "Group"));
        var chain = trace["outbound_chain"]!.AsArray().Select(h => Alias((string?)h?["node"], "Node"));
        var hops = string.Join(" → ", groups.Concat(chain));
        return $"Live decision · DNS {SafeCode(dns)} → rule {SafeCode(rule)} #{Number(trace["rule_step"]?["rule_index"])}\n" +
            (hops.Length == 0 ? "" : hops + " → ") + SafeCode(action);
    }
    private static string SafeCode(string? s) => s is "matched" or "no_match" or "needs_address" or "bypassed_by_mode" or
        "direct" or "proxy" or "reject" or "reject_drop" or "dns_resolved" or "domain_passthrough" or "numeric_ip" or
        "fake_ip_recovered" or "not_requested" or "not_resolved" ? s : "—";
}
