using ModelContextProtocol.Protocol;
using System.Text.Json.Nodes;
public static class ScopeChallenge {
    public static CallToolResult Error() => new() {
        IsError=true,
        Content=[new TextContentBlock {Text="Send scope required. Reauthorize this connection for mail:send."}],
        Meta=new JsonObject {["mcp/www_authenticate"]=new JsonArray("Bearer resource_metadata=\""+BridgeAuth.Issuer+"/.well-known/oauth-protected-resource\", error=\"insufficient_scope\", scope=\"mail:read mail:propose mail:send\"")}
    };
}
