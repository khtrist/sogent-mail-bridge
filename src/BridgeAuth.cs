using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;

public sealed class BridgeAuth(IConfiguration config, IWebHostEnvironment env) {
    public static string Issuer => BridgeSettings.Issuer;
    public static string Resource => Issuer+"/mcp";
    public static string Client => BridgeSettings.ClientId;
    public static string Redirect => BridgeSettings.RedirectUri;
    public const string LegacyScopes = "mail:read mail:propose"; public const string Scopes = "mail:read mail:propose mail:send";
    private record Flow(string State,string Challenge,string Resource,string Scope,DateTimeOffset Expires);
    private record Token(string Resource,string Scope,DateTimeOffset Expires,string OwnerBinding,string? Family=null);
    private record RefreshFamily(string Scope,string OwnerBinding,DateTimeOffset Expires,DateTimeOffset IdleExpires,string CurrentHash,string[] UsedHashes,bool Revoked);
    private string Root=>Path.Combine(env.ContentRootPath,"App_Data","mail-auth-v03");
    private string StateDir(string kind) { var d=Path.Combine(Root,kind); Directory.CreateDirectory(d); return d; }
    private string KeyPath(string kind,string key)=>Path.Combine(StateDir(kind),Hash(key)+".json");
    private bool Put<T>(string kind,string key,T value) {
      var p=KeyPath(kind,key); var tmp=p+"."+Guid.NewGuid().ToString("N")+".tmp";
      try { File.WriteAllText(tmp,JsonSerializer.Serialize(value)); File.Move(tmp,p,false); return true; }
      catch(IOException) { return false; }
      finally { if(File.Exists(tmp))File.Delete(tmp); }
    }
    private T? Take<T>(string kind,string key) where T:class {
      var p=KeyPath(kind,key); var claim=p+"."+Guid.NewGuid().ToString("N")+".claimed";
      try { File.Move(p,claim,false); } catch(IOException) { return null; }
      try { return JsonSerializer.Deserialize<T>(File.ReadAllText(claim)); }
      catch(IOException) { return null; } catch(JsonException) { return null; }
      finally { File.Delete(claim); }
    }
    private T? Read<T>(string kind,string key) where T:class {
      try { return JsonSerializer.Deserialize<T>(File.ReadAllText(KeyPath(kind,key))); }
      catch(IOException) { return null; } catch(JsonException) { return null; }
    }
    private int Cleanup(string kind,TimeSpan keep) {
      var files=Directory.EnumerateFiles(StateDir(kind)).ToArray(); int count=0;
      foreach(var p in files) { try { if(File.GetLastWriteTimeUtc(p)<DateTime.UtcNow-keep)File.Delete(p);else count++; } catch(IOException){} }
      return count;
    }
    private string CurrentOwnerBinding()=>Hash(config["MAIL_MCP_TOKEN"]??"");
    static string NewKey()=>WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32));
    static string Hash(string v)=>Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(v)));
    public bool Owner(string value) {
      var expected=config["MAIL_MCP_TOKEN"];
      return expected is {Length:>=32} && CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(value)),SHA256.HashData(Encoding.UTF8.GetBytes(expected)));
    }
    public bool ValidAccess(string token) => Read<Token>("tokens",token) is {} v && v.Expires>DateTimeOffset.UtcNow && v.Resource==Resource && (v.Scope==Scopes||v.Scope==LegacyScopes) && v.OwnerBinding==CurrentOwnerBinding() && (v.Family is null || Read<RefreshFamily>("refresh-families",v.Family) is {Revoked:false} fam && fam.Expires>DateTimeOffset.UtcNow && fam.IdleExpires>DateTimeOffset.UtcNow && fam.OwnerBinding==CurrentOwnerBinding() && (v.Scope==fam.Scope || v.Scope==LegacyScopes && fam.Scope==Scopes));
    public bool CanSend(string token) => ValidAccess(token) && Read<Token>("tokens",token) is {} v && v.Scope.Split(' ').Contains("mail:send");
    static bool IsChallenge(string s)=>s.Length==43 && s.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_');
    static bool IsVerifier(string s)=>s.Length is >=43 and <=128 && s.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_' or '.' or '~');
    static bool IsScope(string s)=>s.Split(' ',StringSplitOptions.RemoveEmptyEntries).Order().SequenceEqual(Scopes.Split(' ').Order()) || s.Split(' ',StringSplitOptions.RemoveEmptyEntries).Order().SequenceEqual(LegacyScopes.Split(' ').Order());
    static bool RefreshPart(string s)=>s.Length==43 && s.All(c=>char.IsAsciiLetterOrDigit(c)||c is '-' or '_');
    private bool ReplaceFamily(string family,RefreshFamily value) {
      var p=KeyPath("refresh-families",family);var tmp=p+"."+Guid.NewGuid().ToString("N")+".tmp";
      try {File.WriteAllText(tmp,JsonSerializer.Serialize(value));File.Move(tmp,p,true);return true;}
      catch(IOException){return false;}finally{if(File.Exists(tmp))File.Delete(tmp);}
    }
    private IResult Issue(string scope) {
      var family=NewKey();var refresh=family+"."+NewKey();var binding=CurrentOwnerBinding();var now=DateTimeOffset.UtcNow;
      if(Cleanup("refresh-families",TimeSpan.FromDays(100))>=2000 || Cleanup("tokens",TimeSpan.FromHours(9))>=1000)return Results.StatusCode(429);
      if(!Put("refresh-families",family,new RefreshFamily(scope,binding,now.AddDays(90),now.AddDays(30),Hash(refresh),Array.Empty<string>(),false)))return Results.StatusCode(503);
      var access=NewKey();
      if(!Put("tokens",access,new Token(Resource,scope,now.AddHours(8),binding,family)))return Results.StatusCode(503);
      return Results.Json(new{access_token=access,refresh_token=refresh,token_type="Bearer",expires_in=28800,scope});
    }
    private IResult Refresh(IFormCollection f) {
      var parts=f["refresh_token"].ToString().Split('.');
      if(f["client_id"]!=Client || (f.ContainsKey("resource") && f["resource"]!=Resource) || parts.Length!=2 || !RefreshPart(parts[0]) || !RefreshPart(parts[1]))return Results.Json(new{error="invalid_grant"},statusCode:400);
      var family=parts[0];var hash=Hash(f["refresh_token"].ToString());var now=DateTimeOffset.UtcNow;
      try {
        using var gate=new FileStream(KeyPath("refresh-locks",family),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
        var v=Read<RefreshFamily>("refresh-families",family);
        if(v is null || v.Revoked || v.Expires<=now || v.IdleExpires<=now || v.OwnerBinding!=CurrentOwnerBinding())return Results.Json(new{error="invalid_grant"},statusCode:400);
        if(v.CurrentHash!=hash){
          if(v.UsedHashes.Contains(hash) && !ReplaceFamily(family,v with{Revoked=true}))return Results.StatusCode(503);
          return Results.Json(new{error="invalid_grant"},statusCode:400);
        }
        var asked=f["scope"].ToString();
        var granted=v.Scope.Split(' ',StringSplitOptions.RemoveEmptyEntries);
        if(asked.Length>0 && (!IsScope(asked)||asked.Split(' ',StringSplitOptions.RemoveEmptyEntries).Any(x=>!granted.Contains(x))))return Results.Json(new{error="invalid_scope"},statusCode:400);
        var actual=asked.Length>0 && !asked.Split(' ',StringSplitOptions.RemoveEmptyEntries).Contains("mail:send")?LegacyScopes:v.Scope;
        var next=family+"."+NewKey();var access=NewKey();
        if(Cleanup("tokens",TimeSpan.FromHours(9))>=1000)return Results.StatusCode(429);
        if(!Put("tokens",access,new Token(Resource,actual,now.AddHours(8),v.OwnerBinding,family)))return Results.StatusCode(503);
        if(!ReplaceFamily(family,v with{Scope=actual,CurrentHash=Hash(next),UsedHashes=v.UsedHashes.Append(hash).ToArray(),IdleExpires=now.AddDays(30)}))return Results.StatusCode(503);
        return Results.Json(new{access_token=access,refresh_token=next,token_type="Bearer",expires_in=28800,scope=actual});
      }catch(IOException){return Results.StatusCode(503);}
    }
    static string E(string? s)=>WebUtility.HtmlEncode(s??"");
    public static IResult Page(HttpContext ctx,string title,string body) {
       ctx.Response.Headers.CacheControl="no-store";ctx.Response.Headers["Referrer-Policy"]="no-referrer";
       ctx.Response.Headers["Content-Security-Policy"]="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
       return Results.Content("<!doctype html><html><meta charset=utf-8><meta name=viewport content='width=device-width, initial-scale=1'><title>"+E(title)+"</title><style>body{font:16px system-ui;max-width:740px;margin:40px auto;padding:20px;background:#f4f6fa;color:#15243a}main{background:white;padding:24px;border-radius:12px}input,button{font:inherit;padding:12px;margin:8px 0;width:100%;box-sizing:border-box}pre{white-space:pre-wrap;overflow-wrap:anywhere}button{background:#134d75;color:white;border:0;border-radius:8px}</style><main><h1>"+E(title)+"</h1>"+body+"</main></html>","text/html; charset=utf-8");
    }
    public void Map(WebApplication app) {
      object Metadata()=>new{resource=Resource,authorization_servers=new[]{Issuer},scopes_supported=Scopes.Split(' ')};
      app.MapGet("/.well-known/oauth-protected-resource",Metadata);
      app.MapGet("/.well-known/oauth-protected-resource/mcp",Metadata);
      app.MapGet("/.well-known/oauth-authorization-server",()=>Results.Json(new{issuer=Issuer,authorization_endpoint=Issuer+"/oauth/authorize",token_endpoint=Issuer+"/oauth/token",authorization_response_iss_parameter_supported=true,client_id_metadata_document_supported=true,response_types_supported=new[]{"code"},grant_types_supported=new[]{"authorization_code","refresh_token"},token_endpoint_auth_methods_supported=new[]{"none"},code_challenge_methods_supported=new[]{"S256"},scopes_supported=Scopes.Split(' ')}));
      app.MapGet("/oauth/authorize",(HttpContext ctx)=>{
        if(!BridgeSettings.SecureRequest(ctx)) return Results.BadRequest();
        var q=ctx.Request.Query;
        string client=q["client_id"].ToString(), redirect=q["redirect_uri"].ToString(), state=q["state"].ToString(), challenge=q["code_challenge"].ToString(), resource=q["resource"].ToString(),scope=q["scope"].ToString();
        if(client!=Client||redirect!=Redirect||q["response_type"]!="code"||q["code_challenge_method"]!="S256"||!IsChallenge(challenge)||state.Length is <1 or >2048||resource!=Resource||!IsScope(scope))return Results.BadRequest("Invalid or unsupported OAuth request.");

        if(Cleanup("requests",TimeSpan.FromMinutes(15))>=100)return Results.StatusCode(429);
        var id=NewKey();if(!Put("requests",id,new Flow(state,challenge,resource,scope.Split(' ',StringSplitOptions.RemoveEmptyEntries).Contains("mail:send")?Scopes:LegacyScopes,DateTimeOffset.UtcNow.AddMinutes(10))))return Results.StatusCode(503);
        return Page(ctx,"Sogent Mail · Authorize","<p>Connect an MCP client to <strong>configured mailboxes</strong>. Read inbox and propose emails. To enable direct sending, explicitly choose the permission below.</p><form method=post action='/oauth/authorize'><input type=hidden name=request value='"+E(id)+"'><label>Private owner key<input type=password name=key required autocomplete=current-password></label><label><input type=checkbox name=allow_send value=1> Allow this MCP client to request sending from configured mailboxes. Each immutable proposal must separately be approved on the owner review page.</label><button>Authorize selected permissions</button></form>");
      });
      app.MapPost("/oauth/authorize",async (HttpContext ctx)=>{
        if(!BridgeSettings.SecureRequest(ctx))return Results.BadRequest();
        if(!ctx.Request.HasFormContentType)return Results.BadRequest();
        var f=await ctx.Request.ReadFormAsync();
        var flow=Take<Flow>("requests",f["request"].ToString()); if(flow is null||flow.Expires<=DateTimeOffset.UtcNow)return Page(ctx,"Request expired","<p>The connection request is expired or has already been used. Restart the connection.</p>"); if(!Owner(f["key"].ToString()))return Page(ctx,"Key not accepted","<p>The owner key does not match the server configuration. Restart the connection and enter the exact configured private owner key.</p>");
        var code=NewKey();if(Cleanup("codes",TimeSpan.FromMinutes(5))>=100||!Put("codes",code,flow with{Scope=f["allow_send"]=="1"&&flow.Scope.Split(' ').Contains("mail:send")?Scopes:LegacyScopes,Expires=DateTimeOffset.UtcNow.AddMinutes(2)}))return Results.StatusCode(503);
        var callback=QueryHelpers.AddQueryString(Redirect,new Dictionary<string,string?>{{"code",code},{"state",flow.State},{"iss",Issuer}}); return Page(ctx,"Authorization successful","<p>Owner key accepted. Continue to the client to finish the secure connection.</p><p><a rel='noreferrer' href='"+E(callback)+"'>Continue to the client</a></p>");
      });
      app.MapPost("/oauth/token",async (HttpContext ctx)=>{
        ctx.Response.Headers.CacheControl="no-store";
        if(!BridgeSettings.SecureRequest(ctx))return Results.BadRequest();
        if(!ctx.Request.HasFormContentType)return Results.BadRequest();
        var f=await ctx.Request.ReadFormAsync();
        if(f["grant_type"]=="refresh_token")return Refresh(f);
        string code=f["code"].ToString(),verifier=f["code_verifier"].ToString();
        if(f["grant_type"]!="authorization_code"||f["client_id"]!=Client||f["redirect_uri"]!=Redirect||f["resource"]!=Resource||!IsVerifier(verifier)||Take<Flow>("codes",code) is not {} flow||flow.Expires<=DateTimeOffset.UtcNow||flow.Challenge!=WebEncoders.Base64UrlEncode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))))return Results.Json(new{error="invalid_grant"},statusCode:400);
        return Issue(flow.Scope);
      });
    }
}
