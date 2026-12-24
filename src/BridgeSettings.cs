using System.Net;
using System.Text.RegularExpressions;
using MimeKit;

public sealed record Account(string Id, string Address, string ImapHost, int ImapPort=993, bool ImapStartTls=false,
    string? SmtpHost=null, int SmtpPort=587, bool SmtpStartTls=true, bool SendEnabled=false, bool ArchiveSentIfMissing=false);

public static class BridgeSettings {
    public static string Issuer {get; private set;} = "";
    public static string ClientId {get; private set;} = "";
    public static string RedirectUri {get; private set;} = "";
    public static string ZohoAccountsUrl {get; private set;} = "";
    public static string ZohoMailUrl {get; private set;} = "";
    public static string[] ZohoMailboxes {get; private set;} = [];
    public static IReadOnlyDictionary<string,Account> Accounts {get; private set;} = new Dictionary<string,Account>();
    public static HashSet<string> Origins {get; private set;} = new(StringComparer.Ordinal);
    public static bool LocalDev {get; private set;}
    public static string PrivateRoot {get; private set;} = "";
    static bool SafeHost(string? h)=>!string.IsNullOrEmpty(h)&&Uri.CheckHostName(h)==UriHostNameType.Dns;
    static bool AddressValid(string a)=>MailboxAddress.TryParse(a,out var m)&&m.Address.Equals(a,StringComparison.OrdinalIgnoreCase)&&!a.Contains('\\')&&!a.Contains('\r')&&!a.Contains('\n');
    public static void Initialize(IConfiguration c,IWebHostEnvironment env) {
        LocalDev=env.IsDevelopment();
        var token=c["MAIL_MCP_TOKEN"];
        if(token is null||token.Length<32)throw new InvalidOperationException("Configure a strong randomly generated MAIL_MCP_TOKEN before starting.");
        Issuer=(c["MailBridge:PublicUrl"]??"").TrimEnd('/');
        if(!Uri.TryCreate(Issuer,UriKind.Absolute,out var url)||(!url.Scheme.Equals("https")&&!(LocalDev&&url.IsLoopback&&url.Scheme=="http"))||url.UserInfo!=""||url.Query!=""||url.Fragment!=""||url.AbsolutePath!="/")
            throw new InvalidOperationException("MailBridge:PublicUrl must be an HTTPS origin (HTTP loopback only in Development).");
        ClientId=c["MailBridge:ClientId"]??"https://chatgpt.com/oauth/client.json";
        RedirectUri=c["MailBridge:RedirectUri"]??"https://chatgpt.com/connector_platform_oauth_redirect";
        if(!Uri.TryCreate(RedirectUri,UriKind.Absolute,out var redirect)||(!redirect.Scheme.Equals("https")&&!(LocalDev&&redirect.IsLoopback&&redirect.Scheme=="http"))||redirect.UserInfo!=""||redirect.Fragment!="")
            throw new InvalidOperationException("Invalid registered OAuth redirect URI.");
        Origins=new(c.GetSection("MailBridge:AllowedOrigins").Get<string[]>()??["https://chatgpt.com","https://www.chatgpt.com"],StringComparer.Ordinal);
        var accounts=c.GetSection("MailBridge:Accounts").Get<Account[]>()??[];
        if(accounts.Length>100 || accounts.Any(a=>a.Id is null||!Regex.IsMatch(a.Id,"^[A-Za-z0-9_.-]{1,64}$")||!AddressValid(a.Address)||!SafeHost(a.ImapHost)||a.ImapPort is <1 or >65535||a.SmtpPort is <1 or >65535||(a.SendEnabled&&!SafeHost(a.SmtpHost))))
            throw new InvalidOperationException("Invalid account configuration.");
        Accounts=accounts.ToDictionary(a=>a.Id,StringComparer.OrdinalIgnoreCase);
        ZohoMailboxes=c.GetSection("MailBridge:ZohoMailboxes").Get<string[]>()??[];
        if(ZohoMailboxes.Length>100||ZohoMailboxes.Any(a=>!AddressValid(a))||ZohoMailboxes.Distinct(StringComparer.OrdinalIgnoreCase).Count()!=ZohoMailboxes.Length)
            throw new InvalidOperationException("Invalid Zoho mailbox allowlist.");
        var region=c["MailBridge:ZohoRegion"]??"com";
        if(region is not ("com" or "eu" or "in" or "com.au" or "jp" or "ca" or "sa"))throw new InvalidOperationException("Unsupported Zoho region.");
        ZohoAccountsUrl="https://accounts.zoho."+region;
        ZohoMailUrl="https://mail.zoho."+region;
        PrivateRoot=Path.Combine(env.ContentRootPath,"App_Data");
        Directory.CreateDirectory(PrivateRoot);
    }
    public static bool SecureRequest(HttpContext ctx)=>ctx.Request.IsHttps||(LocalDev&&ctx.Connection.RemoteIpAddress is {} ip&&IPAddress.IsLoopback(ip));
}

public static class Mailbox {
    public static string Limit(string? s,int max)=>s is null?"":s.Length<=max?s:s[..max];
}
public sealed class MailboxFailure(string stage,string code):Exception("Secure mailbox operation failed.") {public string Stage=>stage;public string Code=>code;}
