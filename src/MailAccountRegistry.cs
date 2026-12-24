using System.Net;
using System.Security.Cryptography;
using System.Text;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Net.Smtp;
using MailKit.Security;

public sealed class MailAccountRegistry(IConfiguration config,BridgeAuth auth) {
    private string Root=>Path.Combine(BridgeSettings.PrivateRoot,"mail-accounts");
    private string FileFor(string id)=>Path.Combine(Root,Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id)))+".bin");
    private byte[] Key()=>SHA256.HashData(Encoding.UTF8.GetBytes("mail-account-v1:"+config["MAIL_MCP_TOKEN"]));
    private static string E(string? s)=>WebUtility.HtmlEncode(s??"");
    public string Resolve(string id)=>BridgeSettings.Accounts.TryGetValue(id??"",out var a)?a.Id:throw new ArgumentException("Mailbox not authorized.");
    private Account AccountFor(string id)=>BridgeSettings.Accounts[Resolve(id)];
    public string Address(string id)=>AccountFor(id).Address;
    public bool CanSend(string id)=>AccountFor(id).SendEnabled;
    public bool ShouldArchive(string id)=>AccountFor(id).ArchiveSentIfMissing;
    private byte[] Binding(string id){var a=AccountFor(id);return Encoding.UTF8.GetBytes(string.Join("|",a.Id,a.Address,a.ImapHost,a.ImapPort,a.ImapStartTls,a.SmtpHost,a.SmtpPort,a.SmtpStartTls));}
    private string? Password(string id) {
        var p=FileFor(id);if(!File.Exists(p))return null;
        var blob=File.ReadAllBytes(p);if(blob.Length<29||blob.Length>4096)throw new InvalidOperationException("Invalid credential record.");
        var key=Key();var text=new byte[blob.Length-28];
        try{using var aes=new AesGcm(key,16);aes.Decrypt(blob.AsSpan(0,12),blob.AsSpan(28),blob.AsSpan(12,16),text,Binding(id));return Encoding.UTF8.GetString(text);}
        finally{CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(text);}
    }
    private void Save(string id,string password){
        Directory.CreateDirectory(Root);
        var key=Key();var bytes=Encoding.UTF8.GetBytes(password);var blob=new byte[28+bytes.Length];RandomNumberGenerator.Fill(blob.AsSpan(0,12));
        var p=FileFor(id);var tmp=p+"."+Guid.NewGuid().ToString("N");
        try{using var aes=new AesGcm(key,16);aes.Encrypt(blob.AsSpan(0,12),bytes,blob.AsSpan(28),blob.AsSpan(12,16),Binding(id));File.WriteAllBytes(tmp,blob);File.Move(tmp,p,true);}
        finally{if(File.Exists(tmp))File.Delete(tmp);CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(bytes);}
    }
    public async Task<ImapClient> Connect(string mailbox,CancellationToken ct,string? supplied=null){
        var a=AccountFor(mailbox);var pw=supplied??Password(a.Id);if(string.IsNullOrEmpty(pw))throw new MailboxFailure("configuration","mailbox_not_connected");
        var c=new ImapClient{Timeout=12000};string stage="connect";
        try{await c.ConnectAsync(a.ImapHost,a.ImapPort,a.ImapStartTls?SecureSocketOptions.StartTls:SecureSocketOptions.SslOnConnect,ct);if(!c.IsSecure)throw new InvalidOperationException("TLS required");stage="authenticate";await c.AuthenticateAsync(a.Address,pw,ct);return c;}
        catch(Exception e){c.Dispose();throw new MailboxFailure(stage,e is MailKit.Security.AuthenticationException?"authentication_rejected":e.GetType().Name);}
    }
    public async Task<SmtpClient> ConnectSmtp(string mailbox,CancellationToken ct){
        var a=AccountFor(mailbox);if(!a.SendEnabled||a.SmtpHost is null)throw new MailboxFailure("configuration","smtp_not_enabled");
        var pw=Password(a.Id);if(string.IsNullOrEmpty(pw))throw new MailboxFailure("configuration","mailbox_not_connected");
        var c=new SmtpClient{Timeout=15000};string stage="connect";
        try{await c.ConnectAsync(a.SmtpHost,a.SmtpPort,a.SmtpStartTls?SecureSocketOptions.StartTls:SecureSocketOptions.SslOnConnect,ct);if(!c.IsSecure)throw new InvalidOperationException("TLS required");stage="authenticate";await c.AuthenticateAsync(a.Address,pw,ct);return c;}
        catch(Exception e){c.Dispose();throw new MailboxFailure(stage,e is MailKit.Security.AuthenticationException?"authentication_rejected":e.GetType().Name);}
    }
    public object List()=>new{accounts=BridgeSettings.Accounts.Values.Select(a=>new{mailbox=a.Id,address=a.Address,configured=File.Exists(FileFor(a.Id)),sendEnabled=a.SendEnabled}),receipt=Guid.NewGuid(),serverTime=DateTimeOffset.UtcNow};
    public void Map(WebApplication app){
      app.MapGet("/owner/mailboxes",(HttpContext ctx)=>BridgeAuth.Page(ctx,"Connect IMAP/SMTP accounts","<p>Only configured account IDs are allowed. Credentials are encrypted on disk. SMTP is enabled separately in server configuration.</p><form method='post'><label>Owner key<input type='password' name='key' required autocomplete='current-password'></label><label>Account<select name='mailbox'>"+string.Join("",BridgeSettings.Accounts.Values.Select(a=>"<option value='"+E(a.Id)+"'>"+E(a.Id)+" ("+E(a.Address)+")</option>"))+"</select></label><label>Provider password or app password<input type='password' name='password' maxlength='512' required autocomplete='off'></label><label><input type='checkbox' name='consent' value='1' required> Connect the selected mailbox.</label><button>Verify and save</button></form>"));
      app.MapPost("/owner/mailboxes",async (HttpContext ctx)=>{
        if(!ctx.Request.HasFormContentType)return Results.BadRequest();var f=await ctx.Request.ReadFormAsync();
        if(!auth.Owner(f["key"].ToString())||f["consent"]!="1")return Results.StatusCode(403);
        var id=Resolve(f["mailbox"].ToString());var pw=f["password"].ToString();if(pw.Length<1||pw.Length>512)return Results.BadRequest();
        using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try{using var c=await Connect(id,timeout.Token,pw);await c.Inbox.OpenAsync(FolderAccess.ReadOnly,timeout.Token);Save(id,pw);return BridgeAuth.Page(ctx,"Connected","<p>Verified read-only IMAP connection. No email sent.</p>");}
        catch(MailboxFailure e){return BridgeAuth.Page(ctx,"Connection failed","<p>"+E(e.Code)+"</p>");}
      });
    }
}
