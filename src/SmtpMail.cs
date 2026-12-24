using System.ComponentModel;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MailKit;
using MailKit.Search;
using MimeKit;
using MimeKit.Utils;
using ModelContextProtocol.Server;

public sealed class SmtpMail(MailAccountRegistry registry,IConfiguration config,IWebHostEnvironment env){
    private static readonly SemaphoreSlim Gate=new(1,1);
    private record Draft(string Id,string Mailbox,string Address,string To,string Subject,string Body,string? ReplyId,string[] References,string State,string MessageId,DateTimeOffset Created,string? Receipt=null,string? Archive=null);
    private string Root=>Path.Combine(env.ContentRootPath,"App_Data","smtp-send");
    private string FileFor(string id){if(id.Length!=64||!id.All(Uri.IsHexDigit))throw new ArgumentException("Invalid proposal ID.");return Path.Combine(Root,id+".bin");}
    private byte[] Key()=>SHA256.HashData(Encoding.UTF8.GetBytes("smtp-send-v1:"+(config["MAIL_MCP_TOKEN"]??throw new InvalidOperationException("Owner configuration missing."))));
    private void Save(Draft d){Directory.CreateDirectory(Root);var p=FileFor(d.Id);var tmp=p+"."+Guid.NewGuid().ToString("N");var plaintext=JsonSerializer.SerializeToUtf8Bytes(d);var key=Key();var blob=new byte[28+plaintext.Length];RandomNumberGenerator.Fill(blob.AsSpan(0,12));try{using var g=new AesGcm(key,16);g.Encrypt(blob.AsSpan(0,12),plaintext,blob.AsSpan(28),blob.AsSpan(12,16),Encoding.UTF8.GetBytes(d.Id));File.WriteAllBytes(tmp,blob);File.Move(tmp,p,true);}finally{if(File.Exists(tmp))File.Delete(tmp);CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(plaintext);}}
    private Draft Load(string id){var blob=File.ReadAllBytes(FileFor(id));if(blob.Length<29||blob.Length>65536)throw new InvalidOperationException("Invalid proposal.");var key=Key();var plain=new byte[blob.Length-28];try{using var g=new AesGcm(key,16);g.Decrypt(blob.AsSpan(0,12),blob.AsSpan(28),blob.AsSpan(12,16),plain,Encoding.UTF8.GetBytes(id));return JsonSerializer.Deserialize<Draft>(plain)??throw new InvalidOperationException("Proposal unavailable.");}finally{CryptographicOperations.ZeroMemory(key);CryptographicOperations.ZeroMemory(plain);}}
    private static object View(Draft d)=>new{proposalId=d.Id,from=d.Address,mailbox=d.Mailbox,to=d.To,subject=d.Subject,body=d.Body,inReplyTo=d.ReplyId,status=d.State,messageId=d.MessageId,receipt=d.Receipt,archiveStatus=d.Archive,ownerReviewUrl=OwnerApprovals.Url("smtp",d.Id)};
    public async Task<object> Check(string mailbox,CancellationToken ct){var a=registry.Resolve(mailbox);try{using var c=await registry.ConnectSmtp(a,ct);return new{mailbox=a,authenticated=c.IsAuthenticated,secure=c.IsSecure,receipt=Guid.NewGuid(),serverTime=DateTimeOffset.UtcNow};}catch(MailboxFailure e){return new{mailbox=a,authenticated=false,stage=e.Stage,error=e.Code,receipt=Guid.NewGuid()};}}
    public async Task<object> Propose(string mailbox,string to,string subject,string body,string idempotencyKey,uint? replyUid,uint? uidValidity,CancellationToken ct){
        var account=registry.Resolve(mailbox);var address=registry.Address(account);if(!registry.CanSend(account))throw new ArgumentException("SMTP send not enabled for this account.");
        if(!MimeKit.MailboxAddress.TryParse(to,out var dest)||!string.Equals(to.Trim(),dest.Address,StringComparison.OrdinalIgnoreCase)||to.Contains('\r')||to.Contains('\n')||to.Contains(',')||to.Contains(';')||string.IsNullOrWhiteSpace(subject)||subject.Length>250||subject.Contains('\r')||subject.Contains('\n')||string.IsNullOrWhiteSpace(body)||Encoding.UTF8.GetByteCount(body)>12000||string.IsNullOrWhiteSpace(idempotencyKey)||idempotencyKey.Length>128)throw new ArgumentException("Invalid single-recipient proposal.");
        string? reply=null;string[] references=[];
        if(replyUid.HasValue||uidValidity.HasValue){if(!replyUid.HasValue||replyUid.Value==0||!uidValidity.HasValue)throw new ArgumentException("Both UID and UIDValidity are required.");
          using var c=await registry.Connect(account,ct);var f=c.Inbox;await f.OpenAsync(FolderAccess.ReadOnly,ct);if(f.UidValidity!=uidValidity)throw new InvalidOperationException("Inbox changed; list again.");var uid=new UniqueId(replyUid.Value);var size=await f.FetchAsync(new[]{uid},MessageSummaryItems.Size,ct);if(size.Count!=1||size[0].Size>1024*1024)throw new InvalidOperationException("Message unavailable.");var m=await f.GetMessageAsync(uid,ct);reply=m.MessageId;if(string.IsNullOrWhiteSpace(reply))throw new InvalidOperationException("Original message ID missing.");references=m.References.TakeLast(30).Append(reply).Distinct().ToArray();if(references.Sum(x=>x.Length)>3000)throw new InvalidOperationException("Reply references exceed limit.");}
        var id=Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes("smtp:"+idempotencyKey))).ToLowerInvariant();await Gate.WaitAsync(ct);
        try{if(File.Exists(FileFor(id))){var d=Load(id);if(d.Mailbox!=account||d.To!=dest.Address||d.Subject!=subject||d.Body!=body||d.ReplyId!=reply)throw new InvalidOperationException("Idempotency key already bound.");return View(d);}if(Directory.Exists(Root)&&Directory.EnumerateFiles(Root,"*.bin").Take(2000).Count()>=2000)throw new InvalidOperationException("Outbox limit reached.");var n=new Draft(id,account,address,dest.Address,subject,body,reply,references,"pending",MimeUtils.GenerateMessageId(),DateTimeOffset.UtcNow);Save(n);return View(n);}finally{Gate.Release();}
    }
    public object Status(string proposalId)=>View(Load(proposalId));
    public async Task<object> SendApproved(string id,CancellationToken ct){await Gate.WaitAsync(ct);try{
        var d=Load(id);if(d.State!="pending")return View(d);
        if(!OwnerApprovals.IsApproved("smtp",id))return new{status="owner_approval_required",reviewUrl=OwnerApprovals.Url("smtp",id)};
        if(registry.Address(d.Mailbox)!=d.Address||!registry.CanSend(d.Mailbox))return new{status="blocked",detail="Sender configuration changed."};
        var stage="authenticate";try{using var c=await registry.ConnectSmtp(d.Mailbox,ct);
          var m=new MimeMessage{Subject=d.Subject,MessageId=d.MessageId,Date=d.Created,Body=new TextPart("plain"){Text=d.Body}};m.From.Add(MimeKit.MailboxAddress.Parse(d.Address));m.To.Add(MimeKit.MailboxAddress.Parse(d.To));if(d.ReplyId is not null){m.InReplyTo=d.ReplyId;foreach(var r in d.References)m.References.Add(r);}
          try{using var claim=new FileStream(FileFor(id)+".claim",FileMode.CreateNew,FileAccess.Write,FileShare.None);claim.WriteByte(1);claim.Flush(true);}catch(IOException){return new{status="unknown",detail="Already claimed; reconcile before retry."};}
          d=d with{State="sending"};Save(d);stage="send";var res=await c.SendAsync(m,ct);if(res.AcceptedRecipients.Count!=1||res.RejectedRecipients.Count!=0)throw new InvalidOperationException("SMTP acceptance uncertain.");d=d with{State="smtp_accepted",Receipt=Guid.NewGuid().ToString()};Save(d);stage="archive";
          try{using var imap=await registry.Connect(d.Mailbox,ct);var f=imap.GetFolder(SpecialFolder.Sent);if(f is null){var folders=new List<IMailFolder>();foreach(var ns in imap.PersonalNamespaces)folders.AddRange(await imap.GetFoldersAsync(ns,false,ct));f=folders.SingleOrDefault(x=>x.Name.Equals("Sent",StringComparison.OrdinalIgnoreCase)||x.Name.Equals("Sent Items",StringComparison.OrdinalIgnoreCase));}if(f is null){d=d with{Archive="sent_folder_unavailable"};Save(d);return View(d);}
              await f.OpenAsync(FolderAccess.ReadOnly,ct);var found=await f.SearchAsync(SearchQuery.HeaderContains("Message-ID",d.MessageId),ct);if(found.Count==0&&registry.ShouldArchive(d.Mailbox)){
                  await f.CloseAsync(false,ct);await f.OpenAsync(FolderAccess.ReadWrite,ct);
                  found=await f.SearchAsync(SearchQuery.HeaderContains("Message-ID",d.MessageId),ct);
                  if(found.Count==0){d=d with{Archive="append_uncertain"};Save(d);await f.AppendAsync(m,MessageFlags.Seen,d.Created,ct);found=await f.SearchAsync(SearchQuery.HeaderContains("Message-ID",d.MessageId),ct);}
              }d=d with{Archive=found.Count==1?"verified":found.Count>1?"multiple_existing":d.Archive=="append_uncertain"?"append_uncertain":"not_yet_visible"};Save(d);
          }catch{d=d with{Archive=d.Archive=="append_uncertain"?"append_uncertain":"verification_unavailable"};Save(d);}return View(d);
        }catch{if(stage=="send"){d=d with{State="unknown"};Save(d);return View(d);}if(stage=="archive")return View(d);return new{status="blocked",detail="SMTP authentication failed before sending."};}
    }finally{Gate.Release();}}
}
[McpServerToolType]
public sealed class SmtpMailTools(SmtpMail send,IHttpContextAccessor request,BridgeAuth auth){
    [McpMeta("securitySchemes", JsonValue = """[{"type":"oauth2","scopes":["mail:read","mail:propose"]}]""")]
    [McpServerTool(Name="smtp_check",ReadOnly=true),Description("Verify TLS SMTP authentication for an allowed mailbox. No email sent.")]
    public Task<object> Check(string mailbox,CancellationToken ct)=>send.Check(mailbox,ct);
    [McpMeta("securitySchemes", JsonValue = """[{"type":"oauth2","scopes":["mail:read","mail:propose"]}]""")]
    [McpServerTool(Name="smtp_propose_send",ReadOnly=false),Description("Prepare one immutable email from an allowed mailbox. Optional original IMAP replyUid and uidValidity preserve threading. Does not send.")]
    public Task<object> Propose(string mailbox,string to,string subject,string body,string idempotencyKey,uint? replyUid=null,uint? uidValidity=null,CancellationToken ct=default)=>send.Propose(mailbox,to,subject,body,idempotencyKey,replyUid,uidValidity,ct);
    [McpMeta("securitySchemes", JsonValue = """[{"type":"oauth2","scopes":["mail:read","mail:propose","mail:send"]}]""")]
    [McpServerTool(Name="smtp_send_approved",ReadOnly=false,Destructive=true,Idempotent=true),Description("Send only one immutable proposal after server-side exact owner approval. Requires send scope. Never retry uncertain outcome.")]
    public async Task<object> Send(string proposalId,CancellationToken ct=default){var h=request.HttpContext?.Request.Headers.Authorization.ToString()??"";if(!h.StartsWith("Bearer ",StringComparison.OrdinalIgnoreCase)||!auth.CanSend(h[7..]))return ScopeChallenge.Error();return await send.SendApproved(proposalId,ct);}
    [McpMeta("securitySchemes", JsonValue = """[{"type":"oauth2","scopes":["mail:read","mail:propose"]}]""")]
    [McpServerTool(Name="smtp_send_status",ReadOnly=true),Description("Read proposal status and receipt; SMTP accepted does not prove recipient delivery.")]
    public object Status(string proposalId)=>send.Status(proposalId);
}
