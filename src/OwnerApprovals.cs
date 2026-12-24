using System.Net;
using System.Text.Json;
using System.Security.Cryptography;
using System.Text;

public static class OwnerApprovals {
    private static string Dir=>Path.Combine(BridgeSettings.PrivateRoot,"approvals");
    private static bool Valid(string type,string id)=>(type=="smtp"||type=="zoho")&&id.Length==64&&id.All(Uri.IsHexDigit);
    private static string FileFor(string type,string id)=>Path.Combine(Dir,type+"-"+id.ToLowerInvariant()+".approval");
    public static string Url(string type,string id)=>BridgeSettings.Issuer+"/owner/review/"+type+"/"+id;
    public static bool IsApproved(string type,string id){
        if(!Valid(type,id))return false;
        var p=FileFor(type,id);
        return File.Exists(p)&&File.GetLastWriteTimeUtc(p)>DateTime.UtcNow.AddMinutes(-15);
    }
    private static void Approve(string type,string id){
        if(!Valid(type,id))throw new ArgumentException("Invalid proposal.");
        Directory.CreateDirectory(Dir);
        var p=FileFor(type,id);var temp=p+"."+Guid.NewGuid().ToString("N");
        File.WriteAllText(temp,DateTimeOffset.UtcNow.ToString("O"));File.Move(temp,p,true);
    }
    static string E(string? s)=>WebUtility.HtmlEncode(s??"");
    public static void Map(WebApplication app){
        object View(string kind,string id)=>kind=="smtp"?app.Services.GetRequiredService<SmtpMail>().Status(id):app.Services.GetRequiredService<ZohoApiMail>().SendStatus(id);
        app.MapGet("/owner/review/{kind}/{id}",(HttpContext ctx,string kind,string id)=>{
           if(!Valid(kind,id))return Results.NotFound();
           return BridgeAuth.Page(ctx,"Review immutable email","<form method='post'><label>Owner key<input type='password' name='key' required autocomplete='current-password'></label><button>View exact proposal</button></form>");
        });
        app.MapPost("/owner/review/{kind}/{id}",async (HttpContext ctx,string kind,string id)=>{
           if(!Valid(kind,id)||!ctx.Request.HasFormContentType)return Results.BadRequest();
           var f=await ctx.Request.ReadFormAsync();if(!app.Services.GetRequiredService<BridgeAuth>().Owner(f["key"].ToString()))return Results.StatusCode(403);
           JsonElement d;try{d=JsonSerializer.SerializeToElement(View(kind,id));}catch{return Results.NotFound();}
           var status=d.GetProperty("status").GetString();
           var body="<pre>"+E(JsonSerializer.Serialize(d,new JsonSerializerOptions{WriteIndented=true}))+"</pre>";
           if(status=="pending")body+="<p>Approving this exact email allows one send attempt within 15 minutes. Approval alone does not send.</p><form method='post' action='/owner/approve/"+kind+"/"+id+"'><label>Owner key<input type='password' name='key' required autocomplete='current-password'></label><button>Approve this exact email</button></form>";
           return BridgeAuth.Page(ctx,"Exact email proposal",body);
        });
        app.MapPost("/owner/approve/{kind}/{id}",async (HttpContext ctx,string kind,string id)=>{
           if(!Valid(kind,id)||!ctx.Request.HasFormContentType)return Results.BadRequest();var f=await ctx.Request.ReadFormAsync();
           if(!app.Services.GetRequiredService<BridgeAuth>().Owner(f["key"].ToString()))return Results.StatusCode(403);
           JsonElement d;try{d=JsonSerializer.SerializeToElement(View(kind,id));}catch{return Results.NotFound();}
           if(d.GetProperty("status").GetString()!="pending")return Results.Conflict();
           Approve(kind,id);
           return BridgeAuth.Page(ctx,"Approved","<p>One send attempt is allowed for this immutable proposal within 15 minutes. Return to your MCP client. No email has been sent yet.</p>");
        });
    }
}
