using System.Threading.RateLimiting;
using System.Text.Json;
using ModelContextProtocol.Server;

var builder=WebApplication.CreateBuilder(args);
BridgeSettings.Initialize(builder.Configuration,builder.Environment);
builder.WebHost.ConfigureKestrel(o=>o.Limits.MaxRequestBodySize=65536);
builder.Services.AddHttpContextAccessor();
builder.Services.AddMcpServer().WithHttpTransport().WithTools<MultiMailTools>().WithTools<SmtpMailTools>().WithTools<ZohoApiTools>();
builder.Services.AddSingleton<BridgeAuth>();
builder.Services.AddSingleton<MailAccountRegistry>();
builder.Services.AddSingleton<SmtpMail>();
builder.Services.AddSingleton<ZohoApiMail>();
builder.Services.AddRateLimiter(o=>{
    o.GlobalLimiter=PartitionedRateLimiter.Create<HttpContext,string>(_=>RateLimitPartition.GetFixedWindowLimiter("bridge",_=>new FixedWindowRateLimiterOptions{PermitLimit=120,Window=TimeSpan.FromMinutes(1),QueueLimit=0}));
    o.RejectionStatusCode=429;
});
var app=builder.Build();
app.UseRateLimiter();
app.Use(async(ctx,next)=>{
    if(!BridgeSettings.SecureRequest(ctx)){ctx.Response.StatusCode=403;return;}
    ctx.Response.Headers.CacheControl="no-store";
    ctx.Response.Headers["Referrer-Policy"]="no-referrer";
    ctx.Response.Headers["X-Content-Type-Options"]="nosniff";
    if(ctx.Request.Path.StartsWithSegments("/mcp")){
        var origin=ctx.Request.Headers.Origin.ToString();
        if(origin.Length>0&&!BridgeSettings.Origins.Contains(origin)){ctx.Response.StatusCode=403;return;}
        var h=ctx.Request.Headers.Authorization.ToString();
        if(!h.StartsWith("Bearer ",StringComparison.OrdinalIgnoreCase)||!app.Services.GetRequiredService<BridgeAuth>().ValidAccess(h[7..])){
            ctx.Response.StatusCode=401;ctx.Response.Headers.WWWAuthenticate="Bearer resource_metadata=\""+BridgeAuth.Issuer+"/.well-known/oauth-protected-resource\", scope=\"mail:read mail:propose mail:send\"";return;
        }
    }
    await next();
});
app.MapGet("/health",()=>Results.Json(new{service="sogent-mail-bridge",version="0.1.0-preview",status="running"}));
app.MapGet("/",()=>Results.Text("Sogent Mail Bridge. See /health and the installation guide."));
app.Services.GetRequiredService<BridgeAuth>().Map(app);
app.Services.GetRequiredService<MailAccountRegistry>().Map(app);
app.Services.GetRequiredService<ZohoApiMail>().Map(app);
OwnerApprovals.Map(app);
app.MapMcp("/mcp");
app.Run();
