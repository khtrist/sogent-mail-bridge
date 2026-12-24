"""Synthetic integration test. Starts a loopback server in a temporary directory.
No real mailbox, network provider, or email send is used."""
import base64, hashlib, html, json, os, pathlib, re, secrets, shutil, socket, subprocess, tempfile, time
import urllib.request as u
import urllib.parse as p
import urllib.error as err

ROOT=pathlib.Path(__file__).resolve().parents[1]
DLL=ROOT/"src"/"bin"/"Release"/"net10.0"/"SogentMailBridge.dll"
assert DLL.exists(), "Run dotnet build src/SogentMailBridge.csproj -c Release first."
with socket.socket() as sock:
    sock.bind(("127.0.0.1",0)); port=sock.getsockname()[1]
base=f"http://127.0.0.1:{port}"; resource=base+"/mcp"
client="https://chatgpt.com/oauth/client.json"; redirect="https://chatgpt.com/connector_platform_oauth_redirect"
key=secrets.token_hex(32)
env=os.environ.copy()
env.update(ASPNETCORE_ENVIRONMENT="Development",ASPNETCORE_URLS=base,MAIL_MCP_TOKEN=key,
    MailBridge__PublicUrl=base,MailBridge__Accounts__0__Id="demo",
    MailBridge__Accounts__0__Address="sender@example.invalid",MailBridge__Accounts__0__ImapHost="imap.example.invalid",
    MailBridge__Accounts__0__SmtpHost="smtp.example.invalid",MailBridge__Accounts__0__SendEnabled="true",
    MailBridge__ZohoMailboxes__0="zoho@example.invalid")
def req(path,data=None,h=None,j=False,expected=200):
    headers=dict(h or {}); body=None
    if data is not None:
        body=(json.dumps(data) if j else p.urlencode(data)).encode()
        headers["Content-Type"]="application/json" if j else "application/x-www-form-urlencoded"
    try:
        with u.urlopen(u.Request(base+path,data=body,headers=headers),timeout=15) as r:
            assert r.status==expected,(path,r.status,expected)
            return r.read().decode(),dict(r.headers)
    except err.HTTPError as e:
        assert e.code==expected,(path,e.code,expected)
        return e.read().decode(),dict(e.headers)
def grant(sc,allow):
    verifier=secrets.token_urlsafe(32)
    challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    body,_=req("/oauth/authorize?"+p.urlencode(dict(response_type="code",client_id=client,redirect_uri=redirect,state="synthetic",code_challenge=challenge,code_challenge_method="S256",resource=resource,scope=sc)))
    rid=re.search("name=request value='([^']+)'",body).group(1)
    body,_=req("/oauth/authorize",dict(request=rid,key=key,allow_send=allow))
    href=html.unescape(re.search("href='([^']+)'",body).group(1))
    assert href.startswith(redirect+"?")
    code=p.parse_qs(p.urlparse(href).query)["code"][0]
    token,_=req("/oauth/token",dict(grant_type="authorization_code",client_id=client,redirect_uri=redirect,resource=resource,code=code,code_verifier=verifier))
    return json.loads(token)
def rpc(token,method,args,sid=None,i=1,expected=200):
    headers={"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream"}
    if sid: headers["Mcp-Session-Id"]=sid
    body,heads=req("/mcp",dict(jsonrpc="2.0",id=i,method=method,params=args),headers,True,expected)
    if expected!=200:return {},heads
    return json.loads(body if body.strip().startswith("{") else [x[6:] for x in body.splitlines() if x.startswith("data: ")][-1]),heads
def init(token):
    _,h=rpc(token,"initialize",dict(protocolVersion="2025-11-25",capabilities={},clientInfo=dict(name="smoke",version="1")))
    sid=next((v for k,v in h.items() if k.lower()=="mcp-session-id"),None)
    if sid:
        req("/mcp",dict(jsonrpc="2.0",method="notifications/initialized"),{"Authorization":"Bearer "+token,"Accept":"application/json, text/event-stream","Mcp-Session-Id":sid},True,202)
    return sid
def call(token,sid,name,args,i):
    b,_=rpc(token,"tools/call",dict(name=name,arguments=args),sid,i)
    result=b["result"]
    if result.get("isError"):return result
    if result.get("structuredContent") is not None:return result["structuredContent"]
    return json.loads(result["content"][0]["text"])
with tempfile.TemporaryDirectory(prefix="mail-bridge-smoke-") as tmp:
    log=pathlib.Path(tmp)/"server.log"
    with log.open("w+",encoding="utf-8") as out:
        proc=subprocess.Popen(["dotnet",str(DLL)],cwd=tmp,env=env,stdout=out,stderr=out)
        try:
            for _ in range(60):
                try:req("/health");break
                except Exception:
                    if proc.poll() is not None:raise RuntimeError("Bridge failed to start")
                    time.sleep(.2)
            else:raise RuntimeError("Bridge unavailable")
            req("/mcp",expected=401)
            req("/mcp",h={"Origin":"https://untrusted.example.invalid"},expected=403)
            legacy=grant("mail:read mail:propose","1")
            full=grant("mail:read mail:propose mail:send","1")
            no=grant("mail:read mail:propose mail:send","0")
            assert legacy["scope"]=="mail:read mail:propose"
            assert full["scope"].endswith("mail:send") and no["scope"]==legacy["scope"]
            lt=legacy["access_token"];ft=full["access_token"]
            ls=init(lt);fs=init(ft)
            listed,_=rpc(lt,"tools/list",{},ls,2)
            names={x["name"]:x for x in listed["result"]["tools"]}
            for name in ["smtp_send_approved","zoho_api_send_approved"]:
                assert "mail:send" in names[name]["_meta"]["securitySchemes"][0]["scopes"]
                blocked=call(lt,ls,name,{"proposalId":"synthetic-no-send"},3)
                assert blocked["isError"] and blocked["_meta"]["mcp/www_authenticate"]
            common=dict(to="recipient@example.invalid",subject="Synthetic proposal",body="No external email is sent.",idempotencyKey=secrets.token_hex(16))
            sm=call(ft,fs,"smtp_propose_send",dict(mailbox="demo",**common),4)
            id=sm["proposalId"];assert sm["status"]=="pending"
            again=call(ft,fs,"smtp_propose_send",dict(mailbox="demo",**common),5)
            assert again["proposalId"]==id
            conflict=call(ft,fs,"smtp_propose_send",dict(mailbox="demo",**{**common,"body":"Different"}),6)
            assert conflict.get("isError")
            bad=call(ft,fs,"smtp_propose_send",dict(mailbox="not-allowed",**common),7);assert bad.get("isError")
            blocked=call(ft,fs,"smtp_send_approved",dict(proposalId=id),8)
            assert blocked["status"]=="owner_approval_required"
            zh=call(ft,fs,"zoho_api_propose_send",dict(mailbox="zoho@example.invalid",**common),9)
            zid=zh["proposalId"];assert zh["status"]=="pending"
            blocked=call(ft,fs,"zoho_api_send_approved",dict(proposalId=zid),10)
            assert blocked["status"]=="owner_approval_required"
            req("/owner/approve/zoho/"+zid,{"key":"incorrect"},expected=403)
            review,_=req("/owner/review/zoho/"+zid,{"key":key}); assert "Synthetic proposal" in review and "recipient@example.invalid" in review
            approved,_=req("/owner/approve/zoho/"+zid,{"key":key}); assert "No email has been sent" in approved
            blocked=call(ft,fs,"zoho_api_send_approved",dict(proposalId=zid),11)
            assert blocked["status"]=="blocked" and "scope" in blocked["detail"]
            # Verify refresh rotation and replay revocation.
            nxt,_=req("/oauth/token",dict(grant_type="refresh_token",client_id=client,resource=resource,refresh_token=full["refresh_token"]))
            nxt=json.loads(nxt);assert nxt["refresh_token"]!=full["refresh_token"]
            req("/oauth/token",dict(grant_type="refresh_token",client_id=client,resource=resource,refresh_token=full["refresh_token"]),expected=400)
            req("/mcp",h={"Authorization":"Bearer "+nxt["access_token"]},expected=401)
            print("PASS: anonymous/origin denial, scope consent, scope challenge, immutable proposals, mailbox allowlist, owner approval, no provider send, refresh replay revocation.")
        finally:
            proc.terminate();proc.wait(timeout=15)
