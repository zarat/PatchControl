using Microsoft.AspNetCore.Hosting;
using Microsoft.Data.Sqlite;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using PatchControl.Server.Components;

var folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PatchControl", "Server");
Directory.CreateDirectory(folder);
var store = new Store(Path.Combine(folder, "inventory.db"));
var certificate = ServerCertificate.Load();
var pin = Convert.ToHexString(SHA256.HashData(certificate.RawData));
// Export only the public certificate for optional browser trust. Never change the existing Agent certificate.
try {
    var publicPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PatchControl","Server","dashboard-tls.cer");
    File.WriteAllBytes(publicPath,certificate.Export(X509ContentType.Cert));
    Console.WriteLine($"Dashboard-Zertifikat (öffentlich): {publicPath}");
    Console.WriteLine($"SHA-256: {pin}");
} catch (Exception ex) { Console.WriteLine("Öffentlicher Zertifikatsexport fehlgeschlagen: "+ex.Message); }
var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = args, ContentRootPath = AppContext.BaseDirectory });
builder.WebHost.ConfigureKestrel(k => { k.ListenAnyIP(7443); k.ListenAnyIP(7444, l => l.UseHttps(certificate)); });
builder.Services.AddSingleton(store);
builder.Services.AddHostedService<DatabaseMaintenance>();
builder.Services.AddSingleton(new SetupInfo(store.SecureToken + "." + pin));
builder.Services.AddRazorComponents();
builder.Services.AddDashboardSecurity();
var app = builder.Build();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.UseDashboardSecurity(store);
app.UseRateLimiter();
app.UseAntiforgery();
app.MapDashboardSecurity(store);
app.MapPost("/api/report", (HttpRequest request, Report report) => {
    var secure = request.IsHttps && store.AuthorizedSecure(request.Headers["X-Enrollment-Token"].ToString());
    if (!secure && (request.IsHttps || !store.Authorized(request.Headers["X-Enrollment-Token"].ToString()))) return Results.Unauthorized();
    if (report.Id == Guid.Empty || string.IsNullOrWhiteSpace(report.Host)) return Results.BadRequest();
    if (!store.Save(report, secure)) return Results.Conflict("Agent entfernt oder sichere Verbindung erforderlich.");
    request.HttpContext.Response.Headers["X-Scan-Interval-Minutes"] = store.ScanInterval().ToString(System.Globalization.CultureInfo.InvariantCulture);
    if(secure){
        var source=store.UpdateSource(report.Id);
        request.HttpContext.Response.Headers["X-Update-Source"]=source.Mode;
        if(source.Revision is {} revision)request.HttpContext.Response.Headers["X-Update-Source-Revision"]=revision;
    }
    return Results.Ok();
});
app.MapPost("/api/check", (HttpRequest request) => (Secure(request) || (!request.IsHttps && store.Authorized(request.Headers["X-Enrollment-Token"].ToString()))) ? Results.Ok() : Results.Unauthorized());
app.MapPost("/api/job/claim", (HttpRequest request, AgentIdentity agent) => {
    if (!Secure(request)) return Results.Unauthorized();
    var job=store.Claim(agent.Id, agent.RebootScheduling, agent.InstallScheduling, agent.IdleRecovery, agent.UpdateSource, agent.SourceRevision); return job is null ? Results.NoContent() : Results.Json(job);
});
app.MapPost("/api/job/validate-install", (HttpRequest request, InstallValidation check) => {
    if (!Secure(request)) return Results.Unauthorized();
    return store.ValidateInstall(check) ? Results.Ok() : Results.Conflict("Freigabe, Scan oder Installationsfenster nicht mehr gültig.");
});
app.MapPost("/api/job/finish", (HttpRequest request, JobFinish result) => {
    if (!Secure(request)) return Results.Unauthorized();
    return store.Finish(result) ? Results.Ok() : Results.Conflict("Unknown job or state.");
});
app.MapPost("/action", async (HttpContext ctx) => {
    if (ctx.User.Identity?.IsAuthenticated!=true) return Results.StatusCode(401);
    if (!ctx.Request.HasFormContentType) return Results.BadRequest();
    var form = await ctx.Request.ReadFormAsync();
    var adminAction=form["action"].ToString();
    if (adminAction is "allow-node" or "scan-interval" or "retention" or "cleanup" or "backup" or "vacuum" or "update-source")
        if (!ctx.User.IsInRole("Superadmin")) return Results.StatusCode(403);
    if(adminAction.StartsWith("approval-",StringComparison.Ordinal)){try{store.ApprovalProfileAction(form);return Results.Redirect("/?approvals=1");}catch(Exception ex){return Results.Redirect("/?approvals=1&message="+Uri.EscapeDataString(ex.Message));}}
    if(adminAction.StartsWith("profile-",StringComparison.Ordinal)){
        var back=Guid.TryParse(form["node"].ToString(),out var target)&&target!=Guid.Empty?$"/?node={target}&tab=install":"/?profiles=1";
        try{store.ProfileAction(form);return Results.Redirect(back);}catch(Exception ex){return Results.Redirect(back+"&message="+Uri.EscapeDataString(ex.Message));}
    }
    if (adminAction == "allow-node") {
        if (!Guid.TryParse(form["node"].ToString(), out var removedId) || removedId == Guid.Empty || form["confirm"] != "yes")
            return Results.BadRequest("Wiederzulassung muss bestätigt werden.");
        try {
            store.AllowNode(removedId);
            return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString("Server wieder zugelassen. Er erscheint nach der nächsten gültigen Agent-Meldung."));
        } catch(InvalidOperationException ex) { return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString(ex.Message)); }
    }
    if (adminAction == "scan-interval") {
        if (!int.TryParse(form["scanMinutes"], out var minutes) || minutes < 15 || minutes > 360) return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString("Scanintervall: 15–360 Minuten."));
        store.SaveScanInterval(minutes);
        return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString("Scanintervall gespeichert."));
    }
    if (adminAction is "retention" or "cleanup" or "backup" or "vacuum") {
        try {
            switch(adminAction) {
                case "retention":
                    if(!int.TryParse(form["scanDays"],out var sd)||!int.TryParse(form["downloadDays"],out var dd)||!int.TryParse(form["historyDays"],out var hd)||!int.TryParse(form["backupCount"],out var bc)) return Results.BadRequest();
                    store.SaveRetention(new Retention(form["cleanupEnabled"]=="yes",sd,dd,hd,form["backupEnabled"]=="yes",bc)); break;
                case "cleanup": store.Cleanup(); break;
                case "backup": store.Backup(); break;
                case "vacuum": store.Compact(); break;
            }
            return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString("Aktion erfolgreich abgeschlossen."));
        } catch(Exception ex) { return Results.Redirect("/?settings=1&message="+Uri.EscapeDataString(ex.Message)); }
    }
    if (!Guid.TryParse(form["node"].ToString(), out var node)) return Results.BadRequest();
    var action = form["action"].ToString();
    try {
        if(action=="remove") {
            if(form["confirm"]!="yes") return Results.BadRequest("Entfernen muss bestätigt werden.");
            store.RemoveNode(node,form["keepHistory"]=="yes");
            return Results.Redirect("/?message="+Uri.EscapeDataString("Server entfernt."));
        } else if(action=="update-source"){
            if(form["confirm"]!="yes")return Results.BadRequest("Quellenwechsel muss bestätigt werden.");
            store.SaveUpdateSource(node,form["source"].ToString());
            return Results.Redirect(DetailRedirect(ctx,node)+"&message="+Uri.EscapeDataString("Updatequelle gespeichert. Neuer Scan erforderlich; der Agent übernimmt die Einstellung automatisch."));
        } else if (action is "approve" or "hold" or "pending" or "policy") {
            if (!int.TryParse(form["revision"].ToString(), out var revision)) return Results.BadRequest();
            store.Approve(node, form["update"].ToString(), revision, action);
        } else if (action is "scan" or "download" or "install") {
            if (action == "install" && form["confirm"] != "yes") return Results.BadRequest("Installation muss bestätigt werden.");
            store.Queue(node, action);
        } else if (action == "cancel") {
            if (!Guid.TryParse(form["job"].ToString(), out var job)) return Results.BadRequest();
            store.Cancel(node,job);
        } else return Results.BadRequest();
        return Results.Redirect(DetailRedirect(ctx,node));
    } catch (InvalidOperationException ex) { return Results.Redirect(DetailRedirect(ctx,node)+"&message="+Uri.EscapeDataString(ex.Message)); }
});
app.MapRazorComponents<App>();
app.Lifetime.ApplicationStarted.Register(() => {
    try { Process.Start(new ProcessStartInfo("https://localhost:7444") { UseShellExecute = true }); } catch { }
});
app.Run();

static string DetailRedirect(HttpContext ctx,Guid node) {
    var tab=ctx.Request.Query["tab"].ToString();
    if(tab is not ("updates" or "install" or "reboot" or "jobs"))tab="updates";
    return $"/?node={node}&tab={tab}"+(ctx.Request.Query.ContainsKey("hideheld")?"&hideheld=1":"");
}
bool Secure(HttpRequest r) => r.IsHttps && store.AuthorizedSecure(r.Headers["X-Enrollment-Token"].ToString());
public sealed record SetupInfo(string Code);
public sealed record UpdateItem(string Title, string Id, int Revision, string Kb, bool Downloaded = false, string[]? Classifications=null, bool? Hidden=null, bool? Optional=null, bool? RequiresInput=null);
public sealed record Report(Guid Id, string Host, string Os, DateTimeOffset? ScanAt, string? Error, bool? Reboot, List<UpdateItem>? Updates, DateTimeOffset? BootAt=null, List<HistorySignal>? History=null, DateTimeOffset? NextScanAt=null, bool? ScanRunning=null, int? ScanIntervalMinutes=null, Guid? ScanRunId=null, DateTimeOffset? ScanStartedAt=null, string? ScanOrigin=null, string? UpdateSource=null, string? SourceRevision=null);
public sealed record HistorySignal(string Id,string EventKey);
public sealed record Node(Report Report, DateTimeOffset Seen, bool Secure);
public sealed record AgentIdentity(Guid Id, bool RebootScheduling = false, bool InstallScheduling = false, bool IdleRecovery = false, string? UpdateSource=null, string? SourceRevision=null);
public sealed record InstallWindow(bool Enabled, bool Prefetch, int Day, TimeOnly Start, TimeOnly End);
public sealed record RebootWindow(bool Enabled, int Day, TimeOnly Start, TimeOnly End);
public sealed record PatchJob(Guid Id, string Kind, List<UpdateItem> Updates, DateTimeOffset Expires, DateTimeOffset? NotBefore = null, DateTimeOffset? StartDeadline = null, string? UpdateSource=null, string? SourceRevision=null);
public sealed record InstallValidation(Guid NodeId,Guid JobId,DateTimeOffset ScanAt);
public sealed record JobFinish(Guid Id, Guid NodeId, bool Success, string Message);
public sealed record JobView(Guid Id, string Kind, string Status, string Created, string? Result);

static class ServerCertificate {
    public static X509Certificate2 Load() {
        // Current user's profile protects the private key; no trust-store changes.
        var folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"PatchControl","Server");
        Directory.CreateDirectory(folder);
        var path=Path.Combine(folder,"agent-tls.pfx");
        var passPath=Path.Combine(folder,"agent-tls.key");
        if (!File.Exists(path)) {
            if (!File.Exists(passPath)) File.WriteAllText(passPath,Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
            using var rsa=RSA.Create(2048);
            var req=new CertificateRequest("CN=PatchControl Agent TLS",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false,false,0,true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature|X509KeyUsageFlags.KeyEncipherment,true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") },false));
            var san=new SubjectAlternativeNameBuilder(); san.AddDnsName(Environment.MachineName); san.AddDnsName("localhost"); req.CertificateExtensions.Add(san.Build());
            using var cert=req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),DateTimeOffset.UtcNow.AddYears(5));
            File.WriteAllBytes(path,cert.Export(X509ContentType.Pfx,File.ReadAllText(passPath)));
        }
        return X509CertificateLoader.LoadPkcs12FromFile(path,File.ReadAllText(passPath));
    }
}

public sealed partial class Store {
    readonly string connection;
    readonly object gate=new();
    public string Token { get; }
    public string SecureToken { get; }
    public Store(string path) {
        connection = new SqliteConnectionStringBuilder { DataSource = path }.ToString();
        using var db = Open();
        Exec(db,"PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS Settings (Id INTEGER PRIMARY KEY, Token TEXT NOT NULL); CREATE TABLE IF NOT EXISTS Nodes (Id TEXT PRIMARY KEY, Seen TEXT NOT NULL, Payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS SecureNodes (Id TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS Approvals (NodeId TEXT NOT NULL, UpdateId TEXT NOT NULL, Revision INTEGER NOT NULL, State TEXT NOT NULL, PRIMARY KEY(NodeId,UpdateId,Revision)); CREATE TABLE IF NOT EXISTS Jobs (Id TEXT PRIMARY KEY, NodeId TEXT NOT NULL, Kind TEXT NOT NULL, Payload TEXT NOT NULL, State TEXT NOT NULL, Created TEXT NOT NULL, Result TEXT);");
        Exec(db,"CREATE TABLE IF NOT EXISTS RebootWindows (NodeId TEXT PRIMARY KEY, Payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS RebootAttempts (NodeId TEXT NOT NULL, WindowStart TEXT NOT NULL, PRIMARY KEY(NodeId,WindowStart));");
        Exec(db,"CREATE TABLE IF NOT EXISTS InstallWindows (NodeId TEXT PRIMARY KEY, Payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS AutoAttempts (NodeId TEXT NOT NULL, Kind TEXT NOT NULL, AttemptKey TEXT NOT NULL, PRIMARY KEY(NodeId,Kind,AttemptKey));");
        Token=GetToken(db,1); SecureToken=GetToken(db,2); InitAdmin(db,path); InitProfiles(db); InitSafety(db); InitApprovalProfiles(db); InitDashboardAccounts(db); InitUpdateSources(db);
    }
    static string GetToken(SqliteConnection db,int id) { Exec(db,"INSERT OR IGNORE INTO Settings VALUES ($id,$token)",("$id",id),("$token",Convert.ToHexString(RandomNumberGenerator.GetBytes(32)))); using var c=Cmd(db,"SELECT Token FROM Settings WHERE Id=$id",("$id",id)); return (string)c.ExecuteScalar()!; }
    SqliteConnection Open() { var db = new SqliteConnection(connection); db.Open(); return db; }
    static SqliteCommand Cmd(SqliteConnection db,string sql,params (string Name,object? Value)[] p) { var c=db.CreateCommand();c.CommandText=sql;foreach(var (name,value) in p)c.Parameters.AddWithValue(name,value??DBNull.Value);return c; }
    static int Exec(SqliteConnection db,string sql,params (string Name,object? Value)[] p) { using var c=Cmd(db,sql,p);return c.ExecuteNonQuery(); }
    static bool Equal(string a,string b)=>CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a),Encoding.UTF8.GetBytes(b));
    public bool Authorized(string token)=>Equal(Token,token);
    public bool AuthorizedSecure(string token)=>Equal(SecureToken,token);
    static bool IsSecure(SqliteConnection db,Guid id) { using var c=Cmd(db,"SELECT 1 FROM SecureNodes WHERE Id=$id",("$id",id.ToString()));return c.ExecuteScalar()!=null; }
    public bool Save(Report r,bool secure) { lock(gate) { using var db=Open(); if(IsRemoved(db,r.Id))return false; var wasSecure=IsSecure(db,r.Id);if(!secure&&wasSecure)return false;if(secure)Exec(db,"INSERT OR IGNORE INTO SecureNodes VALUES ($id)",("$id",r.Id.ToString()));
        var old=ReadNode(db,r.Id);
        var source=ReadUpdateSource(db,r.Id);
        // Old reports may count as contact, but never restore inventory from a superseded source.
        if(!source.Matches(r.UpdateSource,r.SourceRevision)){
            var pending=r with {ScanAt=null,Updates=null,Reboot=null,History=null,Error=null,NextScanAt=null,ScanRunning=null,ScanRunId=null,ScanStartedAt=null,ScanOrigin=null};
            // A re-allowed node may still report its old source. Register only its contact, then send the new configuration.
            Exec(db,"INSERT INTO Nodes VALUES ($id,$seen,$p) ON CONFLICT(Id) DO UPDATE SET Seen=excluded.Seen,Payload=excluded.Payload",("$id",r.Id.ToString()),("$seen",DateTimeOffset.UtcNow.ToString("O")),("$p",JsonSerializer.Serialize(pending)));return true;
        }
        var sameSource=old is not null && source.Matches(old.Report.UpdateSource,old.Report.SourceRevision);
        var bootChanged=old?.Report.BootAt is {} before && r.BootAt is {} after && after>before.AddSeconds(5);
        if(r.ScanAt is null&&r.Error is null&&old is not null&&sameSource&&(!secure||wasSecure)&&!bootChanged)r=r with { ScanAt=old.Report.ScanAt,Error=old.Report.Error,Reboot=old.Report.Reboot,Updates=old.Report.Updates,History=old.Report.History,ScanRunId=old.Report.ScanRunId,ScanStartedAt=old.Report.ScanStartedAt,ScanOrigin=old.Report.ScanOrigin };
        if(old?.Report.ScanAt is {} last && r.ScanAt is {} incoming && incoming<last && sameSource && !bootChanged){Exec(db,"UPDATE Nodes SET Seen=$seen WHERE Id=$id",("$seen",DateTimeOffset.UtcNow.ToString("O")),("$id",r.Id.ToString()));return true;}
        using var tx=db.BeginTransaction();
        void Write(string sql,params (string Name,object? Value)[] p){using var c=Cmd(db,sql,p);c.Transaction=tx;c.ExecuteNonQuery();}
        RecordScan(db,tx,r,old?.Report);
        if(r.Error is null&&r.ScanAt is not null&&r.Updates is not null&&(old?.Report.ScanAt!=r.ScanAt||old?.Report.Error!=null||bootChanged||!sameSource)){ReviewInventory(db,tx,r,sameSource?old?.Report:null);if(secure)ObserveUpdates(db,tx,r);}
        Write("INSERT INTO Nodes VALUES ($id,$seen,$payload) ON CONFLICT(Id) DO UPDATE SET Seen=excluded.Seen,Payload=excluded.Payload",("$id",r.Id.ToString()),("$seen",DateTimeOffset.UtcNow.ToString("O")),("$payload",JsonSerializer.Serialize(r)));tx.Commit();return true; } }
    static Node? ReadNode(SqliteConnection db,Guid id) { using var c=Cmd(db,"SELECT Payload,Seen,EXISTS(SELECT 1 FROM SecureNodes s WHERE s.Id=Nodes.Id) FROM Nodes WHERE Id=$id",("$id",id.ToString()));using var r=c.ExecuteReader();return r.Read()?new(JsonSerializer.Deserialize<Report>(r.GetString(0))!,DateTimeOffset.Parse(r.GetString(1)),r.GetInt32(2)!=0):null; }
    public List<Node> Read() { using var db=Open();using var c=Cmd(db,"SELECT Payload,Seen,EXISTS(SELECT 1 FROM SecureNodes s WHERE s.Id=Nodes.Id) FROM Nodes ORDER BY Id");using var r=c.ExecuteReader();var list=new List<Node>();while(r.Read())list.Add(new(JsonSerializer.Deserialize<Report>(r.GetString(0))!,DateTimeOffset.Parse(r.GetString(1)),r.GetInt32(2)!=0));return list; }
    public Dictionary<(string,int),string> Approvals(Guid node) { lock(gate){return EffectiveApprovals(node,out _);} }
    public Dictionary<(string,int),string> Approvals(Guid node,out HashSet<(string,int)> automatic) { lock(gate){return EffectiveApprovals(node,out automatic);} }
    public void Approve(Guid node,string update,int revision,string state) { lock(gate) { using var db=Open();using(var active=Cmd(db,"SELECT COUNT(*) FROM Jobs WHERE NodeId=$n AND State='Läuft'",("$n",node.ToString())))if(Convert.ToInt64(active.ExecuteScalar())>0)throw new InvalidOperationException("Freigaben können während eines laufenden Auftrags nicht geändert werden.");var n=ReadNode(db,node);if(n is null||!Fresh(n,DateTimeOffset.UtcNow)||n.Report.Updates?.Any(u=>u.Id==update&&u.Revision==revision)!=true)throw new InvalidOperationException("Update nicht im letzten Scan gefunden.");
        using var tx=db.BeginTransaction();
        if(state=="policy"){
            using var review=Cmd(db,"SELECT 1 FROM ReviewNotes WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node.ToString()),("$u",update),("$r",revision));review.Transaction=tx;
            if(review.ExecuteScalar()!=null)throw new InvalidOperationException("Update mit Prüfbedarf ausdrücklich freigeben; Profilregel darf die Sperre nicht aufheben.");
            TxWrite(db,tx,"DELETE FROM Approvals WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node.ToString()),("$u",update),("$r",revision));
        }else{
            if(state is not ("approve" or "hold" or "pending"))throw new InvalidOperationException("Ungültiger Freigabestatus.");
            // A review hold cannot be converted into a policy-driven approval by pressing Offen.
            if(state=="pending"){
                using var review=Cmd(db,"SELECT 1 FROM ReviewNotes WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node.ToString()),("$u",update),("$r",revision));review.Transaction=tx;
                if(review.ExecuteScalar()!=null)throw new InvalidOperationException("Update mit Prüfbedarf bleibt zurückgehalten, bis es ausdrücklich freigegeben wird.");
            }
            TxWrite(db,tx,"INSERT INTO Approvals VALUES ($n,$u,$r,$s) ON CONFLICT(NodeId,UpdateId,Revision) DO UPDATE SET State=excluded.State",("$n",node.ToString()),("$u",update),("$r",revision),("$s",state));
            if(state=="approve")TxWrite(db,tx,"DELETE FROM ReviewNotes WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node.ToString()),("$u",update),("$r",revision));
        }tx.Commit();
    } }
    public void Queue(Guid node,string kind) { lock(gate) { using var db=Open();var n=ReadNode(db,node);if(n is null||!n.Secure||DateTimeOffset.UtcNow-n.Seen>TimeSpan.FromMinutes(2))throw new InvalidOperationException("Aktualisierter Agent muss sicher verbunden und online sein.");
        if(!ReadUpdateSource(db,node).Matches(n.Report.UpdateSource,n.Report.SourceRevision))throw new InvalidOperationException("Agent hat die neue Updatequelle noch nicht bestätigt.");
        Expire(db);using(var c=Cmd(db,"SELECT COUNT(*) FROM Jobs WHERE NodeId=$n AND State IN ('Wartend','Läuft')",("$n",node.ToString())))if(Convert.ToInt64(c.ExecuteScalar())>0)throw new InvalidOperationException("Es gibt bereits einen laufenden Auftrag.");
        var updates=new List<UpdateItem>();if(kind!="scan") { if(!Fresh(n,DateTimeOffset.UtcNow))throw new InvalidOperationException("Bitte zuerst einen gültigen Scan durchführen.");var approved=Approvals(node);updates=n.Report.Updates!.Where(u=>approved.GetValueOrDefault((u.Id,u.Revision))=="approve").ToList();if(updates.Count==0)throw new InvalidOperationException("Keine freigegebenen Updates vorhanden.");if(kind=="install"&&n.Report.History is null)throw new InvalidOperationException("Agent aktualisieren und neuen Scan durchführen.");if(kind=="install"&&n.Report.Reboot!=false)throw new InvalidOperationException("Neustartstatus unklar oder Neustart erforderlich."); }
        var j=BindUpdateSource(db,node,new PatchJob(Guid.NewGuid(),kind,updates,DateTimeOffset.UtcNow.AddMinutes(10)));Exec(db,"INSERT INTO Jobs VALUES ($id,$n,$kind,$p,'Wartend',$at,NULL)",("$id",j.Id.ToString()),("$n",node.ToString()),("$kind",kind),("$p",JsonSerializer.Serialize(j)),("$at",DateTimeOffset.UtcNow.ToString("O"))); } }
    static void Expire(SqliteConnection db) { var cutoff=DateTimeOffset.UtcNow.AddMinutes(-10).ToString("O");Exec(db,"UPDATE Jobs SET State='Abgelaufen',Result='Nicht rechtzeitig abgeholt' WHERE State='Wartend' AND Created<$t",("$t",cutoff)); }
    public RebootWindow Window(Guid node) { using var db=Open(); return ReadWindow(db,node); }
    static RebootWindow ReadWindow(SqliteConnection db,Guid node) { using var c=Cmd(db,"SELECT Payload FROM RebootWindows WHERE NodeId=$n",("$n",node.ToString()));return c.ExecuteScalar() is string raw?JsonSerializer.Deserialize<RebootWindow>(raw)!:new(false,0,new TimeOnly(2,0),new TimeOnly(4,0)); }
    public void SaveWindow(Guid node,RebootWindow w) { lock(gate) { using var db=Open(); if(ReadNode(db,node)?.Secure!=true)throw new InvalidOperationException("Agent muss sicher verbunden sein.");if(w.Day<0||w.Day>6||w.Start==w.End)throw new InvalidOperationException("Beginn und Ende müssen unterschiedlich sein.");Exec(db,"INSERT INTO RebootWindows VALUES ($n,$p) ON CONFLICT(NodeId) DO UPDATE SET Payload=excluded.Payload",("$n",node.ToString()),("$p",JsonSerializer.Serialize(w))); } }
    // Calendar times are interpreted in the management server's local time zone.
    static (DateTimeOffset Start,DateTimeOffset End)? CurrentWindow(RebootWindow w,DateTimeOffset now) {
        if(!w.Enabled)return null;var zone=TimeZoneInfo.Local;var local=TimeZoneInfo.ConvertTime(now,zone).DateTime;
        foreach(var date in new[]{local.Date,local.Date.AddDays(-1)}) { if((int)date.DayOfWeek!=w.Day)continue;var start=date.Add(w.Start.ToTimeSpan());var end=date.Add(w.End.ToTimeSpan());if(end<=start)end=end.AddDays(1);
            // Skip ambiguous/nonexistent DST boundaries rather than reboot unexpectedly.
            if(zone.IsInvalidTime(start)||zone.IsInvalidTime(end)||zone.IsAmbiguousTime(start)||zone.IsAmbiguousTime(end))continue;
            var a=new DateTimeOffset(start,zone.GetUtcOffset(start));var b=new DateTimeOffset(end,zone.GetUtcOffset(end));if(now>=a&&now<b)return (a.ToUniversalTime(),b.ToUniversalTime()); }
        return null;
    }
    PatchJob? ScheduleReboot(SqliteConnection db,Guid node) {
        var n=ReadNode(db,node);var now=DateTimeOffset.UtcNow;if(n?.Report.Reboot!=true||!Fresh(n,now))return null;
        var window=ActiveWindow(EffectiveSchedule(db,node).Reboot,now);if(window is null||window.Value.End-now<TimeSpan.FromSeconds(30))return null;
        if(AttemptInWindow(db,node,"reboot",window.Value.Start,window.Value.End))return null;
        var start=window.Value.Start.ToString("O");var expires=now.AddSeconds(25);if(expires>window.Value.End)expires=window.Value.End;
        var j=BindUpdateSource(db,node,new PatchJob(Guid.NewGuid(),"reboot",new(),expires,window.Value.Start));
        using var tx=db.BeginTransaction();
        using(var c=Cmd(db,"INSERT OR IGNORE INTO RebootAttempts VALUES ($n,$w)",("$n",node.ToString()),("$w",start))){c.Transaction=tx;if(c.ExecuteNonQuery()==0)return null;}
        using(var c=Cmd(db,"INSERT INTO Jobs VALUES ($id,$n,'reboot',$p,'Läuft',$at,NULL)",("$id",j.Id.ToString()),("$n",node.ToString()),("$p",JsonSerializer.Serialize(j)),("$at",now.ToString("O")))){c.Transaction=tx;c.ExecuteNonQuery();}tx.Commit();return j;
    }
    public InstallWindow InstallationWindow(Guid node) { using var db=Open(); return ReadInstallWindow(db,node); }
    static InstallWindow ReadInstallWindow(SqliteConnection db,Guid node) { using var c=Cmd(db,"SELECT Payload FROM InstallWindows WHERE NodeId=$n",("$n",node.ToString()));return c.ExecuteScalar() is string raw?JsonSerializer.Deserialize<InstallWindow>(raw)!:new(false,false,6,new TimeOnly(20,0),new TimeOnly(23,0)); }
    public void SaveInstallWindow(Guid node,InstallWindow w) { lock(gate) { using var db=Open();if(ReadNode(db,node)?.Secure!=true)throw new InvalidOperationException("Agent muss sicher verbunden sein.");if(w.Day<0||w.Day>6||w.Start==w.End)throw new InvalidOperationException("Beginn und Ende müssen unterschiedlich sein.");Exec(db,"INSERT INTO InstallWindows VALUES ($n,$p) ON CONFLICT(NodeId) DO UPDATE SET Payload=excluded.Payload",("$n",node.ToString()),("$p",JsonSerializer.Serialize(w))); } }
    PatchJob? ScheduleInstall(SqliteConnection db,Guid node) {
        var n=ReadNode(db,node);var now=DateTimeOffset.UtcNow;
        if(n is null||!Fresh(n,now))return null;
        var w=EffectiveSchedule(db,node);var a=Approvals(node);var approved=n.Report.Updates.Where(u=>a.GetValueOrDefault((u.Id,u.Revision))=="approve").ToList();if(approved.Count==0)return null;
        var window=ActiveWindow(w.Install,now);
        if(window is not null&&n.Report.History is not null&&n.Report.Reboot==false&&window.Value.End-now>TimeSpan.FromSeconds(30)) {
            if(AttemptInWindow(db,node,"install",window.Value.Start,window.Value.End))return null;
            var j=AutoJob(db,node,"install",approved,window.Value.Start.ToString("O"),now,window.Value.End);if(j!=null)return j;
        }
        if(w.Prefetch && window is null) {
            var missing=approved.Where(u=>!u.Downloaded).ToList();if(missing.Count==0)return null;
            // Retry failed downloads no more than once per hour for the same set of revisions.
            var key=now.ToString("yyyyMMddHH",System.Globalization.CultureInfo.InvariantCulture)+":"+string.Join(",",missing.OrderBy(u=>u.Id).ThenBy(u=>u.Revision).Select(u=>u.Id+":"+u.Revision));
            return AutoJob(db,node,"download",missing,key,now,null);
        }
        return null;
    }
    static PatchJob? AutoJob(SqliteConnection db,Guid node,string kind,List<UpdateItem> updates,string key,DateTimeOffset now,DateTimeOffset? deadline) {
        var expires=now.AddMinutes(10);if(deadline is {} end&&end<expires)expires=end;
        var j=BindUpdateSource(db,node,new PatchJob(Guid.NewGuid(),kind,updates,expires,null,deadline));
        using var tx=db.BeginTransaction();
        using(var c=Cmd(db,"INSERT OR IGNORE INTO AutoAttempts VALUES ($n,$k,$w)",("$n",node.ToString()),("$k",kind),("$w",key))){c.Transaction=tx;if(c.ExecuteNonQuery()==0)return null;}
        using(var c=Cmd(db,"INSERT INTO Jobs VALUES ($id,$n,$kind,$p,'Läuft',$at,NULL)",("$id",j.Id.ToString()),("$n",node.ToString()),("$kind",kind),("$p",JsonSerializer.Serialize(j)),("$at",now.ToString("O")))){c.Transaction=tx;c.ExecuteNonQuery();}tx.Commit();return j;
    }
    public PatchJob? Claim(Guid node,bool rebootScheduling,bool installScheduling,bool idleRecovery,string? agentSource=null,string? agentRevision=null) { lock(gate) { using var db=Open();if(!IsSecure(db,node)||ReadNode(db,node) is not {} current||DateTimeOffset.UtcNow-current.Seen>TimeSpan.FromMinutes(2))return null;
        var source=ReadUpdateSource(db,node);
        if(!source.Matches(agentSource,agentRevision)||!source.Matches(current.Report.UpdateSource,current.Report.SourceRevision))return null;
        Expire(db);using(var busy=Cmd(db,"SELECT Payload FROM Jobs WHERE NodeId=$n AND State='Läuft' ORDER BY Created LIMIT 1",("$n",node.ToString()))) { if(busy.ExecuteScalar() is string previous) { var running=JsonSerializer.Deserialize<PatchJob>(previous)!; if(!idleRecovery||running.Expires.AddMinutes(2)>=DateTimeOffset.UtcNow)return null; ResolveUncertain(db,node,running,"Agent meldet sich ohne aktiven Auftrag; Ergebnis unbekannt. Windows-Zustand prüfen."); return null; } }
        PatchJob? j;using(var c=Cmd(db,"SELECT Payload FROM Jobs WHERE NodeId=$n AND State='Wartend' ORDER BY Created LIMIT 1",("$n",node.ToString()))) { var raw=c.ExecuteScalar() as string;j=raw==null?null:JsonSerializer.Deserialize<PatchJob>(raw); } if(j is null){var reboot=rebootScheduling?ScheduleReboot(db,node):null;return reboot??(installScheduling&&idleRecovery?ScheduleInstall(db,node):null);}
        if(!source.Matches(j.UpdateSource,j.SourceRevision)){Exec(db,"UPDATE Jobs SET State='Abgebrochen',Result='Updatequelle geändert' WHERE Id=$id",("$id",j.Id.ToString()));return null;}
        if(j.Expires<=DateTimeOffset.UtcNow){Exec(db,"UPDATE Jobs SET State='Abgelaufen' WHERE Id=$id",("$id",j.Id.ToString()));return null;}
        if(j.Kind!="scan") { var a=Approvals(node);if(!Fresh(current,DateTimeOffset.UtcNow)|| (j.Kind=="install"&&(current.Report.Reboot!=false||current.Report.History is null||!idleRecovery))||j.Updates.Any(u=>a.GetValueOrDefault((u.Id,u.Revision))!="approve"||!current.Report.Updates!.Any(v=>v.Id==u.Id&&v.Revision==u.Revision))){Exec(db,"UPDATE Jobs SET State='Abgebrochen',Result='Freigabe oder Updatezustand geändert; neuer Auftrag erforderlich' WHERE Id=$id",("$id",j.Id.ToString()));return null;} }
        Exec(db,"UPDATE Jobs SET State='Läuft' WHERE Id=$id AND State='Wartend'",("$id",j.Id.ToString()));return j; } }
    public bool Finish(JobFinish f) { lock(gate) { using var db=Open();if(!IsSecure(db,f.NodeId))return false;
        PatchJob? job=null;string state;using(var c=Cmd(db,"SELECT Payload,State FROM Jobs WHERE Id=$id AND NodeId=$n",("$id",f.Id.ToString()),("$n",f.NodeId.ToString())))using(var r=c.ExecuteReader()){if(!r.Read())return false;job=JsonSerializer.Deserialize<PatchJob>(r.GetString(0));state=r.GetString(1);}
        if(state is "Abgeschlossen" or "Fehler")return true;if(state!="Läuft"||job is null)return false;
        if(job.Kind=="install"){if(!f.Success)ResolveUncertain(db,f.NodeId,job,f.Message);else ConfirmInstalled(db,f.NodeId,job,f.Message);return true;}
        return Exec(db,"UPDATE Jobs SET State=$s,Result=$r WHERE Id=$id AND NodeId=$n AND State='Läuft'",("$s",f.Success?"Abgeschlossen":"Fehler"),("$r",f.Message),("$id",f.Id.ToString()),("$n",f.NodeId.ToString()))==1; } }
    public void Cancel(Guid node,Guid id) { lock(gate) { using var db=Open();if(Exec(db,"UPDATE Jobs SET State='Abgebrochen' WHERE Id=$id AND NodeId=$n AND State='Wartend'",("$id",id.ToString()),("$n",node.ToString()))==0)throw new InvalidOperationException("Nur wartende Aufträge können abgebrochen werden."); } }
    public List<JobView> ActiveJobs(Guid node) { lock(gate){using var db=Open();Expire(db);using var c=Cmd(db,"SELECT Id,Kind,State,Created,Result FROM Jobs WHERE NodeId=$n AND State IN ('Wartend','Läuft') ORDER BY Created DESC",("$n",node.ToString()));return ReadJobs(c);}}
    static List<JobView> ReadJobs(SqliteCommand c){using var r=c.ExecuteReader();var list=new List<JobView>();while(r.Read())list.Add(new(Guid.Parse(r.GetString(0)),r.GetString(1),r.GetString(2),r.GetString(3),r.IsDBNull(4)?null:r.GetString(4)));return list;}
    public List<JobView> HistoryPage(Guid node,string filter,int page){lock(gate){using var db=Open();Expire(db);using var c=Cmd(db,"SELECT Id,Kind,State,Created,Result FROM Jobs WHERE NodeId=$n AND ($f='' OR ($f='scans' AND Kind LIKE 'scan%') OR ($f='patch' AND Kind NOT LIKE 'scan%')) ORDER BY Created DESC,Id DESC LIMIT 51 OFFSET $o",("$n",node.ToString()),("$f",filter),("$o",Math.Clamp(page,0,100000)*50));return ReadJobs(c);}}
    public List<JobView> Jobs(Guid node) { lock(gate) { using var db=Open();Expire(db);using var c=Cmd(db,"SELECT Id,Kind,State,Created,Result FROM Jobs WHERE NodeId=$n ORDER BY Created DESC LIMIT 20",("$n",node.ToString()));using var r=c.ExecuteReader();var list=new List<JobView>();while(r.Read())list.Add(new(Guid.Parse(r.GetString(0)),r.GetString(1),r.GetString(2),r.GetString(3),r.IsDBNull(4)?null:r.GetString(4)));return list; } }
}
