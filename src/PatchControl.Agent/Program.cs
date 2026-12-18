using System.Windows.Forms;
using System.Drawing;
using System.Diagnostics;
using System.Net.Http.Json;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal static class Program {
    internal static readonly string Folder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PatchControl", "Agent");
    internal static readonly string ConfigPath = Path.Combine(Folder,"settings.json");
    internal const string ServiceName = "PatchControlAgent";
    internal static readonly DateTimeOffset BootAt=DateTimeOffset.UtcNow.AddMilliseconds(-Environment.TickCount64);
    [STAThread] static void Main(string[] args) {
        if(args.Contains("--service")) { ServiceBase.Run(new AgentService()); return; }
        if(!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) {
            try { Process.Start(new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute=true, Verb="runas" }); } catch { } return;
        }
        Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false); Application.Run(new Setup());
    }
    internal static Settings Load() => JsonSerializer.Deserialize<Settings>(File.ReadAllText(ConfigPath))!;
    internal static HttpClient Client(Settings s) {
        var handler=new HttpClientHandler();
        if(s.Pin is {Length:64} pin) handler.ServerCertificateCustomValidationCallback=(_,cert,_,_)=>cert!=null && DateTime.UtcNow>=cert.NotBefore.ToUniversalTime() && DateTime.UtcNow<=cert.NotAfter.ToUniversalTime() && string.Equals(Convert.ToHexString(SHA256.HashData(cert.RawData)),pin,StringComparison.OrdinalIgnoreCase);
        else if(s.IgnoreCertificateErrors) handler.ServerCertificateCustomValidationCallback=HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        handler.AllowAutoRedirect=false;
        return new HttpClient(handler){BaseAddress=new Uri(s.Url.TrimEnd('/')+"/"),Timeout=TimeSpan.FromSeconds(20)};
    }
    internal static async Task<(int? Interval,SourceSelection? Source)> Send(Settings s, Report r, CancellationToken ct) {
        using var client=Client(s); client.DefaultRequestHeaders.Add("X-Enrollment-Token",s.Token);
        using var response=await client.PostAsJsonAsync("api/report",r,ct); response.EnsureSuccessStatusCode();
        int? interval=response.Headers.TryGetValues("X-Scan-Interval-Minutes",out var values)&&int.TryParse(values.FirstOrDefault(),out var minutes)&&minutes>=15&&minutes<=360?minutes:null;
        return (interval,Secure(s)?SourceSelection.FromResponse(response):null);
    }
    internal static bool Secure(Settings s)=>new Uri(s.Url).Scheme=="https" && s.Pin is {Length:64};
    internal static async Task<PatchJob?> Claim(Settings s,SourceSelection source,CancellationToken ct){
        using var client=Client(s);client.DefaultRequestHeaders.Add("X-Enrollment-Token",s.Token);
        using var response=await client.PostAsJsonAsync("api/job/claim",new AgentIdentity(s.Id,true,true,true,source.Mode,source.Revision),ct);response.EnsureSuccessStatusCode();if(response.StatusCode==System.Net.HttpStatusCode.NoContent)return null;return await response.Content.ReadFromJsonAsync<PatchJob>(cancellationToken:ct);
    }
    internal static async Task ValidateInstall(Settings s,Guid job,DateTimeOffset scanAt,CancellationToken ct){
        using var client=Client(s);client.DefaultRequestHeaders.Add("X-Enrollment-Token",s.Token);
        using var response=await client.PostAsJsonAsync("api/job/validate-install",new {NodeId=s.Id,JobId=job,ScanAt=scanAt},ct);
        if(!response.IsSuccessStatusCode)throw new InvalidOperationException("Installation nicht mehr freigegeben oder gültiger Scan/Installationsfenster fehlt.");
    }
    internal static async Task Finish(Settings s,JobFinish result,CancellationToken ct){
        using var client=Client(s);client.DefaultRequestHeaders.Add("X-Enrollment-Token",s.Token);
        using var response=await client.PostAsJsonAsync("api/job/finish",result,ct);response.EnsureSuccessStatusCode();
    }
    internal static Report Empty(Settings s) => new(s.Id,Environment.MachineName,Environment.OSVersion.VersionString,null,null,null,null,BootAt,UpdateSource:"default");
    static readonly object LogGate=new();
    internal static void Log(string text) { lock(LogGate){try { Directory.CreateDirectory(Folder); var path=Path.Combine(Folder,"agent.log"); if(File.Exists(path)&&new FileInfo(path).Length>=5*1024*1024)File.Move(path,path+".old",true); File.AppendAllText(path,$"{DateTimeOffset.Now:O} {text}{Environment.NewLine}"); } catch { } } }
    internal static void Sc(params string[] args) {
        var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"sc.exe")){UseShellExecute=false,CreateNoWindow=true,RedirectStandardOutput=true,RedirectStandardError=true}; foreach(var a in args)info.ArgumentList.Add(a);
        using var p=Process.Start(info)!; var output=p.StandardOutput.ReadToEnd(); var error=p.StandardError.ReadToEnd(); p.WaitForExit(); if(p.ExitCode!=0)throw new Exception(output+error);
    }
}
internal sealed record Settings(Guid Id,string Url,string Token,bool IgnoreCertificateErrors,string? Pin=null);
internal sealed record UpdateItem(string Title,string Id,int Revision,string Kb,bool Downloaded=false,string[]? Classifications=null,bool? Hidden=null,bool? Optional=null,bool? RequiresInput=null);
internal sealed record Report(Guid Id,string Host,string Os,DateTimeOffset? ScanAt,string? Error,bool? Reboot,List<UpdateItem>? Updates, DateTimeOffset? BootAt=null, List<HistorySignal>? History=null, DateTimeOffset? NextScanAt=null, bool? ScanRunning=null, int? ScanIntervalMinutes=null, Guid? ScanRunId=null, DateTimeOffset? ScanStartedAt=null, string? ScanOrigin=null, string? UpdateSource=null, string? SourceRevision=null);
internal sealed record HistorySignal(string Id,string EventKey);
internal sealed record AgentIdentity(Guid Id,bool RebootScheduling=false,bool InstallScheduling=false,bool IdleRecovery=false, string? UpdateSource=null, string? SourceRevision=null);
internal sealed record PatchJob(Guid Id,string Kind,List<UpdateItem> Updates,DateTimeOffset Expires,DateTimeOffset? NotBefore=null,DateTimeOffset? StartDeadline=null, string? UpdateSource=null, string? SourceRevision=null);
internal sealed record JobFinish(Guid Id,Guid NodeId,bool Success,string Message);
internal sealed record JobJournal(Guid Id,JobFinish? Result,DateTimeOffset? BootBefore=null);
internal sealed class Setup : Form {
    readonly TextBox url=new(){Dock=DockStyle.Fill,Text="http://VIE-NB-GBI16:7443/"};
    readonly TextBox token=new(){Dock=DockStyle.Fill,UseSystemPasswordChar=true};
    readonly CheckBox ignore=new(){Text="HTTPS-Zertifikatsfehler ignorieren (nur Test)",AutoSize=true};
    readonly Label status=new(){AutoSize=true,MaximumSize=new Size(520,0)};
    readonly Button install=new(){Text="Verbinden und installieren",AutoSize=true};
    readonly Button uninstall=new(){Text="Deinstallieren",AutoSize=true};
    readonly Guid id;
    public Setup(){
        Text="PatchControl Agent"; Width=600; Height=390; StartPosition=FormStartPosition.CenterScreen;
        Settings? previous=null; try{previous=Program.Load();}catch{} id=previous?.Id??Guid.NewGuid();
        if(previous is not null){url.Text=previous.Url;token.Text=previous.Pin is null?previous.Token:previous.Token+"."+previous.Pin;ignore.Checked=previous.IgnoreCertificateErrors;}
        var panel=new TableLayoutPanel{Dock=DockStyle.Fill,Padding=new Padding(20),ColumnCount=1,RowCount=8,AutoScroll=true}; panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        panel.Controls.Add(new Label{Text="Management-Server-Adresse",AutoSize=true});panel.Controls.Add(url);panel.Controls.Add(new Label{Text="Verbindungscode (oder alter Inventar-Token)",AutoSize=true});panel.Controls.Add(token);panel.Controls.Add(ignore);panel.Controls.Add(install);panel.Controls.Add(uninstall);panel.Controls.Add(status);Controls.Add(panel);
        uninstall.Click+=(_,_)=>{if(MessageBox.Show("Agent-Dienst entfernen? Verbindungsdaten bleiben für eine spätere Neuinstallation erhalten.","PatchControl",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;try{Uninstall();status.Text="Agent-Dienst entfernt. Verbindungsdaten bleiben erhalten.";}catch(Exception ex){status.Text=ex.GetBaseException().Message;Program.Log(ex.ToString());}};
        install.Click+=async (_,_)=>{install.Enabled=false;uninstall.Enabled=false;try{ await Install(); status.Text="Agent installiert und gestartet. Details stehen im Dashboard.";}catch(Exception ex){status.Text=ex.GetBaseException().Message;Program.Log(ex.ToString());}finally{install.Enabled=true;uninstall.Enabled=true;}};
    }
    void Uninstall(){
        using(var service=new ServiceController(Program.ServiceName)) {
            bool exists;try{_=service.Status;exists=true;}catch(InvalidOperationException){exists=false;}
            if(File.Exists(Path.Combine(Program.Folder,"job.json")))throw new Exception("Ein Auftrag ist noch nicht bestätigt. Bitte erst abschließen lassen.");
            if(exists){if(service.Status!=ServiceControllerStatus.Stopped){service.Stop();service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));}Program.Sc("delete",Program.ServiceName);}
        }
        var target=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"PatchControl","Agent");
        if(!string.Equals(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar),target,StringComparison.OrdinalIgnoreCase)&&Directory.Exists(target))Directory.Delete(target,true);
    }
    async Task Install(){
        if(!Uri.TryCreate(url.Text.Trim(),UriKind.Absolute,out var uri)|| (uri.Scheme!="http"&&uri.Scheme!="https"))throw new Exception("Bitte eine HTTP- oder HTTPS-Adresse eingeben.");
        if(string.IsNullOrWhiteSpace(token.Text))throw new Exception("Enrollment Token fehlt.");
        var parts=token.Text.Trim().Split('.');
        if(parts.Length>2 || parts[0].Length!=64 || !parts[0].All(Uri.IsHexDigit))throw new Exception("Ungültiger Verbindungscode.");
        var pin=parts.Length==2?parts[1]:null;
        if(pin!=null&&(uri.Scheme!="https"||pin.Length!=64||!pin.All(Uri.IsHexDigit)))throw new Exception("Der neue Verbindungscode benötigt die HTTPS-Adresse aus dem Dashboard.");
        var s=new Settings(id,uri.AbsoluteUri,parts[0],ignore.Checked,pin);
        status.Text="Verbindung wird geprüft …";
        using(var client=Program.Client(s)){client.DefaultRequestHeaders.Add("X-Enrollment-Token",s.Token);using var response=await client.PostAsync("api/check",null);response.EnsureSuccessStatusCode();}
        using var service=new ServiceController(Program.ServiceName);
        bool exists;try{_ = service.Status;exists=true;}catch(InvalidOperationException){exists=false;}
        if(exists&&File.Exists(Path.Combine(Program.Folder,"job.json"))&&service.Status!=ServiceControllerStatus.Stopped)throw new Exception("Ein Patch-Auftrag ist noch nicht bestätigt. Bitte erst im Dashboard abschließen lassen.");
        if(exists&&service.Status!=ServiceControllerStatus.Stopped){service.Stop();service.WaitForStatus(ServiceControllerStatus.Stopped,TimeSpan.FromSeconds(30));}
        var target=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"PatchControl","Agent"); Directory.CreateDirectory(target);
        var source=AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar);
        if(!string.Equals(source,target,StringComparison.OrdinalIgnoreCase)){
            foreach(var file in Directory.EnumerateFiles(source,"*",SearchOption.AllDirectories)){
                var dest=Path.Combine(target,Path.GetRelativePath(source,file));Directory.CreateDirectory(Path.GetDirectoryName(dest)!);File.Copy(file,dest,true);
            }
        }
        Directory.CreateDirectory(Program.Folder);File.WriteAllText(Program.ConfigPath,JsonSerializer.Serialize(s));
        var command=$"\"{Path.Combine(target,"PatchControl.Agent.exe")}\" --service";
        if(exists)Program.Sc("config",Program.ServiceName,"binPath=",command,"start=","auto");else Program.Sc("create",Program.ServiceName,"binPath=",command,"start=","auto","DisplayName=","PatchControl Agent");
        service.Refresh();service.Start();service.WaitForStatus(ServiceControllerStatus.Running,TimeSpan.FromSeconds(30));
    }
}
internal sealed class AgentService : ServiceBase {
    CancellationTokenSource? cts;
    public AgentService(){ServiceName=Program.ServiceName;CanStop=true;}
    protected override void OnStart(string[] args){cts=new();_ = Task.Run(()=>Run(cts.Token));}
    protected override void OnStop(){cts?.Cancel();}
    static string JournalPath => Path.Combine(Program.Folder,"job.json");
    static void WriteJournal(JobJournal j){var temp=JournalPath+".tmp";using(var stream=new FileStream(temp,FileMode.Create,FileAccess.Write,FileShare.None)){JsonSerializer.Serialize(stream,j);stream.Flush(true);}File.Move(temp,JournalPath,true);}
    static JobJournal? ReadJournal()=>File.Exists(JournalPath)?JsonSerializer.Deserialize<JobJournal>(File.ReadAllText(JournalPath)):null;
    static DateTimeOffset BootTime()=>Program.BootAt;
    static bool? ReadReboot(){object? info=null;try{info=Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.SystemInfo")!)!;return (bool)((dynamic)info).RebootRequired;}catch(Exception e){Program.Log(e.Message);return null;}finally{if(info!=null)try{Marshal.ReleaseComObject(info);}catch{}}}
    static JobFinish Reboot(Settings s,PatchJob job){
        try { if(job.NotBefore is null||DateTimeOffset.UtcNow<job.NotBefore.Value||DateTimeOffset.UtcNow>=job.Expires)throw new Exception("Neustartfenster abgelaufen.");if(ReadReboot()!=true)throw new Exception("Kein bestätigter Neustartbedarf.");
            // Persist before calling Windows, never repeat an interrupted reboot blindly.
            WriteJournal(new JobJournal(job.Id,null,BootTime()));
            if(DateTimeOffset.UtcNow>=job.Expires)throw new Exception("Neustartfenster abgelaufen.");
            using var p=Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"shutdown.exe")){Arguments="/r /t 0",UseShellExecute=false,CreateNoWindow=true})!;p.WaitForExit();if(p.ExitCode!=0)throw new Exception("shutdown.exe: "+p.ExitCode);
            // The service normally exits with Windows. If it does not, leave a clear failure.
            Thread.Sleep(TimeSpan.FromSeconds(120));return new(job.Id,s.Id,false,"Windows-Neustart nicht bestätigt.");
        }catch(Exception e){return new(job.Id,s.Id,false,e.Message);}
    }
    static async Task Run(CancellationToken ct){
        Settings s;try{s=Program.Load();}catch(Exception e){Program.Log(e.ToString());return;}
        var source=SourceSelection.Default;bool sourceConfirmed=false;var report=Program.Empty(s);Task<Report>? scan=null;Task<(JobFinish Result,Report? Scan)>? operation=null;var next=DateTimeOffset.MinValue;var interval=60;var lastCompleted=DateTimeOffset.MinValue;var pendingReport=false;
        JobJournal? journal=null;
        try { journal=ReadJournal(); if(journal is {Result:null}) {var rebooted=journal.BootBefore is {} before && BootTime()>before.AddSeconds(30);journal=journal with {Result=new JobFinish(journal.Id,s.Id,rebooted,rebooted?"Windows-Neustart erkannt.":"Agent wurde während des Auftrags beendet. Windows-Zustand prüfen; keine automatische Wiederholung.")};WriteJournal(journal);} }
        catch(Exception e){Program.Log("Auftragsjournal: "+e);return;}
        while(!ct.IsCancellationRequested){
            try {
                if(operation?.IsCompleted==true){var finished=await operation;journal=new JobJournal(finished.Result.Id,finished.Result);WriteJournal(journal);operation=null;if(finished.Scan!=null){report=finished.Scan;pendingReport=true;lastCompleted=report.ScanAt??DateTimeOffset.UtcNow;next=lastCompleted.AddMinutes(report.Error is null?interval:5);}else {report=report with {Updates=null,Error="Neuer Scan nach Patch-Auftrag ausstehend",ScanAt=null,ScanRunId=null,ScanStartedAt=null,ScanOrigin=null,Reboot=ReadReboot()};next=DateTimeOffset.MinValue;}}
                if(scan?.IsCompleted==true){report=await scan;scan=null;pendingReport=true;lastCompleted=report.ScanAt??DateTimeOffset.UtcNow;next=lastCompleted.AddMinutes(report.Error is null?interval:5);}
                if(scan is null&&operation is null&&report.ScanAt is not null&&report.Error is null&&ReadReboot()!=report.Reboot)next=DateTimeOffset.MinValue;
                if(sourceConfirmed&&!pendingReport&&scan is null&&operation is null&&journal is null&&DateTimeOffset.UtcNow>=next){
                    var scanSource=source;scan=Task.Run(()=>Scan(s,"automatic",scanSource));
                }
                var configured=await Program.Send(s,report with {NextScanAt=scan is null&&operation is null&&next!=DateTimeOffset.MinValue?next:null,ScanRunning=scan is not null,ScanIntervalMinutes=interval},ct);
                pendingReport=false;
                if(configured.Interval is int newInterval&&newInterval!=interval){interval=newInterval;if(scan is null&&operation is null&&next!=DateTimeOffset.MinValue&&lastCompleted!=DateTimeOffset.MinValue&&report.Error is null)next=lastCompleted.AddMinutes(interval);}
                var desired=configured.Source??SourceSelection.Default;
                if(configured.Source is null && source.Revision is not null)
                    throw new InvalidOperationException("Management Server meldet die konfigurierte Updatequelle nicht mehr.");
                // A scan already in progress uses its captured source. Only switch after it has finished.
                if(scan is null&&operation is null){
                    if(!sourceConfirmed||desired!=source){
                        if(desired!=source){
                            source=desired;
                            report=Program.Empty(s) with {UpdateSource=source.Mode,SourceRevision=source.Revision};
                            pendingReport=false;lastCompleted=DateTimeOffset.MinValue;next=DateTimeOffset.MinValue;
                            Program.Log("Updatequelle: "+source.Label);
                        }
                        sourceConfirmed=true;
                    }
                }
                if(Program.Secure(s)&&operation is null&&journal?.Result is {} completed){await Program.Finish(s,completed,ct);File.Delete(JournalPath);journal=null;}
                if(sourceConfirmed&&desired==source&&!pendingReport&&scan is null&&operation is null&&journal is null&&DateTimeOffset.UtcNow>=next){
                    var scanSource=source;scan=Task.Run(()=>Scan(s,"automatic",scanSource));
                }
                if(Program.Secure(s)&&sourceConfirmed&&desired==source&&scan is null&&operation is null&&journal is null){
                    var job=await Program.Claim(s,source,ct);
                    if(job!=null){var jobSource=source;Program.Log($"Auftrag {job.Id}: {job.Kind} · {jobSource.Label}");journal=new JobJournal(job.Id,null);WriteJournal(journal);operation=Task.Run<(JobFinish Result,Report? Scan)>(async ()=>{
                        if(!jobSource.Matches(job.UpdateSource,job.SourceRevision))return (new JobFinish(job.Id,s.Id,false,"Auftrag gehört zu einer anderen Updatequelle."),null);
                        if(job.Kind=="scan"&&DateTimeOffset.UtcNow<=job.Expires){var scanned=Scan(s,"manual",jobSource);return (new JobFinish(job.Id,s.Id,scanned.Error is null,ScanSummary(scanned)),scanned);}if(job.Kind=="reboot")return (Reboot(s,job),null);if(job.Kind=="install"){
                        var preflight=Scan(s,"preflight",jobSource);
                        try{await Program.Send(s,preflight,ct);if(preflight.Error is not null||preflight.ScanAt is null||preflight.Reboot!=false)throw new InvalidOperationException(preflight.Error??"Neustartstatus unklar oder Neustart erforderlich.");await Program.ValidateInstall(s,job.Id,preflight.ScanAt.Value,ct); }
                        catch(Exception ex){return (new JobFinish(job.Id,s.Id,false,"Vorprüfung: "+ex.Message),preflight);}
                    }
                    var result=Execute(s,job,jobSource);return (result,Scan(s,"followup",jobSource));});}
                }
            }catch(OperationCanceledException) when(ct.IsCancellationRequested){break;}
            catch(Exception e){Program.Log(e.ToString());}
            try{await Task.Delay(TimeSpan.FromSeconds(15),ct);}catch(OperationCanceledException){break;}
        }
    }
    static JobFinish Execute(Settings s,PatchJob job,SourceSelection source){
        var details=new List<string>();var objects=new List<object>();bool success=true;
        object Track(object o){objects.Add(o);return o;}
        try{
            if(DateTimeOffset.UtcNow>job.Expires)throw new Exception("Auftrag abgelaufen.");
            if(job.Kind=="scan")throw new Exception("Scan konnte nicht gestartet werden.");
            if(job.Kind!="download"&&job.Kind!="install")throw new Exception("Unbekannter Auftrag.");
            dynamic session=Track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session")!)!);
            dynamic searcher=Track(session.CreateUpdateSearcher());source.ConfigureSearcher((object)searcher,Track);dynamic result=Track(searcher.Search("IsInstalled=0 and Type='Software'"));
            if((int)result.ResultCode!=2)throw new Exception("Windows Update Scan ResultCode: "+result.ResultCode);
            dynamic available=Track(result.Updates);
            var matching=new Dictionary<(string,int),object>();
            for(int i=0;i<(int)available.Count;i++){dynamic u=Track(available.Item(i));dynamic id=Track(u.Identity);matching[((string)id.UpdateID,(int)id.RevisionNumber)]=u;}
            // Process each exact approved update separately. Never silently replace it with a newer revision.
            var started=false;
            foreach(var item in job.Updates){
                try{
                    if(!started&&DateTimeOffset.UtcNow>=job.Expires)throw new Exception("Auftrag vor Beginn abgelaufen.");
                    if(job.StartDeadline is {} deadline && DateTimeOffset.UtcNow>=deadline)throw new Exception("Installationsfenster abgelaufen.");
                    if(!matching.TryGetValue((item.Id,item.Revision),out var found))throw new Exception("Nicht mehr anwendbar / Revision geändert.");
                    dynamic u=found;
                    if((bool)u.IsHidden)throw new Exception("Ausgeblendetes Update.");
                    dynamic behavior=Track(u.InstallationBehavior);
                    if((bool)behavior.CanRequestUserInput)throw new Exception("Benötigt Benutzereingabe.");
                    started=true;
                    if(!(bool)u.EulaAccepted)u.AcceptEula();
                    dynamic collection=Track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.UpdateColl")!)!);collection.Add(u);
                    if(!(bool)u.IsDownloaded){dynamic downloader=Track(session.CreateUpdateDownloader());downloader.Updates=collection;dynamic download=Track(downloader.Download());dynamic dr=Track(download.GetUpdateResult(0));if((int)dr.ResultCode!=2)throw new Exception($"Download ResultCode {(int)dr.ResultCode}, HRESULT 0x{unchecked((uint)(int)dr.HResult):X8}");}
                    if(job.Kind=="download"){details.Add(item.Title+": heruntergeladen");continue;}
                    dynamic system=Track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.SystemInfo")!)!);
                    if((bool)system.RebootRequired)throw new Exception("Neustart erforderlich; keine weitere Installation.");
                    dynamic installer=Track(session.CreateUpdateInstaller());installer.Updates=collection;installer.AllowSourcePrompts=false;
                    if((bool)installer.RebootRequiredBeforeInstallation)throw new Exception("Neustart vor Installation erforderlich.");
                    if(job.StartDeadline is {} installDeadline && DateTimeOffset.UtcNow>=installDeadline)throw new Exception("Installationsfenster abgelaufen.");
                    dynamic installed=Track(installer.Install());dynamic ir=Track(installed.GetUpdateResult(0));
                    if((int)ir.ResultCode!=2)throw new Exception($"Installation ResultCode {(int)ir.ResultCode}, HRESULT 0x{unchecked((uint)(int)ir.HResult):X8}");
                    details.Add(item.Title+": installiert"+((bool)installed.RebootRequired?" (Neustart erforderlich)":""));
                }catch(Exception e){success=false;details.Add(item.Title+": "+e.Message);}
            }
        }catch(Exception e){success=false;details.Add(e.Message);}
        finally{for(int i=objects.Count-1;i>=0;i--)try{Marshal.ReleaseComObject(objects[i]);}catch{}}
        var message=string.Join(Environment.NewLine,details);Program.Log($"Auftrag {job.Id}: {message}");return new(job.Id,s.Id,success,message);
    }
    static string ScanSummary(Report r)=>$"Quelle: {(r.UpdateSource=="microsoft"?"Microsoft Update":"Windows-Standardeinstellung")}\n{r.Error??$"{r.Updates?.Count??0} fehlende Updates."}\nStart: {r.ScanStartedAt?.ToLocalTime():g} · Ende: {r.ScanAt?.ToLocalTime():g}";
    static Report Scan(Settings s,string origin,SourceSelection source){
        var r=Program.Empty(s) with {ScanRunId=Guid.NewGuid(),ScanStartedAt=DateTimeOffset.UtcNow,ScanOrigin=origin,UpdateSource=source.Mode,SourceRevision=source.Revision};var objects=new List<object>();
        object Track(object o){objects.Add(o);return o;}
        try{
            dynamic session=Track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.Session")!)!);
            dynamic searcher=Track(session.CreateUpdateSearcher());source.ConfigureSearcher((object)searcher,Track);dynamic result=Track(searcher.Search("IsInstalled=0 and Type='Software'"));
            if((int)result.ResultCode!=2)throw new Exception("Windows Update Scan ResultCode: "+result.ResultCode);
            dynamic updates=Track(result.Updates);var list=new List<UpdateItem>();
            for(int i=0;i<(int)updates.Count;i++){
                dynamic u=Track(updates.Item(i));dynamic identity=Track(u.Identity);dynamic kb=Track(u.KBArticleIDs);var numbers=new List<string>();for(int j=0;j<(int)kb.Count;j++)numbers.Add("KB"+(string)kb.Item(j));
                string[]? classes=null;bool? hidden=null,optional=null,requiresInput=null;
                try{dynamic categories=Track(u.Categories);var classificationIds=new List<string>();for(int j=0;j<(int)categories.Count;j++){dynamic category=Track(categories.Item(j));if(string.Equals((string)category.Type,"UpdateClassification",StringComparison.OrdinalIgnoreCase))classificationIds.Add((string)category.CategoryID);}classes=classificationIds.ToArray();hidden=(bool)u.IsHidden;optional=(bool)u.BrowseOnly;dynamic behavior=Track(u.InstallationBehavior);requiresInput=(bool)behavior.CanRequestUserInput;}catch(Exception ex){Program.Log("Update-Klassifikation nicht verfügbar: "+ex.Message);}
                list.Add(new((string)u.Title,(string)identity.UpdateID,(int)identity.RevisionNumber,string.Join(", ",numbers),(bool)u.IsDownloaded,classes,hidden,optional,requiresInput));
            }
            dynamic system=Track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.SystemInfo")!)!);
            var ids=list.Select(x=>x.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);var history=new List<HistorySignal>();
            // WUA returns newest entries first. Limit the optional history lookup to 1000 records.
            if(ids.Count>0){int count=Math.Min((int)searcher.GetTotalHistoryCount(),1000);for(int offset=0;offset<count&&ids.Count>0;offset+=100){dynamic entries=Track(searcher.QueryHistory(offset,Math.Min(100,count-offset)));for(int i=0;i<(int)entries.Count;i++){dynamic entry=Track(entries.Item(i));int operation=(int)entry.Operation;int code=(int)entry.ResultCode;if((operation!=1&&operation!=2)||(code<2||code>5))continue;dynamic identity=Track(entry.UpdateIdentity);string id=(string)identity.UpdateID;if(!ids.Remove(id))continue;DateTime date=(DateTime)entry.Date;history.Add(new(id,$"{date.Ticks}:{operation}:{code}:{(int)identity.RevisionNumber}"));}}}
            return r with {ScanAt=DateTimeOffset.UtcNow,Updates=list,Reboot=(bool)system.RebootRequired,History=history};
        }catch(Exception e){Program.Log(e.ToString());return r with{ScanAt=DateTimeOffset.UtcNow,Error=source.Label+": "+e.Message};}
        finally{for(int i=objects.Count-1;i>=0;i--)try{Marshal.ReleaseComObject(objects[i]);}catch{}}
    }
}
