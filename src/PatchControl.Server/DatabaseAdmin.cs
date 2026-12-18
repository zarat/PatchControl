using Microsoft.Data.Sqlite;
using System.Text.Json;

public sealed record Retention(bool CleanupEnabled=true,int ScanDays=30,int DownloadDays=90,int HistoryDays=365,bool BackupEnabled=true,int BackupCount=7);
public sealed record DatabaseInfo(long Bytes,long Jobs,long Backups,string? LastCleanup,string? LastBackup,string? Error);
public sealed record RemovedNode(Guid Id,string Host,string RemovedAt);

public sealed partial class Store {
    string databasePath="";
    string BackupFolder=>Path.Combine(Path.GetDirectoryName(databasePath)!,"backups");
    void InitAdmin(SqliteConnection db,string path) {
        databasePath=path;
        Exec(db,"CREATE TABLE IF NOT EXISTS AdminSettings (Key TEXT PRIMARY KEY, Value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS RemovedNodes (Id TEXT PRIMARY KEY, Host TEXT NOT NULL, RemovedAt TEXT NOT NULL);");
    }
    static string? ReadSetting(SqliteConnection db,string key) { using var c=Cmd(db,"SELECT Value FROM AdminSettings WHERE Key=$k",("$k",key));return c.ExecuteScalar() as string; }
    static void WriteSetting(SqliteConnection db,string key,string value)=>Exec(db,"INSERT INTO AdminSettings VALUES ($k,$v) ON CONFLICT(Key) DO UPDATE SET Value=excluded.Value",("$k",key),("$v",value));
    static Retention ReadRetention(SqliteConnection db)=>ReadSetting(db,"retention") is string raw?JsonSerializer.Deserialize<Retention>(raw)??new():new();
    public int ScanInterval(){using var db=Open();return int.TryParse(ReadSetting(db,"scanIntervalMinutes"),out var n)&&n>=15&&n<=360?n:60;}
    public void SaveScanInterval(int minutes){if(minutes<15||minutes>360)throw new ArgumentOutOfRangeException(nameof(minutes));lock(gate){using var db=Open();WriteSetting(db,"scanIntervalMinutes",minutes.ToString(System.Globalization.CultureInfo.InvariantCulture));}}
    public Retention GetRetention(){using var db=Open();return ReadRetention(db);}
    public void SaveRetention(Retention r){if(r.ScanDays is <1 or >3650||r.DownloadDays is <1 or >3650||r.HistoryDays is <1 or >3650||r.BackupCount is <1 or >30)throw new InvalidOperationException("Aufbewahrung: 1–3650 Tage, Backups: 1–30.");lock(gate){using var db=Open();WriteSetting(db,"retention",JsonSerializer.Serialize(r));}}
    static bool IsRemoved(SqliteConnection db,Guid id){using var c=Cmd(db,"SELECT 1 FROM RemovedNodes WHERE Id=$id",("$id",id.ToString()));return c.ExecuteScalar()!=null;}
    public void RemoveNode(Guid id,bool keepHistory){lock(gate){using var db=Open();var node=ReadNode(db,id)??throw new InvalidOperationException("Server nicht gefunden.");
        Expire(db);using(var c=Cmd(db,"SELECT COUNT(*) FROM Jobs WHERE NodeId=$id AND State='Läuft'",("$id",id.ToString())))if(Convert.ToInt64(c.ExecuteScalar())!=0)throw new InvalidOperationException("Ein laufender Auftrag muss zuerst abgeschlossen werden.");
        using var tx=db.BeginTransaction();void Run(string sql,params (string Name,object? Value)[] p){using var c=Cmd(db,sql,p);c.Transaction=tx;c.ExecuteNonQuery();}
        var key=id.ToString();Run("INSERT INTO RemovedNodes VALUES ($id,$host,$at)",("$id",key),("$host",node.Report.Host),("$at",DateTimeOffset.UtcNow.ToString("O")));
        foreach(var table in new[]{"Nodes","SecureNodes"})Run($"DELETE FROM {table} WHERE Id=$id",("$id",key));
        foreach(var table in new[]{"Approvals","RebootWindows","InstallWindows","RebootAttempts","AutoAttempts","LocalSchedules","ProfileAssignments","MissingEvidence","HistoryEvidence","ReviewNotes","ApprovalAssignments","UpdateObservations","UpdateSources"})Run($"DELETE FROM {table} WHERE NodeId=$id",("$id",key));
        Run(keepHistory?"DELETE FROM Jobs WHERE NodeId=$id AND State='Wartend'":"DELETE FROM Jobs WHERE NodeId=$id",("$id",key));tx.Commit();}}
    public void AllowNode(Guid id){lock(gate){using var db=Open();
        if(Exec(db,"DELETE FROM RemovedNodes WHERE Id=$id",("$id",id.ToString()))!=1)
            throw new InvalidOperationException("Server ist nicht mehr gesperrt.");
    }}
    public List<RemovedNode> Removed(){using var db=Open();using var c=Cmd(db,"SELECT Id,Host,RemovedAt FROM RemovedNodes ORDER BY RemovedAt DESC");using var r=c.ExecuteReader();var list=new List<RemovedNode>();while(r.Read())list.Add(new(Guid.Parse(r.GetString(0)),r.GetString(1),r.GetString(2)));return list;}
    public DatabaseInfo GetDatabaseInfo(){lock(gate){using var db=Open();using var c=Cmd(db,"SELECT COUNT(*) FROM Jobs");long size=0;foreach(var path in new[]{databasePath,databasePath+"-wal",databasePath+"-shm"})if(File.Exists(path))size+=new FileInfo(path).Length;return new(size,Convert.ToInt64(c.ExecuteScalar()),BackupFiles().Length,ReadSetting(db,"lastCleanup"),ReadSetting(db,"lastBackup"),ReadSetting(db,"maintenanceError"));}}
    string[] BackupFiles()=>Directory.Exists(BackupFolder)?Directory.GetFiles(BackupFolder,"inventory-*.db").OrderByDescending(x=>x,StringComparer.Ordinal).ToArray():Array.Empty<string>();
    public void Cleanup(){lock(gate){using var db=Open();var r=ReadRetention(db);var now=DateTimeOffset.UtcNow;Expire(db);using var tx=db.BeginTransaction();
        void Delete(string sql,params (string Name,object? Value)[] p){using var c=Cmd(db,sql,p);c.Transaction=tx;c.ExecuteNonQuery();}
        foreach(var (kind,days) in new[]{("scan",r.ScanDays),("download",r.DownloadDays),("install",r.HistoryDays),("reboot",r.HistoryDays)})Delete("DELETE FROM Jobs WHERE Kind=$k AND State IN ('Abgeschlossen','Abgebrochen','Abgelaufen') AND julianday(Created)<julianday($t)",("$k",kind),("$t",now.AddDays(-days).ToString("O")));
        // Scan errors are diagnostic events, not unresolved installation jobs. Bound their retention too.
        Delete("DELETE FROM Jobs WHERE Kind LIKE 'scan%' AND State IN ('Abgeschlossen','Fehler','Abgebrochen','Abgelaufen') AND julianday(Created)<julianday($t)",("$t",now.AddDays(-r.ScanDays).ToString("O")));
        // Keep current scheduling deduplication keys, and all unresolved jobs.
        Delete("DELETE FROM RebootAttempts WHERE julianday(WindowStart)<julianday($t)",("$t",now.AddDays(-14).ToString("O")));
        Delete("DELETE FROM AutoAttempts WHERE Kind='install' AND julianday(AttemptKey)<julianday($t)",("$t",now.AddDays(-14).ToString("O")));
        Delete("DELETE FROM AutoAttempts WHERE Kind='download' AND substr(AttemptKey,1,10)<$t",("$t",now.AddDays(-14).ToString("yyyyMMddHH",System.Globalization.CultureInfo.InvariantCulture)));
        tx.Commit();WriteSetting(db,"lastCleanup",now.ToString("O"));}}
    public void Backup(){lock(gate){Directory.CreateDirectory(BackupFolder);var target=Path.Combine(BackupFolder,"inventory-"+DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss-fffffff",System.Globalization.CultureInfo.InvariantCulture)+".db");var temp=target+".tmp";try{using(var source=Open()){using(var dest=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=temp,Pooling=false}.ToString())){dest.Open();source.BackupDatabase(dest);using var check=Cmd(dest,"PRAGMA quick_check");if(!string.Equals(check.ExecuteScalar() as string,"ok",StringComparison.OrdinalIgnoreCase))throw new InvalidOperationException("SQLite-Backup konnte nicht verifiziert werden.");}}File.Move(temp,target);using var db=Open();foreach(var old in BackupFiles().Skip(ReadRetention(db).BackupCount))File.Delete(old);WriteSetting(db,"lastBackup",DateTimeOffset.UtcNow.ToString("O"));}finally{if(File.Exists(temp))File.Delete(temp);}}}
    public void Compact(){lock(gate){using var db=Open();using(var c=Cmd(db,"SELECT COUNT(*) FROM Jobs WHERE State='Läuft'"))if(Convert.ToInt64(c.ExecuteScalar())>0)throw new InvalidOperationException("Während laufender Aufträge nicht optimieren.");Exec(db,"VACUUM;");Exec(db,"PRAGMA wal_checkpoint(TRUNCATE);");}}
    internal void RunMaintenance(){lock(gate){using var db=Open();var r=ReadRetention(db);bool Due(string key)=>!DateTimeOffset.TryParse(ReadSetting(db,key),out var last)||DateTimeOffset.UtcNow-last>=TimeSpan.FromDays(1);try{if(r.BackupEnabled&&Due("lastBackup"))Backup();if(r.CleanupEnabled&&Due("lastCleanup"))Cleanup();WriteSetting(db,"maintenanceError","");}catch(Exception ex){WriteSetting(db,"maintenanceError",ex.Message);throw;}}}
}
public sealed class DatabaseMaintenance(Store store,ILogger<DatabaseMaintenance> log):BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken stoppingToken){while(!stoppingToken.IsCancellationRequested){try{await Task.Delay(TimeSpan.FromMinutes(5),stoppingToken);store.RunMaintenance();}catch(OperationCanceledException) when(stoppingToken.IsCancellationRequested){break;}catch(Exception ex){log.LogError(ex,"Datenbankpflege fehlgeschlagen");}}}
}
