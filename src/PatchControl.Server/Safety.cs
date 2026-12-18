using Microsoft.Data.Sqlite;

public sealed partial class Store {
    static void InitSafety(SqliteConnection db) {
        Exec(db,"CREATE TABLE IF NOT EXISTS MissingEvidence (NodeId TEXT NOT NULL, UpdateId TEXT NOT NULL, Revision INTEGER NOT NULL, PRIMARY KEY(NodeId,UpdateId,Revision)); CREATE TABLE IF NOT EXISTS HistoryEvidence (NodeId TEXT NOT NULL, UpdateId TEXT NOT NULL, EventKey TEXT NOT NULL, PRIMARY KEY(NodeId,UpdateId)); CREATE TABLE IF NOT EXISTS ReviewNotes (NodeId TEXT NOT NULL, UpdateId TEXT NOT NULL, Revision INTEGER NOT NULL, Note TEXT NOT NULL, PRIMARY KEY(NodeId,UpdateId,Revision));");
    }
    public static bool Fresh(Node n,DateTimeOffset now)=>n.Report.Error is null&&n.Report.Updates is not null&&n.Report.ScanAt is {} at&&at<=now.AddMinutes(2)&&now-at<=TimeSpan.FromMinutes(Math.Min(720,2*Math.Clamp(n.Report.ScanIntervalMinutes??360,15,360)+5))&&now-n.Seen<=TimeSpan.FromMinutes(2);
    static void TxWrite(SqliteConnection db,SqliteTransaction tx,string sql,params (string Name,object? Value)[] p){using var c=Cmd(db,sql,p);c.Transaction=tx;c.ExecuteNonQuery();}
    static void HoldForReview(SqliteConnection db,SqliteTransaction tx,Guid node,UpdateItem u,string reason){
        TxWrite(db,tx,"INSERT INTO Approvals VALUES ($n,$u,$r,'hold') ON CONFLICT(NodeId,UpdateId,Revision) DO UPDATE SET State='hold'",("$n",node.ToString()),("$u",u.Id),("$r",u.Revision));
        TxWrite(db,tx,"INSERT INTO ReviewNotes VALUES ($n,$u,$r,$v) ON CONFLICT(NodeId,UpdateId,Revision) DO UPDATE SET Note=excluded.Note",("$n",node.ToString()),("$u",u.Id),("$r",u.Revision),("$v",reason));
    }
    static void ReviewInventory(SqliteConnection db,SqliteTransaction tx,Report report,Report? old){
        var node=report.Id.ToString();var offered=report.Updates!.Select(u=>(u.Id,u.Revision)).ToHashSet();
        var approvals=new List<(string Id,int Revision)>();
        using(var c=Cmd(db,"SELECT UpdateId,Revision FROM Approvals WHERE NodeId=$n",("$n",node))){c.Transaction=tx;using var r=c.ExecuteReader();while(r.Read())approvals.Add((r.GetString(0),r.GetInt32(1)));}
        // Missing from a successful scan is evidence, not proof of installation.
        foreach(var x in approvals)if(!offered.Contains(x)|| (old?.Error is null&&old?.Updates is {} previous&&!previous.Any(v=>v.Id==x.Id&&v.Revision==x.Revision)))
            TxWrite(db,tx,"INSERT OR IGNORE INTO MissingEvidence VALUES ($n,$u,$r)",("$n",node),("$u",x.Id),("$r",x.Revision));
        var events=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach(var h in report.History??new List<HistorySignal>()){
            string? last;using(var c=Cmd(db,"SELECT EventKey FROM HistoryEvidence WHERE NodeId=$n AND UpdateId=$u",("$n",node),("$u",h.Id))){c.Transaction=tx;last=c.ExecuteScalar() as string;}
            if(last!=h.EventKey){events.Add(h.Id);TxWrite(db,tx,"INSERT INTO HistoryEvidence VALUES ($n,$u,$e) ON CONFLICT(NodeId,UpdateId) DO UPDATE SET EventKey=excluded.EventKey",("$n",node),("$u",h.Id),("$e",h.EventKey));}
        }
        foreach(var u in report.Updates!){
            var absent=TxDeleteEvidence(db,tx,node,u);
            if(absent||events.Contains(u.Id))HoldForReview(db,tx,report.Id,u,"Erneut angeboten oder Windows-Updateverlauf geändert. Bitte ausdrücklich erneut freigeben.");
        }
    }
    static bool TxDeleteEvidence(SqliteConnection db,SqliteTransaction tx,string node,UpdateItem u){using var c=Cmd(db,"DELETE FROM MissingEvidence WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node),("$u",u.Id),("$r",u.Revision));c.Transaction=tx;return c.ExecuteNonQuery()>0;}
    public Dictionary<(string,int),string> ReviewReasons(Guid node){using var db=Open();using var c=Cmd(db,"SELECT UpdateId,Revision,Note FROM ReviewNotes WHERE NodeId=$n",("$n",node.ToString()));using var r=c.ExecuteReader();var result=new Dictionary<(string,int),string>();while(r.Read())result[(r.GetString(0),r.GetInt32(1))]=r.GetString(2);return result;}
    static void ResolveUncertain(SqliteConnection db,Guid node,PatchJob job,string message){using var tx=db.BeginTransaction();if(job.Kind=="install")foreach(var u in job.Updates)HoldForReview(db,tx,node,u,"Installation nicht vollständig bestätigt. Windows-Zustand prüfen und erneut freigeben.");TxWrite(db,tx,"UPDATE Jobs SET State='Fehler',Result=$r WHERE Id=$id AND State='Läuft'",("$r",message),("$id",job.Id.ToString()));tx.Commit();}
    static void ConfirmInstalled(SqliteConnection db,Guid node,PatchJob job,string message){
        var current=ReadNode(db,node);using var tx=db.BeginTransaction();
        foreach(var u in job.Updates){
            if(current is not null&&Fresh(current,DateTimeOffset.UtcNow)&&current.Report.Updates!.Any(v=>v.Id==u.Id&&v.Revision==u.Revision)){
                HoldForReview(db,tx,node,u,"Installation bestätigt, Update wird weiterhin angeboten. Bitte prüfen und erneut freigeben.");
                TxDeleteEvidence(db,tx,node.ToString(),u);
            }else TxWrite(db,tx,"INSERT OR IGNORE INTO MissingEvidence VALUES ($n,$u,$r)",("$n",node.ToString()),("$u",u.Id),("$r",u.Revision));
        }
        TxWrite(db,tx,"UPDATE Jobs SET State='Abgeschlossen',Result=$r WHERE Id=$id AND State='Läuft'",("$r",message),("$id",job.Id.ToString()));tx.Commit();
    }
    public bool ValidateInstall(InstallValidation check){lock(gate){using var db=Open();var n=ReadNode(db,check.NodeId);var now=DateTimeOffset.UtcNow;if(n is null||!n.Secure||!Fresh(n,now)||n.Report.ScanAt!=check.ScanAt||n.Report.Reboot!=false||n.Report.History is null)return false;
        PatchJob? job;using(var c=Cmd(db,"SELECT Payload FROM Jobs WHERE Id=$id AND NodeId=$n AND Kind='install' AND State='Läuft'",("$id",check.JobId.ToString()),("$n",check.NodeId.ToString()))){job=c.ExecuteScalar() is string raw?System.Text.Json.JsonSerializer.Deserialize<PatchJob>(raw):null;}
        if(job is null||!ReadUpdateSource(db,check.NodeId).Matches(job.UpdateSource,job.SourceRevision)||!ReadUpdateSource(db,check.NodeId).Matches(n.Report.UpdateSource,n.Report.SourceRevision)||now>=job.Expires||(job.StartDeadline is {} end&&now>=end))return false;
        var a=Approvals(check.NodeId);return job.Updates.All(u=>a.GetValueOrDefault((u.Id,u.Revision))=="approve"&&n.Report.Updates!.Any(v=>v.Id==u.Id&&v.Revision==u.Revision));}}
    public HashSet<Guid> Restarting(){using var db=Open();using var c=Cmd(db,"SELECT DISTINCT NodeId FROM Jobs WHERE Kind='reboot' AND State='Läuft'");using var r=c.ExecuteReader();var ids=new HashSet<Guid>();while(r.Read())ids.Add(Guid.Parse(r.GetString(0)));return ids;}
    static void EnsureScheduleIdle(SqliteConnection db,Guid node){using var c=Cmd(db,"SELECT 1 FROM Jobs WHERE NodeId=$n AND State='Läuft' AND Kind IN ('install','download','reboot') LIMIT 1",("$n",node.ToString()));if(c.ExecuteScalar()!=null)throw new InvalidOperationException("Zeitplanung kann während eines laufenden Patch-Auftrags nicht geändert werden.");}
    static void EnsureProfileIdle(SqliteConnection db,Guid profile){using var c=Cmd(db,"SELECT 1 FROM Jobs j JOIN ProfileAssignments a ON a.NodeId=j.NodeId WHERE a.ProfileId=$p AND j.State='Läuft' AND j.Kind IN ('install','download','reboot') LIMIT 1",("$p",profile.ToString()));if(c.ExecuteScalar()!=null)throw new InvalidOperationException("Mindestens ein zugewiesener Server führt gerade einen Patch-Auftrag aus.");}
}
