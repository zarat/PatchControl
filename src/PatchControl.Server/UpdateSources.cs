using Microsoft.Data.Sqlite;
using System.Text.Json;

public sealed record UpdateSourceSelection(string Mode, string? Revision) {
    public const string DefaultMode="default";
    public const string MicrosoftMode="microsoft";
    public static bool ValidMode(string? mode)=>mode is DefaultMode or MicrosoftMode;
    public bool Matches(string? mode,string? revision)=>
        (mode??DefaultMode)==Mode && revision==Revision;
    public static string Label(string? mode)=>mode switch {
        MicrosoftMode=>"Microsoft Update",DefaultMode=>"Windows-Standardeinstellung (z. B. WSUS)",_=>"Agent aktualisieren"
    };
}

public sealed partial class Store {
    static void InitUpdateSources(SqliteConnection db)=>Exec(db,
        "CREATE TABLE IF NOT EXISTS UpdateSources (NodeId TEXT PRIMARY KEY, Mode TEXT NOT NULL CHECK(Mode IN ('default','microsoft')), Revision TEXT NOT NULL);");
    static UpdateSourceSelection ReadUpdateSource(SqliteConnection db,Guid node) {
        using var c=Cmd(db,"SELECT Mode,Revision FROM UpdateSources WHERE NodeId=$n",("$n",node.ToString()));
        using var r=c.ExecuteReader();
        return r.Read()?new(r.GetString(0),r.GetString(1)):new(UpdateSourceSelection.DefaultMode,null);
    }
    public UpdateSourceSelection UpdateSource(Guid node){using var db=Open();return ReadUpdateSource(db,node);}
    public void SaveUpdateSource(Guid node,string mode) {
        if(!UpdateSourceSelection.ValidMode(mode))throw new InvalidOperationException("Ungültige Updatequelle.");
        lock(gate){
            using var db=Open();
            var n=ReadNode(db,node)??throw new InvalidOperationException("Server nicht gefunden.");
            if(!n.Secure||!UpdateSourceSelection.ValidMode(n.Report.UpdateSource))
                throw new InvalidOperationException("Zuerst den Agent aktualisieren und sicher verbinden.");
            if(ReadUpdateSource(db,node).Mode==mode)return;
            using(var running=Cmd(db,"SELECT 1 FROM Jobs WHERE NodeId=$n AND State='Läuft' LIMIT 1",("$n",node.ToString())))
                if(running.ExecuteScalar()!=null)throw new InvalidOperationException("Updatequelle kann während eines laufenden Auftrags nicht geändert werden.");
            var revision=Guid.NewGuid().ToString("N");
            // Invalidate the previous scan and cancel queued jobs atomically. Keep decisions, history and attempt keys.
            var invalidated=n.Report with {ScanAt=null,Updates=null,Reboot=null,History=null,Error=null,NextScanAt=null,ScanRunning=null,ScanRunId=null,ScanStartedAt=null,ScanOrigin=null};
            using var tx=db.BeginTransaction();
            TxWrite(db,tx,"INSERT INTO UpdateSources VALUES ($n,$m,$r) ON CONFLICT(NodeId) DO UPDATE SET Mode=excluded.Mode,Revision=excluded.Revision",("$n",node.ToString()),("$m",mode),("$r",revision));
            TxWrite(db,tx,"UPDATE Nodes SET Payload=$p WHERE Id=$n",("$p",JsonSerializer.Serialize(invalidated)),("$n",node.ToString()));
            TxWrite(db,tx,"UPDATE Jobs SET State='Abgebrochen',Result='Updatequelle geändert; neuer Scan erforderlich' WHERE NodeId=$n AND State='Wartend'",("$n",node.ToString()));
            tx.Commit();
        }
    }
    static PatchJob BindUpdateSource(SqliteConnection db,Guid node,PatchJob job) {
        var source=ReadUpdateSource(db,node);
        return job with {UpdateSource=source.Mode,SourceRevision=source.Revision};
    }
}
