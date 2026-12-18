using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

public sealed partial class Store {
    // Called inside the same transaction that stores the inventory. Repeated heartbeats
    // must not create additional scan entries. Manual scans already have their own job.
    static void RecordScan(SqliteConnection db,SqliteTransaction tx,Report report,Report? old) {
        if(report.ScanAt is not {} finished || (report.Updates is null && string.IsNullOrWhiteSpace(report.Error)))return;
        if(report.ScanRunId is {} run && old?.ScanRunId==run)return;
        if(report.ScanRunId is null && (old?.ScanAt==finished || report.Error=="Neuer Scan nach Patch-Auftrag ausstehend"))return;
        if(report.ScanOrigin=="manual")return;
        if(report.ScanRunId is null){
            using var manual=Cmd(db,"SELECT 1 FROM Jobs WHERE NodeId=$n AND Kind='scan' AND State='Läuft'",("$n",report.Id.ToString()));manual.Transaction=tx;
            if(manual.ExecuteScalar()!=null)return;
        }
        var kind=report.ScanOrigin switch {"automatic"=>"scan-auto","preflight"=>"scan-preflight","followup"=>"scan-followup",_=>"scan-reported"};
        var key=report.Id.ToString()+":"+(report.ScanRunId?.ToString()??finished.UtcDateTime.ToString("O"));
        var id=new Guid(SHA256.HashData(Encoding.UTF8.GetBytes(key)).AsSpan(0,16));
        var start=report.ScanStartedAt is {} began&&began<=finished?began:finished;
        var success=report.Error is null&&report.Updates is not null;
        var result=success?$"{report.Updates!.Count} fehlende Updates.":report.Error??"Scan lieferte keine Update-Liste.";
        result+="\nQuelle: "+(report.UpdateSource is null?"Windows-Standardeinstellung (älterer Agent)":UpdateSourceSelection.Label(report.UpdateSource))+"\n"+(report.ScanStartedAt is null?"Startzeit nicht gemeldet. ":$"Start: {start.ToLocalTime():g} · ")+$"Ende: {finished.ToLocalTime():g}";
        using var c=Cmd(db,"INSERT OR IGNORE INTO Jobs VALUES ($id,$n,$k,$p,$s,$at,$r)",("$id",id.ToString()),("$n",report.Id.ToString()),("$k",kind),("$p",JsonSerializer.Serialize(new PatchJob(id,kind,new(),finished))),("$s",success?"Abgeschlossen":"Fehler"),("$at",start.ToUniversalTime().ToString("O")),("$r",result));c.Transaction=tx;c.ExecuteNonQuery();
    }
}
