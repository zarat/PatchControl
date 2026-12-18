using Microsoft.Data.Sqlite;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

public sealed record ApprovalProfile(Guid Id,string Name,bool Enabled,bool All,int DelayDays,string[] Categories,bool AllowOptional,bool LicenseAccepted);
public sealed partial class Store {
    public static readonly IReadOnlyDictionary<string,string> Classifications = new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase) {
        ["0fa1201d-4330-4fa8-8ae9-b877473b6441"]="Sicherheitsupdates",
        ["e6cf1350-c01b-414d-a61f-263d14d133b4"]="Kritische Updates",
        ["e0789628-ce08-4437-be74-2495b842f43b"]="Definitionsupdates",
        ["28bc880e-0592-4cbf-8f95-c79b17911d5f"]="Update Rollups",
        ["cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83"]="Reguläre Updates",
        ["b54e7d24-7add-428f-8b75-90a396fa584f"]="Feature Packs",
        ["3689bdc8-b205-4af4-8d4a-a63924c5e9d5"]="Upgrades",
        ["68c5b0a3-d1a6-4553-ae49-01d3a7827828"]="Service Packs",
        ["b4832bd8-e735-4761-8daf-37f882276dab"]="Tools",
        ["5c9376ab-8ce6-464a-b136-22113dd69801"]="Anwendungen"
    };
    static void InitApprovalProfiles(SqliteConnection db)=>Exec(db,"CREATE TABLE IF NOT EXISTS ApprovalProfiles (Id TEXT PRIMARY KEY, Payload TEXT NOT NULL); CREATE TABLE IF NOT EXISTS ApprovalAssignments (NodeId TEXT PRIMARY KEY, ProfileId TEXT NOT NULL); CREATE TABLE IF NOT EXISTS UpdateObservations (NodeId TEXT NOT NULL, UpdateId TEXT NOT NULL, Revision INTEGER NOT NULL, FirstSeen TEXT NOT NULL, Present INTEGER NOT NULL, PRIMARY KEY(NodeId,UpdateId,Revision));");
    static ApprovalProfile? ReadApprovalProfile(SqliteConnection db,Guid id){using var c=Cmd(db,"SELECT Payload FROM ApprovalProfiles WHERE Id=$id",("$id",id.ToString()));return c.ExecuteScalar() is string raw?JsonSerializer.Deserialize<ApprovalProfile>(raw):null;}
    public List<ApprovalProfile> ApprovalProfiles(){using var db=Open();using var c=Cmd(db,"SELECT Payload FROM ApprovalProfiles");using var r=c.ExecuteReader();var list=new List<ApprovalProfile>();while(r.Read())list.Add(JsonSerializer.Deserialize<ApprovalProfile>(r.GetString(0))!);return list.OrderBy(x=>x.Name,StringComparer.OrdinalIgnoreCase).ToList();}
    static Guid? ApprovalAssignment(SqliteConnection db,Guid node){using var c=Cmd(db,"SELECT ProfileId FROM ApprovalAssignments WHERE NodeId=$n",("$n",node.ToString()));return Guid.TryParse(c.ExecuteScalar() as string,out var id)?id:null;}
    public Guid? ApprovalAssignment(Guid node){using var db=Open();return ApprovalAssignment(db,node);}
    static void ObserveUpdates(SqliteConnection db,SqliteTransaction tx,Report report){
        var node=report.Id.ToString();var previous=new Dictionary<(string,int),bool>();
        using(var c=Cmd(db,"SELECT UpdateId,Revision,Present FROM UpdateObservations WHERE NodeId=$n",("$n",node))){c.Transaction=tx;using var r=c.ExecuteReader();while(r.Read())previous[(r.GetString(0),r.GetInt32(1))]=r.GetInt32(2)!=0;}
        var offered=report.Updates!.Select(u=>(u.Id,u.Revision)).ToHashSet();
        foreach(var old in previous.Where(x=>x.Value&&!offered.Contains(x.Key)))TxWrite(db,tx,"UPDATE UpdateObservations SET Present=0 WHERE NodeId=$n AND UpdateId=$u AND Revision=$r",("$n",node),("$u",old.Key.Item1),("$r",old.Key.Item2));
        foreach(var u in report.Updates!){
            if(previous.TryGetValue((u.Id,u.Revision),out var present)){
                if(!present)HoldForReview(db,tx,report.Id,u,"Erneut angeboten. Bitte ausdrücklich erneut freigeben.");
            }else{
                // A revised update must not inherit permission from an earlier revision.
                using var older=Cmd(db,"SELECT 1 FROM Approvals WHERE NodeId=$n AND UpdateId=$u AND Revision<>$r LIMIT 1",("$n",node),("$u",u.Id),("$r",u.Revision));older.Transaction=tx;
                if(previous.Keys.Any(k=>k.Item1==u.Id&&k.Item2!=u.Revision)||older.ExecuteScalar()!=null){
                    using var exact=Cmd(db,"SELECT 1 FROM Approvals WHERE NodeId=$n AND UpdateId=$u AND Revision=$r AND State='approve'",("$n",node),("$u",u.Id),("$r",u.Revision));exact.Transaction=tx;
                    // Preserve explicit decisions already made for this exact revision before migration.
                    if(exact.ExecuteScalar()==null)HoldForReview(db,tx,report.Id,u,"Neue Revision eines bereits bekannten Updates. Bitte ausdrücklich freigeben.");
                }
            }
            TxWrite(db,tx,"INSERT INTO UpdateObservations VALUES ($n,$u,$r,$t,1) ON CONFLICT(NodeId,UpdateId,Revision) DO UPDATE SET Present=1",("$n",node),("$u",u.Id),("$r",u.Revision),("$t",DateTimeOffset.UtcNow.ToString("O")));
        }
    }
    // Automatic approval is derived, never written over an explicit decision.
    Dictionary<(string,int),string> EffectiveApprovals(Guid node,out HashSet<(string,int)> automatic){
        automatic=new();using var db=Open();var d=new Dictionary<(string,int),string>();
        using(var c=Cmd(db,"SELECT UpdateId,Revision,State FROM Approvals WHERE NodeId=$n",("$n",node.ToString())))using(var r=c.ExecuteReader())while(r.Read())d[(r.GetString(0),r.GetInt32(1))]=r.GetString(2);
        var n=ReadNode(db,node);var now=DateTimeOffset.UtcNow;
        if(n is null||!n.Secure||!Fresh(n,now)||n.Report.History is null||ApprovalAssignment(db,node) is not Guid id||ReadApprovalProfile(db,id) is not {Enabled:true,LicenseAccepted:true} p)return d;
        var first=new Dictionary<(string,int),DateTimeOffset>();using(var c=Cmd(db,"SELECT UpdateId,Revision,FirstSeen FROM UpdateObservations WHERE NodeId=$n AND Present=1",("$n",node.ToString())))using(var r=c.ExecuteReader())while(r.Read())if(DateTimeOffset.TryParse(r.GetString(2),out var observedAt))first[(r.GetString(0),r.GetInt32(1))]=observedAt;
        var review=new HashSet<(string,int)>();using(var c=Cmd(db,"SELECT UpdateId,Revision FROM ReviewNotes WHERE NodeId=$n",("$n",node.ToString())))using(var r=c.ExecuteReader())while(r.Read())review.Add((r.GetString(0),r.GetInt32(1)));
        foreach(var u in n.Report.Updates!){var key=(u.Id,u.Revision);if(d.ContainsKey(key)||review.Contains(key)||u.Classifications is not {Length:>0} cats||u.Hidden!=false||u.Optional is null||u.RequiresInput!=false||(!p.AllowOptional&&u.Optional!=false)||!first.TryGetValue(key,out var firstSeen)||now-firstSeen<TimeSpan.FromDays(p.DelayDays))continue;
            // BrowseOnly is the authoritative optional flag. Common preview titles are an additional conservative exclusion, not a classification.
            if(!p.AllowOptional&&(u.Title.Contains("Preview",StringComparison.OrdinalIgnoreCase)||u.Title.Contains("Vorschau",StringComparison.OrdinalIgnoreCase)))continue;
            if(cats.Any(c=>string.IsNullOrWhiteSpace(c)||!Classifications.ContainsKey(c)))continue;
            if(!p.All&&!cats.All(c=>p.Categories.Contains(c,StringComparer.OrdinalIgnoreCase)))continue;
            d[key]="approve";automatic.Add(key);
        }return d;
    }

    public void ApprovalProfileAction(IFormCollection f){lock(gate){using var db=Open();var action=f["action"].ToString();var id=Guid.TryParse(f["approvalProfile"].ToString(),out var pid)?pid:Guid.Empty;
        if(action=="approval-create"||action=="approval-copy"){
            var name=f["name"].ToString().Trim();CheckApprovalName(name);var p=action=="approval-copy"?(ReadApprovalProfile(db,id)??throw new InvalidOperationException("Profil fehlt.")) with {Id=Guid.NewGuid(),Name=name,Enabled=false}:new ApprovalProfile(Guid.NewGuid(),name,false,false,0,Array.Empty<string>(),false,false);
            Exec(db,"INSERT INTO ApprovalProfiles VALUES ($id,$p)",("$id",p.Id.ToString()),("$p",JsonSerializer.Serialize(p)));return;
        }
        var profile=ReadApprovalProfile(db,id)??throw new InvalidOperationException("Profil fehlt.");
        var assigned=new List<Guid>();using(var c=Cmd(db,"SELECT NodeId FROM ApprovalAssignments WHERE ProfileId=$p",("$p",id.ToString())))using(var r=c.ExecuteReader())while(r.Read())assigned.Add(Guid.Parse(r.GetString(0)));
        if(action=="approval-delete"){if(assigned.Count>0)throw new InvalidOperationException("Zuerst Server vom Profil lösen.");Exec(db,"DELETE FROM ApprovalProfiles WHERE Id=$p",("$p",id.ToString()));return;}
        if(action=="approval-save"){
            foreach(var n in assigned)EnsureScheduleIdle(db,n);
            var name=f["name"].ToString().Trim();CheckApprovalName(name);if(!int.TryParse(f["delay"].ToString(),out var delay)||delay<0||delay>365)throw new InvalidOperationException("Wartezeit: 0–365 Tage.");
            var categories=f["categories"].Select(x=>x??"").Distinct(StringComparer.OrdinalIgnoreCase).ToArray();if(categories.Any(x=>!Classifications.ContainsKey(x)))throw new InvalidOperationException("Unbekannte Klassifikation.");
            var enabled=f["enabled"]=="yes";var all=f["all"]=="yes";var license=f["license"]=="yes";if(enabled&&(!license||(!all&&categories.Length==0)))throw new InvalidOperationException("Klassifikationen wählen und Lizenzannahme bestätigen.");
            var p=new ApprovalProfile(id,name,enabled,all,delay,categories,f["optional"]=="yes",license);Exec(db,"UPDATE ApprovalProfiles SET Payload=$p WHERE Id=$id",("$p",JsonSerializer.Serialize(p)),("$id",id.ToString()));return;
        }
        if(action is not ("approval-assign" or "approval-detach"))throw new InvalidOperationException("Unbekannte Aktion.");
        var ids=f["servers"].Select(s=>Guid.Parse(s!)).Distinct().ToList();foreach(var n in ids){if(ReadNode(db,n)==null)throw new InvalidOperationException("Server fehlt.");EnsureScheduleIdle(db,n);}
        using var tx=db.BeginTransaction();foreach(var n in ids){if(action=="approval-assign")TxWrite(db,tx,"INSERT INTO ApprovalAssignments VALUES ($n,$p) ON CONFLICT(NodeId) DO UPDATE SET ProfileId=excluded.ProfileId",("$n",n.ToString()),("$p",id.ToString()));else TxWrite(db,tx,"DELETE FROM ApprovalAssignments WHERE NodeId=$n AND ProfileId=$p",("$n",n.ToString()),("$p",id.ToString()));}tx.Commit();
    }}
    static void CheckApprovalName(string name){if(name.Length is <1 or >100)throw new InvalidOperationException("Profilname: 1–100 Zeichen.");}
}
