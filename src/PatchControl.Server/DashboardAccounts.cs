using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

public sealed record DashboardAccount(string Name, string Role, bool Enabled, string Stamp);
public sealed partial class Store {
    static readonly byte[] DummySalt = new byte[32];
    const int PasswordIterations = 600_000;
    void InitDashboardAccounts(SqliteConnection db) =>
        Exec(db, "CREATE TABLE IF NOT EXISTS DashboardUsers (Name TEXT PRIMARY KEY COLLATE NOCASE, Role TEXT NOT NULL CHECK(Role IN ('Superadmin','Admin')), Salt BLOB NOT NULL, Hash BLOB NOT NULL, Enabled INTEGER NOT NULL CHECK(Enabled IN (0,1)), Stamp TEXT NOT NULL);");
    static byte[] PasswordHash(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, PasswordIterations, HashAlgorithmName.SHA256, 32);
    static void CheckPassword(string password) {
        if (password.Length < 12 || password.Length > 128)
            throw new InvalidOperationException("Das Passwort muss 12–128 Zeichen lang sein.");
    }
    static string CheckName(string name) {
        name = name.Trim();
        if (!Regex.IsMatch(name, @"\A[A-Za-z0-9._-]{3,48}\z"))
            throw new InvalidOperationException("Benutzername: 3–48 Zeichen (A–Z, 0–9, Punkt, Bindestrich, Unterstrich).");
        return name;
    }
    static DashboardAccount? FindDashboardAccount(SqliteConnection db, string name) {
        using var c=Cmd(db,"SELECT Name,Role,Enabled,Stamp FROM DashboardUsers WHERE Name=$n",("$n",name));
        using var r=c.ExecuteReader();
        return r.Read()?new(r.GetString(0),r.GetString(1),r.GetInt32(2)==1,r.GetString(3)):null;
    }
    public DashboardAccount? DashboardAccount(string name) {
        using var db=Open(); return FindDashboardAccount(db,name);
    }
    public bool DashboardConfigured() {
        using var db=Open(); return DashboardConfigured(db);
    }
    static bool DashboardConfigured(SqliteConnection db) {
        using var c=Cmd(db,"SELECT 1 FROM DashboardUsers WHERE Role='Superadmin' AND Enabled=1");
        return c.ExecuteScalar()!=null;
    }
    public List<DashboardAccount> DashboardAccounts() {
        using var db=Open(); using var c=Cmd(db,"SELECT Name,Role,Enabled,Stamp FROM DashboardUsers ORDER BY Role DESC,Name");
        using var r=c.ExecuteReader(); var users=new List<DashboardAccount>();
        while(r.Read()) users.Add(new(r.GetString(0),r.GetString(1),r.GetInt32(2)==1,r.GetString(3)));
        return users;
    }
    public DashboardAccount? VerifyDashboardPassword(string name,string password) {
        if(name.Length>48||password.Length>128)return null;
        using var db=Open(); using var c=Cmd(db,"SELECT Name,Role,Enabled,Stamp,Salt,Hash FROM DashboardUsers WHERE Name=$n",("$n",name.Trim()));
        using var r=c.ExecuteReader();
        if(!r.Read()){_ = PasswordHash(password,DummySalt);return null;}
        var match=CryptographicOperations.FixedTimeEquals(PasswordHash(password,(byte[])r[4]),(byte[])r[5]);
        return match&&r.GetInt32(2)==1?new(r.GetString(0),r.GetString(1),true,r.GetString(3)):null;
    }
    static void InsertDashboardUser(SqliteConnection db,string name,string role,string password) {
        var salt=RandomNumberGenerator.GetBytes(32);
        Exec(db,"INSERT INTO DashboardUsers(Name,Role,Salt,Hash,Enabled,Stamp) VALUES ($n,$r,$s,$h,1,$t)",
            ("$n",name),("$r",role),("$s",salt),("$h",PasswordHash(password,salt)),("$t",Guid.NewGuid().ToString("N")));
    }
    public void CreateSuperadmin(string name,string password) {
        name=CheckName(name);CheckPassword(password);
        lock(gate){using var db=Open();
            if(DashboardConfigured(db))throw new InvalidOperationException("Superadmin wurde bereits eingerichtet.");
            if(FindDashboardAccount(db,name)!=null)throw new InvalidOperationException("Benutzername bereits vergeben.");
            InsertDashboardUser(db,name,"Superadmin",password);
        }
    }
    public void CreateDashboardAdmin(string name,string password) {
        name=CheckName(name);CheckPassword(password);
        lock(gate){using var db=Open();
            if(FindDashboardAccount(db,name)!=null)throw new InvalidOperationException("Benutzername bereits vergeben.");
            InsertDashboardUser(db,name,"Admin",password);
        }
    }
    static void SetDashboardPassword(SqliteConnection db,string name,string password) {
        var salt=RandomNumberGenerator.GetBytes(32);
        Exec(db,"UPDATE DashboardUsers SET Salt=$s,Hash=$h,Stamp=$t WHERE Name=$n",
            ("$s",salt),("$h",PasswordHash(password,salt)),("$t",Guid.NewGuid().ToString("N")),("$n",name));
    }
    public void ChangeDashboardPassword(string name,string oldPassword,string newPassword) {
        CheckPassword(newPassword);
        lock(gate){if(VerifyDashboardPassword(name,oldPassword)==null)throw new InvalidOperationException("Aktuelles Passwort ist falsch.");
            using var db=Open();SetDashboardPassword(db,name,newPassword);
        }
    }
    public void ManageDashboardAdmin(string name,string action,string password) {
        name=CheckName(name);
        lock(gate){using var db=Open();
            if(FindDashboardAccount(db,name) is not {Role:"Admin"} account)throw new InvalidOperationException("Nur Admin-Konten können hier verwaltet werden.");
            switch(action){
                case "reset": CheckPassword(password);SetDashboardPassword(db,account.Name,password);break;
                case "disable": case "enable":
                    Exec(db,"UPDATE DashboardUsers SET Enabled=$e,Stamp=$t WHERE Name=$n",("$e",action=="enable"?1:0),("$t",Guid.NewGuid().ToString("N")),("$n",account.Name));break;
                case "delete": Exec(db,"DELETE FROM DashboardUsers WHERE Name=$n",("$n",account.Name));break;
                default:throw new InvalidOperationException("Unbekannte Benutzeraktion.");
            }
        }
    }
}
