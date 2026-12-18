using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.RateLimiting;
using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using System.Threading.RateLimiting;

public sealed class DashboardRequest(IHttpContextAccessor accessor) {
    public string Name => accessor.HttpContext?.User.Identity?.Name ?? "";
    public bool IsSuperadmin => accessor.HttpContext?.User.IsInRole("Superadmin")==true;
    public string FormToken => accessor.HttpContext?.Items[DashboardSecurity.TokenKey] as string ?? "";
}

public static class DashboardSecurity {
    internal static readonly object TokenKey = new();
    const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;
    static string E(string? value)=>HtmlEncoder.Default.Encode(value??"");
    public static void AddDashboardSecurity(this IServiceCollection services) {
        services.AddHttpContextAccessor();
        services.AddScoped<DashboardRequest>();
        services.AddAuthentication(Scheme).AddCookie(options => {
            options.Cookie.Name="__Host-PatchControl";
            options.Cookie.Path="/";
            options.Cookie.HttpOnly=true;
            options.Cookie.SecurePolicy=CookieSecurePolicy.Always;
            options.Cookie.SameSite=SameSiteMode.Strict;
            options.LoginPath="/login";
            options.ExpireTimeSpan=TimeSpan.FromHours(8);
            options.SlidingExpiration=false;
            options.Events.OnValidatePrincipal=async ctx=>{
                var name=ctx.Principal?.Identity?.Name;
                var stamp=ctx.Principal?.FindFirstValue("stamp");
                var current=name is null?null:ctx.HttpContext.RequestServices.GetRequiredService<Store>().DashboardAccount(name);
                if(current is not {Enabled:true}||stamp!=current.Stamp||ctx.Principal?.IsInRole(current.Role)!=true) {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(Scheme);
                }
            };
        });
        services.AddAuthorization();
        services.AddAntiforgery(o=>{
            o.FormFieldName="csrf";
            o.Cookie.Name="__Host-PatchControl-Csrf";
            o.Cookie.Path="/";
            o.Cookie.SecurePolicy=CookieSecurePolicy.Always;
            o.Cookie.HttpOnly=true;
            o.Cookie.SameSite=SameSiteMode.Strict;
        });
        services.AddRateLimiter(o=>{
            o.RejectionStatusCode=429;
            o.AddPolicy("dashboard-password",ctx=>RateLimitPartition.GetFixedWindowLimiter(
                ctx.Connection.RemoteIpAddress?.ToString()??"unknown",
                _=>new FixedWindowRateLimiterOptions {PermitLimit=8,Window=TimeSpan.FromMinutes(1),QueueLimit=0,AutoReplenishment=true}));
        });
    }
    public static bool IsLocal(HttpContext c) => c.Connection.RemoteIpAddress is { } ip &&
        IPAddress.IsLoopback(ip.IsIPv4MappedToIPv6?ip.MapToIPv4():ip) &&
        (c.Request.Host.Host is "localhost" or "127.0.0.1" or "[::1]" or "::1");

    public static void UseDashboardSecurity(this WebApplication app,Store store) {
        app.Use(async (ctx,next)=>{
            ctx.Response.Headers["Cache-Control"]="no-store";
            if(ctx.Request.Path.StartsWithSegments("/api")){await next(ctx);return;}
            // Never handle credentials or administrative POSTs over plain HTTP.
            if(!ctx.Request.IsHttps){
                if(HttpMethods.IsGet(ctx.Request.Method)||HttpMethods.IsHead(ctx.Request.Method))
                    ctx.Response.Redirect("https://"+(IsLocal(ctx)?"localhost":Environment.MachineName)+":7444/");
                else ctx.Response.StatusCode=403;
                return;
            }
            ctx.Response.Headers["X-Content-Type-Options"]="nosniff";
            ctx.Response.Headers["Referrer-Policy"]="no-referrer";
            ctx.Response.Headers["X-Frame-Options"]="DENY";
            ctx.Response.Headers["Content-Security-Policy"]="default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
            var setup=ctx.Request.Path.Equals(new PathString("/setup"),StringComparison.OrdinalIgnoreCase);
            var login=ctx.Request.Path.Equals(new PathString("/login"),StringComparison.OrdinalIgnoreCase);
            if(!store.DashboardConfigured()){
                if(!IsLocal(ctx)){ctx.Response.StatusCode=403;await ctx.Response.WriteAsync("Superadmin zuerst lokal am Management-Server einrichten.");return;}
                if(!setup){ctx.Response.Redirect("/setup");return;}
            }else{
                if(setup){ctx.Response.Redirect("/");return;}
                if(!login&&ctx.User.Identity?.IsAuthenticated!=true){
                    if(HttpMethods.IsGet(ctx.Request.Method)||HttpMethods.IsHead(ctx.Request.Method))ctx.Response.Redirect("/login");
                    else ctx.Response.StatusCode=401;
                    return;
                }
                if(ctx.Request.Path.Equals(new PathString("/users"),StringComparison.OrdinalIgnoreCase)||
                    (ctx.Request.Path.Equals(new PathString("/"),StringComparison.OrdinalIgnoreCase)&&ctx.Request.Query.ContainsKey("settings"))){
                    if(!ctx.User.IsInRole("Superadmin")){ctx.Response.StatusCode=403;return;}
                }
            }
            var antiforgery=ctx.RequestServices.GetRequiredService<IAntiforgery>();
            if(HttpMethods.IsPost(ctx.Request.Method)){
                if(!ctx.Request.HasFormContentType){ctx.Response.StatusCode=400;return;}
                try{await antiforgery.ValidateRequestAsync(ctx);}catch(AntiforgeryValidationException){ctx.Response.StatusCode=403;await ctx.Response.WriteAsync("Formular abgelaufen. Bitte Seite neu laden.");return;}
            }else if(HttpMethods.IsGet(ctx.Request.Method)){
                ctx.Items[TokenKey]=antiforgery.GetAndStoreTokens(ctx).RequestToken??"";
                ctx.Response.Headers["Cache-Control"]="no-store";
                ctx.Response.Headers["X-Frame-Options"]="DENY";
            }
            await next(ctx);
        });
    }
    static async Task SignIn(HttpContext ctx,DashboardAccount account) {
        var identity=new ClaimsIdentity(new[]{
            new Claim(ClaimTypes.Name,account.Name),new Claim(ClaimTypes.NameIdentifier,account.Name),
            new Claim(ClaimTypes.Role,account.Role),new Claim("stamp",account.Stamp)
        },Scheme);
        await ctx.SignInAsync(Scheme,new ClaimsPrincipal(identity));
    }
    static string Csrf(HttpContext c)=>$"""<input type="hidden" name="csrf" value="{E(c.Items[TokenKey] as string)}">""";
    static string Password(string name,string label,string auto="new-password")=>$"""<label>{E(label)}<input type="password" name="{E(name)}" autocomplete="{E(auto)}" required maxlength="128"></label>""";
    static string Username(string name="username",string value="")=>$"""<label>Benutzername<input name="{E(name)}" value="{E(value)}" required maxlength="48" autocomplete="username"></label>""";
    static IResult Page(string heading,string body,string? message=null,bool back=false)=>Results.Content($$"""
        <!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{{E(heading)}} · PatchControl</title>
        <style>
        :root{color-scheme:dark;--bg:#101720;--panel:#192330;--line:#344254;--muted:#a9b8cb;--ink:#e7edf5;--blue:#99c9ff}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,Segoe UI,sans-serif}header{padding:18px 30px;background:#151e29;border-bottom:1px solid var(--line);font-size:20px;font-weight:700}main{max-width:780px;margin:40px auto;padding:0 20px}section{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:24px;margin:16px 0}h1{font-size:27px;margin:0 0 16px}h2{font-size:19px;margin:0 0 12px}label{display:block;color:var(--muted);margin:12px 0}input,button{font:inherit;color:var(--ink);padding:10px 12px;background:#101a27;border:1px solid #495a70;border-radius:6px}label input{display:block;width:100%;margin-top:5px}button{background:#25374c;cursor:pointer;margin-top:8px}a{color:var(--blue)}.notice{border:1px solid #876c47;padding:10px;border-radius:6px;color:#ffcf91}small{color:var(--muted)}.danger{color:#f29b9b}details{margin-top:15px}summary{cursor:pointer;color:var(--blue)}
        </style></head><body><header>PatchControl</header><main>{{(back?"<p><a href=\"/\">‹ Dashboard</a></p>":"")}}<h1>{{E(heading)}}</h1>{{(string.IsNullOrEmpty(message)?"":"<p class=\"notice\">"+E(message)+"</p>")}}{{body}}</main></body></html>
        ""","text/html; charset=utf-8");
    static IResult Again(string path,string message)=>Results.Redirect(path+"?message="+Uri.EscapeDataString(message));
    static string Message(HttpContext c)=>c.Request.Query["message"].ToString();
    public static void MapDashboardSecurity(this WebApplication app,Store store) {
        app.MapGet("/setup",(HttpContext c)=>Page("Superadmin einrichten",
            $"""<section><p>Lege das erste Administratorkonto an. Es gibt kein Standardpasswort.</p><form method="post" action="/setup">{Csrf(c)}{Username(value:"superadmin")}{Password("password","Passwort")}{Password("confirm","Passwort wiederholen")}<small>Mindestens 12 Zeichen.</small><br><button>Superadmin erstellen</button></form></section>""",Message(c)));
        app.MapPost("/setup",async (HttpContext c)=>{
            if(!IsLocal(c)||store.DashboardConfigured())return Results.StatusCode(403);
            var f=await c.Request.ReadFormAsync();
            if(f["password"].ToString()!=f["confirm"].ToString())return Again("/setup","Passwörter stimmen nicht überein.");
            try{store.CreateSuperadmin(f["username"].ToString(),f["password"].ToString());return Results.Redirect("/login");}
            catch(InvalidOperationException ex){return Again("/setup",ex.Message);}
        }).RequireRateLimiting("dashboard-password");
        app.MapGet("/login",(HttpContext c)=>c.User.Identity?.IsAuthenticated==true?Results.Redirect("/"):Page("Anmelden",
            $"""<section><form method="post" action="/login">{Csrf(c)}{Username()}{Password("password","Passwort","current-password")}<button>Anmelden</button></form></section>""",Message(c)));
        app.MapPost("/login",async (HttpContext c)=>{
            var f=await c.Request.ReadFormAsync();
            var account=store.VerifyDashboardPassword(f["username"].ToString(),f["password"].ToString());
            if(account==null)return Again("/login","Benutzername oder Passwort falsch.");
            await SignIn(c,account);return Results.Redirect("/");
        }).RequireRateLimiting("dashboard-password");
        app.MapPost("/logout",async (HttpContext c)=>{await c.SignOutAsync(Scheme);return Results.Redirect("/login");});
        app.MapGet("/account",(HttpContext c)=>Page("Mein Konto",
            $"""<section><p>{E(c.User.Identity?.Name)} · {(c.User.IsInRole("Superadmin")?"Superadmin":"Admin")}</p><form method="post" action="/account">{Csrf(c)}{Password("old","Aktuelles Passwort","current-password")}{Password("password","Neues Passwort")}{Password("confirm","Neues Passwort wiederholen")}<button>Passwort ändern</button></form></section>""",Message(c),true));
        app.MapPost("/account",async (HttpContext c)=>{
            var f=await c.Request.ReadFormAsync();
            if(f["password"].ToString()!=f["confirm"].ToString())return Again("/account","Passwörter stimmen nicht überein.");
            try{
                store.ChangeDashboardPassword(c.User.Identity!.Name!,f["old"].ToString(),f["password"].ToString());
                await c.SignOutAsync(Scheme);return Again("/login","Passwort geändert. Bitte erneut anmelden.");
            }catch(InvalidOperationException ex){return Again("/account",ex.Message);}
        }).RequireRateLimiting("dashboard-password");
        app.MapGet("/users",(HttpContext c)=>{
            if(!c.User.IsInRole("Superadmin"))return Results.StatusCode(403);
            var csrf=Csrf(c);
            var body=$"""<section><h2>Admin hinzufügen</h2><form method="post" action="/users">{csrf}{Username()}{Password("password","Passwort")}<small>Mindestens 12 Zeichen.</small><br><button name="action" value="create">Admin erstellen</button></form></section>""";
            foreach(var user in store.DashboardAccounts()){
                body+=$"""<section><h2>{E(user.Name)}</h2><p>{E(user.Role)} · {(user.Enabled?"Aktiv":"Gesperrt")}</p>""";
                if(user.Role=="Admin"){
                    var hidden=$"""<input type="hidden" name="username" value="{E(user.Name)}">""";
                    body+=$"""<form method="post" action="/users">{csrf}{hidden}<button name="action" value="{(user.Enabled?"disable":"enable")}">{(user.Enabled?"Sperren":"Entsperren")}</button></form><details><summary>Passwort zurücksetzen</summary><form method="post" action="/users">{csrf}{hidden}{Password("password","Neues Passwort")}<button name="action" value="reset">Passwort speichern</button></form></details><details><summary class="danger">Admin löschen</summary><form method="post" action="/users">{csrf}{hidden}<label><input style="width:auto;display:inline" type="checkbox" name="confirm" value="yes" required> Konto endgültig löschen</label><button name="action" value="delete">Löschen</button></form></details>""";
                }else{body+="<small>Das Superadmin-Konto bleibt erhalten. Passwort unter „Mein Konto“ ändern.</small>";}
                body+="</section>";
            }
            return Page("Benutzerverwaltung",body,Message(c),true);
        });
        app.MapPost("/users",async (HttpContext c)=>{
            if(!c.User.IsInRole("Superadmin"))return Results.StatusCode(403);
            var f=await c.Request.ReadFormAsync();var action=f["action"].ToString();var name=f["username"].ToString();
            try{
                if(action=="create")store.CreateDashboardAdmin(name,f["password"].ToString());
                else {
                    if(action=="delete"&&f["confirm"]!="yes")return Again("/users","Löschen muss bestätigt werden.");
                    store.ManageDashboardAdmin(name,action,f["password"].ToString());
                }
                return Again("/users","Benutzerverwaltung gespeichert.");
            }catch(InvalidOperationException ex){return Again("/users",ex.Message);}
        });
    }
}
