internal sealed record SourceSelection(string Mode,string? Revision) {
    internal static readonly SourceSelection Default=new("default",null);
    internal bool Matches(string? mode,string? rev)=>(mode??"default")==Mode&&rev==Revision;
    internal string Label=>Mode=="microsoft"?"Microsoft Update":"Windows-Standardeinstellung";
    internal static SourceSelection? FromResponse(HttpResponseMessage response) {
        if(!response.Headers.TryGetValues("X-Update-Source",out var values))return null;
        var mode=values.Single();
        var revision=response.Headers.TryGetValues("X-Update-Source-Revision",out var revisions)?revisions.Single():null;
        if(mode is not ("default" or "microsoft")||
           (revision is not null&&!Guid.TryParseExact(revision,"N",out _))||
           (mode=="microsoft"&&revision is null))
            throw new InvalidOperationException("Management Server meldet eine ungültige Updatequelle.");
        return new(mode,revision);
    }
    const string MicrosoftServiceId="7971f918-a847-4430-9279-4a52d1efe18d";
    internal void ConfigureSearcher(dynamic searcher,Func<object,object> track) {
        if(Mode=="default")return; // Preserve WUA's configured default, including WSUS.
        if(Mode!="microsoft")throw new InvalidOperationException("Unbekannte Updatequelle.");
        try {
            dynamic manager=track(Activator.CreateInstance(Type.GetTypeFromProgID("Microsoft.Update.ServiceManager")!)!);
            dynamic services=track(manager.Services);
            bool registered=false;
            for(int i=0;i<(int)services.Count;i++){
                dynamic service=track(services.Item(i));
                if(string.Equals((string)service.ServiceID,MicrosoftServiceId,StringComparison.OrdinalIgnoreCase)){registered=true;break;}
            }
            // Only allow immediate online registration. Do not register as the Automatic Updates service.
            if(!registered)track((object)manager.AddService2(MicrosoftServiceId,2,""));
            searcher.ServerSelection=3; // ssOthers
            searcher.ServiceID=MicrosoftServiceId;
            searcher.Online=true;
        }catch(Exception ex){
            throw new InvalidOperationException($"Microsoft Update konnte nicht ausgewählt werden (0x{unchecked((uint)ex.HResult):X8}): {ex.Message}",ex);
        }
    }
}
