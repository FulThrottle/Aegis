using System.Text.Json;
namespace Aegis.Infrastructure.Messaging.Matrix;

// Local static-content transport capability; not a Matrix/Aegis user credential.
// Never put this in page JavaScript, URLs, telemetry or exception text.
public sealed class DesktopContentAccessCredential
{
    public string UserName {get;}
    public string Password {get;}
    private DesktopContentAccessCredential(string userName,string password){UserName=userName;Password=password;}
    public static DesktopContentAccessCredential? Load(string path)
    {
        try
        {
            if(new FileInfo(path).Length>4096)return null;
            using var doc=JsonDocument.Parse(File.ReadAllText(path));
            var user=doc.RootElement.GetProperty("UserName").GetString();var password=doc.RootElement.GetProperty("Password").GetString();
            if(user!="aegis-desktop"||password?.Length is not (>=40 and <=128)||password.Any(char.IsControl))return null;
            return new(user,password);
        }
        catch(Exception e)when(e is IOException or UnauthorizedAccessException or JsonException or KeyNotFoundException or InvalidOperationException){return null;}
    }
    public static DesktopContentAccessCredential? LoadConfigured()
    {
        var configured=Environment.GetEnvironmentVariable("AEGIS_DESKTOP_CONTENT_CREDENTIALS_FILE");
        if(!string.IsNullOrWhiteSpace(configured))return Load(configured);
        for(var directory=new DirectoryInfo(AppContext.BaseDirectory);directory is not null;directory=directory.Parent)
        {
            var candidate=Path.Combine(directory.FullName,"deploy","platform","runtime","secrets","desktop-client.json");
            if(File.Exists(candidate))return Load(candidate);
        }
        return null;
    }
}
