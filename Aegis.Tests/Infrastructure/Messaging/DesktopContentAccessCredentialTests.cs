using Aegis.Infrastructure.Messaging.Matrix;
namespace Aegis.Tests.Infrastructure.Messaging;
[TestClass] public sealed class DesktopContentAccessCredentialTests
{
 [TestMethod] public void Missing_malformed_and_short_credentials_are_not_accepted()
 {
  var path=Path.Combine(Path.GetTempPath(),"AegisDesktopAccess-"+Guid.NewGuid().ToString("N")+".json");
  try {
   Assert.IsNull(DesktopContentAccessCredential.Load(path));
   foreach(var content in new[]{"invalid-json","{}","{\"UserName\":\"aegis-desktop\",\"Password\":\"short\"}",new string('x',4097)}){File.WriteAllText(path,content);Assert.IsNull(DesktopContentAccessCredential.Load(path));}
   File.WriteAllText(path,"{\"UserName\":\"aegis-desktop\",\"Password\":\""+new string('A',44)+"\"}");
   var valid=DesktopContentAccessCredential.Load(path);Assert.IsNotNull(valid);Assert.AreEqual("aegis-desktop",valid.UserName);Assert.DoesNotContain(new string('A',44),valid.ToString()!);
  }finally{if(File.Exists(path))File.Delete(path);}
 }
}
