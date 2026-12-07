using Aegis.Kms.Application.Sessions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
namespace Aegis.Admin.Web.Pages;
public sealed class DevicesModel(IDeviceAccessStore devices) : PageModel
{
    public IReadOnlyList<DeviceAccessSummary> Devices { get; private set; }=[];
    public string? Message {get;private set;}
    public async Task OnGetAsync(CancellationToken ct)=>Devices=await devices.ListAsync(ct);
    public async Task<IActionResult> OnPostAsync(string keyId,string action,CancellationToken ct)
    {
        if(keyId?.Length!=64 || action is not ("approve" or "reject" or "revoke")) return BadRequest();
        var result=await devices.DecideAsync(keyId,action,User.Identity!.Name!,ct);
        Message=result ? "Рішення збережено. Статус у клієнті оновиться автоматично." : "Рішення не застосовано. Перевірте стан користувача та пристрою.";
        await OnGetAsync(ct);return Page();
    }
}
