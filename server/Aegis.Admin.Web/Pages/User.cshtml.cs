using Aegis.Kms.Application.Administration;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
namespace Aegis.Admin.Web.Pages;
public sealed class UserModel(IMatrixAdminGateway matrix,IAdminAccountStore accounts):PageModel
{
    [BindProperty(SupportsGet=true)] public string Id {get;set;}="";
    public MatrixAdminUser? Account {get;private set;}
    public AdminAccountSummary? Kms {get;private set;}
    public IReadOnlyList<MatrixUserDevice> Devices {get;private set;}=[];
    public IReadOnlyList<UserActivityEvent> Activity {get;private set;}=[];
    public IReadOnlyList<AdminEvent> Events {get;private set;}=[];
    public string? Error {get;private set;}
    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if(string.IsNullOrWhiteSpace(Id)||Id.Length>128)return NotFound();
        try
        {
            Account=await matrix.FindAsync(Id,cancellationToken);
            if(Account is null)return NotFound();
            Kms=(await accounts.ReadAccountsAsync(cancellationToken)).FirstOrDefault(a=>a.AccountId==Id);
            Devices=await matrix.ReadDevicesAsync(Id,cancellationToken);
            Activity=await accounts.ReadActivityAsync(Id,cancellationToken);
            Events=await accounts.ReadEventsAsync(Id,cancellationToken);
        }
        catch(Exception e)when(e is HttpRequestException or IOException or TaskCanceledException){Error="Не вдалося отримати всі дані. Сервер може бути недоступний.";}
        return Page();
    }
}
