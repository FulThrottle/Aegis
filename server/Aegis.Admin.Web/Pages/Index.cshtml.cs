using Aegis.Kms.Application.Administration;
using Aegis.Kms.Application.Sessions;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Aegis.Admin.Web.Pages;
public sealed class IndexModel(IMatrixAdminGateway matrix,IAdminAccountStore accounts,AdminUserManagement management,IDeviceAccessStore devices):PageModel
{
    [BindProperty(SupportsGet=true)] public string? Search {get;set;}
    [BindProperty(SupportsGet=true)] public string? From {get;set;}
    [BindProperty] public string Localpart {get;set;}="";
    [BindProperty] public string DisplayName {get;set;}="";
    [BindProperty] public string Id {get;set;}="";
    [BindProperty] public string ActionName {get;set;}="";
    [BindProperty] public string KeyId {get;set;}="";
    public IReadOnlyList<DeviceAccessSummary> Devices {get;private set;}=[];
    public MatrixUserPage Users {get;private set;}=new([],null,0);
    public IReadOnlyDictionary<string,AdminAccountSummary> Accounts {get;private set;}=new Dictionary<string,AdminAccountSummary>();
    public IReadOnlyList<AdminEvent> Events {get;private set;}=[];
    public string? Message {get;private set;}
    public string? OneTimePassword {get;private set;}
    public string? ActivationCode {get;private set;}
    public string? SecretUserId {get;private set;}
    public bool Failed {get;private set;}
    public static string SyncLabel(string value)=>value switch
    {
        "Aligned"=>"Узгоджено", "BlockPending"=>"Очікує блокування Matrix", "UnblockPending"=>"Очікує розблокування Matrix",
        "CreatePending"=>"Створення не завершено", "CreateFailed"=>"Matrix не створено", "KmsEnableFailed"=>"KMS ще не активовано", _=>value
    };
    public static string StateLabel(string? state)=>state switch {"Active"=>"Активний","Suspended"=>"Заблокований","Revoked"=>"Відкликаний",_=>"Не підключено"};
    public static string At(DateTimeOffset? at)=>at?.ToLocalTime().ToString("dd.MM.yyyy HH:mm")??"Немає даних";
    public async Task OnGetAsync(CancellationToken cancellationToken)=>await LoadAsync(cancellationToken);
    public async Task<IActionResult> OnPostCreateAsync(CancellationToken cancellationToken)
    {
        if(!ModelState.IsValid||string.IsNullOrWhiteSpace(Localpart)||Localpart.Length>64||(DisplayName?.Length??0)>128){Message="Перевірте ім’я користувача.";Failed=true;await LoadAsync(cancellationToken);return Page();}
        var password=Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)).TrimEnd('=');
        var result=await RunAsync(()=>management.CreateAsync(Localpart.Trim(),(DisplayName??"").Trim(),password,User.Identity!.Name!,cancellationToken));
        if(result.Succeeded){OneTimePassword=password;SecretUserId=management.UserId(Localpart.Trim());Message="Користувача створено. Після входу він створює ключ у Налаштуваннях і надсилає запит на схвалення.";}
        await LoadAsync(cancellationToken);return Page();
    }
    public async Task<IActionResult> OnPostActionAsync(CancellationToken cancellationToken)
    {
        if(!ModelState.IsValid||string.IsNullOrWhiteSpace(Id)||Id.Length>128){Failed=true;Message="Некоректний користувач.";await LoadAsync(cancellationToken);return Page();}
        var actor=User.Identity!.Name!;
        if(ActionName=="activation")
        {
            try
            {
                var code=await management.IssueActivationAsync(Id,actor,cancellationToken);
                if(code.Status==SessionMutationStatus.Succeeded){ActivationCode=code.ActivationCode;SecretUserId=Id;Message="Новий код діє одну годину.";}
                else {Failed=true;Message="Код недоступний: перевірте стан Matrix і KMS.";}
            }
            catch(Exception e) when(e is HttpRequestException or IOException or TaskCanceledException){Failed=true;Message="Сервер недоступний; перевірте журнал і повторіть дію.";}
        }
        else if(ActionName=="reset")
        {
            var password=Convert.ToBase64String(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24)).TrimEnd('=');
            var result=await RunAsync(()=>management.ResetPasswordAsync(Id,password,actor,cancellationToken));
            if(result.Succeeded){OneTimePassword=password;SecretUserId=Id;}
        }
        else await RunAsync(()=>ActionName switch
        {
            "link"=>management.LinkExistingAsync(Id,actor,cancellationToken),
            "block"=>management.SetBlockedAsync(Id,true,actor,cancellationToken),
            "unblock"=>management.SetBlockedAsync(Id,false,actor,cancellationToken),
            "logout"=>management.RevokeSessionsAsync(Id,actor,cancellationToken),
            _=>Task.FromResult(new AdminResult(false,"invalid_action"))
        });
        await LoadAsync(cancellationToken);return Page();
    }
    public async Task<IActionResult> OnPostDeviceAsync(CancellationToken ct)
    {
        if(KeyId?.Length!=64 || ActionName is not ("approve" or "reject" or "revoke"))return BadRequest();
        var all=await devices.ListAsync(ct);
        if(!all.Any(d=>d.KeyId==KeyId && d.AccountId==Id))return BadRequest();
        Failed=!await devices.DecideAsync(KeyId,ActionName,User.Identity!.Name!,ct);
        Message=Failed?"Рішення не застосовано. Оновіть стан пристроїв.":"Рішення збережено. Клієнт оновить статус автоматично.";
        await LoadAsync(ct);return Page();
    }
    private async Task<AdminResult> RunAsync(Func<Task<AdminResult>> operation)
    {
        AdminResult result;
        try{result=await operation();}catch(Exception e)when(e is HttpRequestException or IOException or TaskCanceledException){result=new(false,"server_unavailable_check_sync_state");}
        Failed=!result.Succeeded;Message=Label(result.Code);return result;
    }
    public static string Label(string code)=>code switch
    {
        "linked_existing"=>"Наявний Matrix-акаунт підключено до Aegis. Користувач має створити ключ у Налаштуваннях.",
        "created"=>"Користувача створено в Matrix і Aegis.","blocked"=>"Доступ до Matrix і KMS заблоковано.",
        "unblocked_new_activation_required"=>"Користувача розблоковано. Перевірте запити пристроїв Aegis.",
        "sessions_revoked"=>"Сеанси завершено. Потрібний повторний вхід.","password_reset"=>"Пароль змінено, сеанси відкликано.",
        "user_exists"=>"Таке ім’я вже існує.","invalid_input"=>"Ім’я: малі латинські літери, цифри, крапка, дефіс або підкреслення.",
        "protected_or_missing_user"=>"Адміністративний, деактивований або відсутній акаунт не можна змінити тут.",
        _=>"Операцію не завершено: "+code+". Перевірте стан синхронізації; повторіть потрібну дію."
    };
    private async Task LoadAsync(CancellationToken cancellationToken)
    {
        if(Search?.Length>128||From?.Length>64){Failed=true;Message="Некоректний запит пошуку.";return;}
        try
        {
            Users=await matrix.ListAsync(Search,From,cancellationToken);
            Accounts=(await accounts.ReadAccountsAsync(cancellationToken)).ToDictionary(a=>a.AccountId);
            Devices=await devices.ListAsync(cancellationToken);
            Events=await accounts.ReadEventsAsync(cancellationToken:cancellationToken);
        }
        catch(Exception e)when(e is HttpRequestException or IOException or TaskCanceledException){Failed=true;Message??="Matrix/KMS недоступний. Дії не підтверджені.";}
    }
}
