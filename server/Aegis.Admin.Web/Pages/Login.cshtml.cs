using System.ComponentModel.DataAnnotations;
using System.Security.Claims;
using Aegis.Kms.Application.Administration;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Aegis.Admin.Web.Pages;
public sealed class LoginModel(AdminLoginConfiguration config,IPasswordHasher<string> hasher,IAdminAccountStore audit):PageModel
{
    [BindProperty,Required,MaxLength(64)] public string Username {get;set;}="";
    [BindProperty,Required,MaxLength(256)] public string Password {get;set;}="";
    public IActionResult OnGet()=>User.Identity?.IsAuthenticated==true?RedirectToPage("/Index"):Page();
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if(!ModelState.IsValid)return Page();
        var valid=hasher.VerifyHashedPassword(config.Username,config.PasswordHash,Password)!=PasswordVerificationResult.Failed;
        Password="";ModelState.Remove(nameof(Password));
        if(Username!=config.Username||!valid)
        {
            await audit.RecordEventAsync("admin-login","admin","login","Denied",cancellationToken);
            ModelState.AddModelError("","Неправильне ім’я або пароль.");return Page();
        }
        await audit.RecordEventAsync(config.Username,"admin","login","Succeeded",cancellationToken);
        await HttpContext.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme,new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim(ClaimTypes.Name,config.Username),new Claim(ClaimTypes.Role,"Administrator"),new Claim("credential_version",config.Version)],CookieAuthenticationDefaults.AuthenticationScheme)),
            new AuthenticationProperties {IsPersistent=false,ExpiresUtc=DateTimeOffset.UtcNow.AddMinutes(15)});
        return RedirectToPage("/Index");
    }
    public async Task<IActionResult> OnPostLogoutAsync(CancellationToken cancellationToken)
    {
        if(User.Identity?.IsAuthenticated==true)await audit.RecordEventAsync(User.Identity.Name!,"admin","logout","Succeeded",cancellationToken);
        await HttpContext.SignOutAsync();return RedirectToPage("/Login");
    }
}
