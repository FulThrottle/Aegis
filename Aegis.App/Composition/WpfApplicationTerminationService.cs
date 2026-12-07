using Aegis.Application.Abstractions.Authentication;

namespace Aegis.App.Composition;

internal sealed class WpfApplicationTerminationService : IApplicationTerminationService
{
    public void Terminate(int exitCode)
    {
        System.Windows.Application.Current.Shutdown(exitCode);
    }
}
